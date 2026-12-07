use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    sync::mpsc,
    time::{sleep, Duration},
};

const DBUS_MONITOR: &str = "/usr/bin/dbus-monitor";
const PREPARE_FOR_SLEEP_MATCH: &str =
    "type='signal',interface='org.freedesktop.login1.Manager',member='PrepareForSleep'";

pub fn subscribe_prepare_for_sleep() -> mpsc::Receiver<bool> {
    let (sender, receiver) = mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            let mut child = match Command::new(DBUS_MONITOR)
                .args(["--system", PREPARE_FOR_SLEEP_MATCH])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
            {
                Ok(child) => child,
                Err(error) => {
                    eprintln!("ow-core: suspend monitor unavailable: {error}");
                    sleep(Duration::from_secs(10)).await;
                    if sender.is_closed() {
                        return;
                    }
                    continue;
                }
            };
            let Some(stdout) = child.stdout.take() else {
                eprintln!("ow-core: dbus-monitor did not provide stdout");
                sleep(Duration::from_secs(10)).await;
                continue;
            };
            let mut lines = BufReader::new(stdout).lines();
            let mut in_prepare_signal = false;
            loop {
                match lines.next_line().await {
                    Ok(Some(line)) => {
                        if line.contains("member=PrepareForSleep") {
                            in_prepare_signal = true;
                            continue;
                        }
                        if in_prepare_signal {
                            if let Some(sleeping) = parse_boolean_line(&line) {
                                if sender.send(sleeping).await.is_err() {
                                    return;
                                }
                                in_prepare_signal = false;
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        eprintln!("ow-core: suspend monitor read failed: {error}");
                        break;
                    }
                }
            }
            drop(child);
            if sender.is_closed() {
                return;
            }
            eprintln!("ow-core: suspend monitor disconnected; retrying");
            sleep(Duration::from_secs(2)).await;
        }
    });
    receiver
}

fn parse_boolean_line(line: &str) -> Option<bool> {
    match line.trim() {
        "boolean true" => Some(true),
        "boolean false" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::parse_boolean_line;

    #[test]
    fn parses_logind_sleep_boolean_lines() {
        assert_eq!(parse_boolean_line("   boolean true"), Some(true));
        assert_eq!(parse_boolean_line("boolean false"), Some(false));
        assert_eq!(parse_boolean_line("string true"), None);
    }
}
