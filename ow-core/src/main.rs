use std::path::PathBuf;
use ow_core::{config::Config, ipc};

const DEFAULT_CONFIG: &str = "/etc/ow/core.toml";

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("ow-core: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let mut config_path = PathBuf::from(DEFAULT_CONFIG);
    let mut allow_wireless = false;
    let mut restore_all = false;

    while let Some(argument) = args.next() {
        match argument.to_str() {
            Some("--config") => {
                config_path = args
                    .next()
                    .map(PathBuf::from)
                    .ok_or("--config requires a path")?;
            }
            Some("--allow-wireless") => allow_wireless = true,
            Some("--restore-all") => restore_all = true,
            Some("--help" | "-h") => {
                println!(
                    "Usage: ow-core [--config PATH] [--allow-wireless] [--restore-all]\n\nRuns the control socket, or restores saved network state and exits with --restore-all."
                );
                return Ok(());
            }
            Some("--version" | "-V") => {
                println!("ow-core {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            _ => return Err(format!("unknown argument: {:?}", argument).into()),
        }
    }

    let config = Config::load(&config_path)?;
    if restore_all {
        ipc::restore_all(config).await?;
    } else {
        ipc::run(config, allow_wireless).await?;
    }

    Ok(())
}
