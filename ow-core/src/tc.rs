use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    process::Output,
    sync::Arc,
    time::Instant,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{process::Command, sync::Mutex};

use crate::{config::validate_interface_name, policy::Policy};

const TC_BINARY: &str = "/usr/sbin/tc";
const ROOT_RATE: &str = "10gbit";
const FW_MARK_MASK: &str = "0xfff00000";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TcBaseline {
    pub interface: String,
    pub root_qdisc: String,
}

impl TcBaseline {
    pub fn validate(&self) -> Result<(), String> {
        validate_interface_name(&self.interface)?;
        if !matches!(self.root_qdisc.as_str(), "noqueue" | "fq_codel") {
            return Err("unsupported saved tc root qdisc".to_owned());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MeasuredRates {
    pub upload_bps: Option<u64>,
    pub download_bps: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct TcBackend {
    interface: Option<String>,
    allow_wireless: bool,
    samples: Arc<Mutex<HashMap<u16, (u64, Instant)>>>,
    #[cfg(test)]
    skip_commands: bool,
}

impl TcBackend {
    pub fn new(interface: Option<String>, allow_wireless: bool) -> Result<Self, String> {
        if let Some(interface) = interface.as_deref() {
            validate_interface_name(interface)?;
        }
  
        Ok(Self {
            interface,
            allow_wireless,
            samples: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            skip_commands: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn test_backend() -> Self {
        Self {
            interface: Some("test0".to_owned()),
            allow_wireless: true,
            samples: Arc::new(Mutex::new(HashMap::new())),
            skip_commands: true,
        }
    }

    pub fn preflight_enforcement(&self) -> Result<(), String> {
        let interface = self.require_interface()?;
        self.preflight_wireless(&interface)
    }

    pub async fn capture_baseline(&self) -> Result<TcBaseline, String> {
        let interface = self.require_interface()?;
        self.preflight_wireless(&interface)?;
  
        #[cfg(test)]
        if self.skip_commands {
            return Ok(TcBaseline {
                interface,
                root_qdisc: "noqueue".to_owned(),
            });
        }

        let root_qdisc = self.root_qdisc(&interface).await?;
        if !matches!(root_qdisc.as_str(), "noqueue" | "fq_codel") {
            return Err(format!(
                "unsupported root qdisc {root_qdisc:?} on {interface}; ow-core only supports the default noqueue or fq_codel qdisc"
            ));
        }
  
        let classes = self.execute(&["class", "show", "dev", &interface]).await?;
        if !classes.stdout.is_empty() {
            return Err(format!(
                "refusing to replace existing traffic-control classes on {interface}"
            ));
        }
  
        let filters = self.execute(&["filter", "show", "dev", &interface]).await?;
        if !filters.stdout.is_empty() {
            return Err(format!(
                "refusing to replace existing traffic-control filters on {interface}"
            ));
        }
  
        Ok(TcBaseline {
            interface,
            root_qdisc,
        })
    }

    pub async fn apply(
        &self,
        policy: &Policy,
        baseline: Option<&TcBaseline>,
    ) -> Result<(), String> {
        policy.validate()?;
        let Some(baseline) = baseline else {
            if policy.has_limits() {
                return Err("traffic limits require a saved tc baseline".to_owned());
            }
  
            return Ok(());
        };
        baseline.validate()?;

        #[cfg(test)]
        if self.skip_commands {
            return Ok(());
        }

        if !policy.has_limits() {
            self.restore_baseline(baseline).await?;
            self.samples.lock().await.clear();
            return Ok(());
        }
        let interface = self.require_interface()?;
        if interface != baseline.interface {
            return Err(format!(
                "configured lan_interface {interface:?} differs from saved tc baseline interface {:?}",
                baseline.interface
            ));
        }
        self.preflight_wireless(&interface)?;
  
        let current_qdisc = self.root_qdisc(&interface).await?;
        if current_qdisc != baseline.root_qdisc && current_qdisc != "htb:1" {
            return Err(format!(
                "refusing to replace unexpected root qdisc {current_qdisc:?} on {interface}"
            ));
        }

        let result = self.install(policy, &interface).await;
        if let Err(error) = result {
            let recovery = self.restore_baseline(baseline).await;
            return Err(match recovery {
                Ok(()) => error,
                Err(recovery_error) => {
                    format!("{error}; additionally failed to restore tc baseline: {recovery_error}")
                }
            });
        }
        self.samples.lock().await.clear();
        Ok(())
    }

    pub async fn restore(&self, baseline: Option<&TcBaseline>) -> Result<(), String> {
        let Some(baseline) = baseline else {
            return Ok(());
        };
        baseline.validate()?;
  
        #[cfg(test)]
        if self.skip_commands {
            return Ok(());
        }
  
        self.restore_baseline(baseline).await?;
        self.samples.lock().await.clear();
  
        Ok(())
    }

    pub async fn measured_rates(
        &self,
        policy: &Policy,
    ) -> Result<BTreeMap<String, MeasuredRates>, String> {
        let mut measured = BTreeMap::new();
        if !policy.has_limits() {
            return Ok(measured);
        }
        let interface = self.require_interface()?;
  
        #[cfg(test)]
        if self.skip_commands {
            return Ok(policy
                .devices
                .keys()
                .map(|device_id| (device_id.clone(), MeasuredRates::default()))
                .collect());
        }

        let output = self
            .execute(&["-s", "-j", "class", "show", "dev", &interface])
            .await?;
        let value: Value = serde_json::from_slice(&output.stdout)
            .map_err(|error| format!("cannot parse tc class counters: {error}"))?;
        let counters = parse_class_counters(&value)?;
        let now = Instant::now();
        let mut samples = self.samples.lock().await;
  
        for (device_id, device) in &policy.devices {
            if device.limit.is_none() {
                continue;
            }
  
            let upload_tag = class_tag(device.mark_slot, false);
            let download_tag = class_tag(device.mark_slot, true);
            let upload_bps = sample_rate(&mut samples, &counters, upload_tag, now);
            let download_bps = sample_rate(&mut samples, &counters, download_tag, now);
            measured.insert(
                device_id.clone(),
                MeasuredRates {
                    upload_bps,
                    download_bps,
                },
            );
        }
        Ok(measured)
    }

    async fn install(&self, policy: &Policy, interface: &str) -> Result<(), String> {
        for command in compile_tc_commands(policy, interface)? {
            let arguments: Vec<_> = command.iter().map(String::as_str).collect();
            self.execute(&arguments).await?;
        }
        Ok(())
    }

    async fn restore_baseline(&self, baseline: &TcBaseline) -> Result<(), String> {
        let current = self.root_qdisc(&baseline.interface).await?;
        if current == baseline.root_qdisc {
            return Ok(());
        }
        if current != "htb:1" {
            return Err(format!(
                "refusing to restore tc baseline over unexpected root qdisc {current:?} on {}",
                baseline.interface
            ));
        }
        self.execute(&[
            "qdisc",
            "replace",
            "dev",
            &baseline.interface,
            "root",
            &baseline.root_qdisc,
        ])
        .await?;
        Ok(())
    }

    async fn root_qdisc(&self, interface: &str) -> Result<String, String> {
        let output = self.execute(&["qdisc", "show", "dev", interface]).await?;
        parse_root_qdisc(&String::from_utf8_lossy(&output.stdout))
    }

    fn require_interface(&self) -> Result<String, String> {
        self.interface.clone().ok_or_else(|| {
            "set lan_interface in the daemon config before using bandwidth limits".to_owned()
        })
    }

    fn preflight_wireless(&self, interface: &str) -> Result<(), String> {
        #[cfg(test)]
        if self.skip_commands {
            return Ok(());
        }
  
        let wireless_path = Path::new("/sys/class/net").join(interface).join("wireless");
        if wireless_path.exists() && !self.allow_wireless {
            return Err(format!(
                "lan_interface {interface} is wireless; pass --allow-wireless only if you accept the throughput impact"
            ));
        }
  
        Ok(())
    }

    async fn execute(&self, arguments: &[&str]) -> Result<Output, String> {
        let output = Command::new(TC_BINARY)
            .args(arguments)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|error| format!("cannot execute {TC_BINARY}: {error}"))?;
  
        if !output.status.success() {
            let detail: String = String::from_utf8_lossy(&output.stderr)
                .trim()
                .chars()
                .take(512)
                .collect();
            return Err(if detail.is_empty() {
                format!("{TC_BINARY} exited with {}", output.status)
            } else {
                format!("{TC_BINARY} failed: {detail}")
            });
        }
        Ok(output)
    }
}

fn class_tag(mark_slot: u16, download: bool) -> u16 {
    mark_slot * 2 + u16::from(download)
}

fn compile_tc_commands(policy: &Policy, interface: &str) -> Result<Vec<Vec<String>>, String> {
    policy.validate()?;
    validate_interface_name(interface)?;
    let mut commands = vec![
        [
            "qdisc", "replace", "dev", interface, "root", "handle", "1:", "htb", "default", "1",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        [
            "class", "add", "dev", interface, "parent", "1:", "classid", "1:1", "htb", "rate",
            ROOT_RATE, "ceil", ROOT_RATE,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        [
            "qdisc", "add", "dev", interface, "parent", "1:1", "handle", "10:", "fq_codel",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    ];

    for device in policy
        .devices
        .values()
        .filter(|device| device.limit.is_some())
    {
        let limit = device.limit.expect("filtered devices have limits");
        for (download, rate) in [(false, limit.upload_rate), (true, limit.download_rate)] {
            let tag = class_tag(device.mark_slot, download);
            let class_id = format!("1:{tag:x}");
            let rate = rate.to_string();
            commands.push(vec![
                "class".to_owned(),
                "add".to_owned(),
                "dev".to_owned(),
                interface.to_owned(),
                "parent".to_owned(),
                "1:1".to_owned(),
                "classid".to_owned(),
                class_id.clone(),
                "htb".to_owned(),
                "rate".to_owned(),
                rate.clone(),
                "ceil".to_owned(),
                rate,
            ]);
            commands.push(vec![
                "qdisc".to_owned(),
                "add".to_owned(),
                "dev".to_owned(),
                interface.to_owned(),
                "parent".to_owned(),
                class_id.clone(),
                "handle".to_owned(),
                format!("{}:", 0x1000_u16 + tag),
                "fq_codel".to_owned(),
            ]);
            commands.push(vec![
                "filter".to_owned(),
                "add".to_owned(),
                "dev".to_owned(),
                interface.to_owned(),
                "parent".to_owned(),
                "1:".to_owned(),
                "protocol".to_owned(),
                "ip".to_owned(),
                "prio".to_owned(),
                "10".to_owned(),
                "handle".to_owned(),
                format!("{:#010x}/{FW_MARK_MASK}", u32::from(tag) << 20),
                "fw".to_owned(),
                "flowid".to_owned(),
                class_id,
            ]);
        }
    }
    Ok(commands)
}

fn sample_rate(
    samples: &mut HashMap<u16, (u64, Instant)>,
    counters: &HashMap<u16, u64>,
    tag: u16,
    now: Instant,
) -> Option<u64> {
    let bytes = *counters.get(&tag)?;
    let previous = samples.insert(tag, (bytes, now));
    previous.and_then(|(previous_bytes, previous_time)| {
        let elapsed = now.duration_since(previous_time).as_nanos();
  
        if bytes < previous_bytes || elapsed == 0 {
            return None;
        }
  
        let bits = u128::from(bytes - previous_bytes) * 8 * 1_000_000_000;
        Some((bits / elapsed).min(u128::from(u64::MAX)) as u64)
    })
}

fn parse_root_qdisc(output: &str) -> Result<String, String> {
    let roots: Vec<_> = output
        .lines()
        .filter(|line| line.split_whitespace().any(|field| field == "root"))
        .collect();
  
    if roots.len() != 1 {
        return Err(
            "could not identify exactly one root qdisc; refusing to manage the interface"
                .to_owned(),
        );
    }
  
    let fields: Vec<_> = roots[0].split_whitespace().collect();
    if fields.len() < 4 || fields[0] != "qdisc" {
        return Err("unrecognized tc root qdisc output".to_owned());
    }
  
    let kind = fields[1];
    if kind == "htb" && fields[2] == "1:" {
        return Ok("htb:1".to_owned());
    }
  
    if !matches!(kind, "noqueue" | "fq_codel") {
        return Err(format!("unsupported root qdisc {kind:?}"));
    }
  
    if fields[2] != "0:" {
        return Err("custom root qdisc handles are unsupported".to_owned());
    }
  
    let root_index = fields.iter().position(|field| *field == "root").unwrap();
    let mut options = &fields[root_index + 1..];
    if options.first() == Some(&"refcnt") {
        if options.len() < 2 || options[1].parse::<u32>().is_err() {
            return Err("unrecognized tc root qdisc refcnt".to_owned());
        }
        options = &options[2..];
    }
  
    if kind == "noqueue" && !options.is_empty() {
        return Err("custom noqueue root qdisc options are unsupported".to_owned());
    }
  
    if kind == "fq_codel" {
        const DEFAULT_OPTIONS: &[&str] = &[
            "limit",
            "10240p",
            "flows",
            "1024",
            "quantum",
            "1514",
            "target",
            "5ms",
            "interval",
            "100ms",
            "memory_limit",
            "32Mb",
            "ecn",
            "drop_batch",
            "64",
        ];
  
        if !options.is_empty() && options != DEFAULT_OPTIONS {
            return Err("custom fq_codel root qdisc options are unsupported".to_owned());
        }
    }
    Ok(kind.to_owned())
}

fn parse_class_counters(value: &Value) -> Result<HashMap<u16, u64>, String> {
    let classes = value
        .as_array()
        .ok_or_else(|| "tc class counter response must be an array".to_owned())?;
    let mut counters = HashMap::new();
  
    for class in classes {
        let Some(class_id) = class.get("classid").and_then(Value::as_str) else {
            continue;
        };
  
        let Some((_, minor)) = class_id.split_once(':') else {
            continue;
        };
  
        let Ok(tag) = u16::from_str_radix(minor.trim_start_matches("0x"), 16) else {
            continue;
        };
  
        let bytes = class
            .pointer("/stats/bytes")
            .or_else(|| class.pointer("/stats2/basic/bytes"))
            .and_then(Value::as_u64);
        if let Some(bytes) = bytes {
            counters.insert(tag, bytes);
        }
    }
  
    Ok(counters)
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, time::Instant};
    use serde_json::json;
    use super::{
        class_tag, compile_tc_commands, parse_class_counters, parse_root_qdisc, sample_rate,
        TcBackend, TcBaseline,
    };

    #[test]
    fn class_tags_match_the_reserved_mark_bits() {
        assert_eq!(class_tag(1, false), 2);
        assert_eq!(class_tag(1, true), 3);
        assert_eq!(class_tag(1024, true), 2049);
    }

    #[test]
    fn accepts_only_supported_root_qdisc_kinds() {
        assert_eq!(
            parse_root_qdisc("qdisc noqueue 0: root refcnt 2\n").unwrap(),
            "noqueue"
        );
        assert_eq!(
            parse_root_qdisc("qdisc fq_codel 0: root refcnt 2\n").unwrap(),
            "fq_codel"
        );
        assert!(parse_root_qdisc("qdisc fq_codel 0: root refcnt 2 limit 1000p\n").is_err());
        assert!(parse_root_qdisc("qdisc noqueue 10: root refcnt 2\n").is_err());
        assert!(parse_root_qdisc("qdisc mq 0: root\n").is_err());
        assert!(parse_root_qdisc("qdisc htb 2: root\n").is_err());
    }

    #[test]
    fn compiles_upload_and_download_classes_with_directional_fw_marks() {
        let mut policy = crate::policy::Policy::default();
        policy
            .set_limit(
                "aa:bb:cc:dd:ee:01",
                "192.0.2.10".parse().unwrap(),
                crate::policy::BandwidthLimit {
                    upload_rate: "512kbit".parse().unwrap(),
                    download_rate: "1.5mbit".parse().unwrap(),
                },
            )
            .unwrap();
        let commands = compile_tc_commands(&policy, "enp3s0").unwrap();
        assert_eq!(commands.len(), 9);
        assert!(commands.iter().any(|command| {
            command
                .windows(4)
                .any(|window| window == ["class", "add", "dev", "enp3s0"])
                && command.iter().any(|argument| argument == "1:2")
                && command.iter().any(|argument| argument == "512kbit")
        }));
        assert!(commands.iter().any(|command| {
            command.iter().any(|argument| argument == "1:3")
                && command.iter().any(|argument| argument == "1.5mbit")
        }));
        assert!(commands.iter().any(|command| {
            command
                .iter()
                .any(|argument| argument == "0x00200000/0xfff00000")
        }));
        assert!(commands.iter().any(|command| {
            command
                .iter()
                .any(|argument| argument == "0x00300000/0xfff00000")
        }));
    }

    #[test]
    fn parses_json_class_counters_and_reports_delta_rate() {
        let counters = parse_class_counters(&json!([
            {"classid":"1:2", "stats":{"bytes":100}},
            {"classid":"1:3", "stats2":{"basic":{"bytes":200}}}
        ]))
        .unwrap();
        assert_eq!(counters.get(&2), Some(&100));
        assert_eq!(counters.get(&3), Some(&200));

        let now = Instant::now();
        let mut samples = HashMap::new();
        assert_eq!(sample_rate(&mut samples, &counters, 2, now), None);
        
        let next = now + std::time::Duration::from_secs(2);
        let counters = HashMap::from([(2, 1_000_u64)]);
        assert_eq!(sample_rate(&mut samples, &counters, 2, next), Some(3_600));
    }

    #[test]
    fn enforcement_requires_a_configured_interface() {
        let backend = TcBackend::new(None, false).unwrap();
        assert!(backend.preflight_enforcement().is_err());
    }

    #[tokio::test]
    async fn test_backend_captures_and_applies_without_system_tc() {
        let backend = TcBackend::test_backend();
        let baseline = backend.capture_baseline().await.unwrap();
        assert_eq!(
            baseline,
            TcBaseline {
                interface: "test0".to_owned(),
                root_qdisc: "noqueue".to_owned(),
            }
        );
        backend
            .apply(&crate::policy::Policy::default(), Some(&baseline))
            .await
            .unwrap();
    }
}
