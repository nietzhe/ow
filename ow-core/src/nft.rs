use std::process::{Output, Stdio};
use tokio::{io::AsyncWriteExt, process::Command};
use crate::policy::{FilterRule, Policy, Protocol, RuleAction};

const NFT_BINARY: &str = "/usr/sbin/nft";
const TABLE_MARKER: &str = "comment \"managed by ow-core\"";

#[derive(Clone, Debug, Default)]
pub struct NftBackend {
    #[cfg(test)]
    skip_commands: bool,
}

impl NftBackend {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn test_backend() -> Self {
        Self {
            skip_commands: true,
        }
    }

    pub async fn apply(&self, policy: &Policy) -> Result<(), String> {
        policy.validate()?;
        #[cfg(test)]
        if self.skip_commands {
            return Ok(());
        }

        let replace_existing = self.owned_table_exists().await?;
        let ruleset = compile_ruleset(policy, replace_existing)?;
        self.execute(&["-f", "-"], Some(&ruleset)).await?;
        
        Ok(())
    }

    pub async fn cleanup(&self) -> Result<(), String> {
        #[cfg(test)]
        if self.skip_commands {
            return Ok(());
        }

        if !self.owned_table_exists().await? {
            return Ok(());
        }
        self.execute(&["-f", "-"], Some("delete table inet ow\n"))
            .await?;
        
        Ok(())
    }

    async fn owned_table_exists(&self) -> Result<bool, String> {
        let output = self.execute(&["list", "tables"], None).await?;
        let tables = String::from_utf8_lossy(&output.stdout);
        let exists = tables.lines().any(|line| {
            let mut fields = line.split_whitespace();
            fields.next() == Some("table")
                && fields.next() == Some("inet")
                && fields.next() == Some("ow")
        });
        
        if !exists {
            return Ok(false);
        }

        let output = self.execute(&["list", "table", "inet", "ow"], None).await?;
        let definition = String::from_utf8_lossy(&output.stdout);
        if !definition.contains(TABLE_MARKER) {
            return Err("table inet ow exists but is not owned by ow-core".to_owned());
        }
        
        Ok(true)
    }

    async fn execute(&self, arguments: &[&str], input: Option<&str>) -> Result<Output, String> {
        let mut command = Command::new(NFT_BINARY);
        command
            .args(arguments)
            .kill_on_drop(true)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        
        if input.is_some() {
            command.stdin(Stdio::piped());
        } else {
            command.stdin(Stdio::null());
        }

        let mut child = command
            .spawn()
            .map_err(|error| format!("cannot execute {NFT_BINARY}: {error}"))?;
        
        if let Some(input) = input {
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| "could not open nft stdin".to_owned())?;
            stdin
                .write_all(input.as_bytes())
                .await
                .map_err(|error| format!("cannot write nft input: {error}"))?;
        }
        let output = child
            .wait_with_output()
            .await
            .map_err(|error| format!("cannot wait for nft: {error}"))?;
        
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            let detail: String = detail.trim().chars().take(512).collect();
            return Err(if detail.is_empty() {
                format!("{NFT_BINARY} exited with {}", output.status)
            } else {
                format!("{NFT_BINARY} failed: {detail}")
            });
        }
        Ok(output)
    }
}

pub fn compile_ruleset(policy: &Policy, replace_existing: bool) -> Result<String, String> {
    policy.validate()?;
    let mut script = String::new();
    
    if replace_existing {
        script.push_str("delete table inet ow\n");
    }
    
    script.push_str("add table inet ow { comment \"managed by ow-core\"; }\n");
    script.push_str("add set inet ow ow_limited_ips { type ipv4_addr; }\n");
    script.push_str("add map inet ow ow_upload_marks { type ipv4_addr : mark; }\n");
    script.push_str("add map inet ow ow_download_marks { type ipv4_addr : mark; }\n");

    let limited: Vec<_> = policy
        .devices
        .values()
        .filter(|device| device.limit.is_some())
        .collect();
    if !limited.is_empty() {
        let addresses = limited
            .iter()
            .map(|device| device.ipv4.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let upload_marks = limited
            .iter()
            .map(|device| {
                format!(
                    "{} : {:#010x}",
                    device.ipv4,
                    mark_value(device.mark_slot, false)
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let download_marks = limited
            .iter()
            .map(|device| {
                format!(
                    "{} : {:#010x}",
                    device.ipv4,
                    mark_value(device.mark_slot, true)
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        script.push_str(&format!(
            "add element inet ow ow_limited_ips {{ {addresses} }}\n"
        ));
        script.push_str(&format!(
            "add element inet ow ow_upload_marks {{ {upload_marks} }}\n"
        ));
        script.push_str(&format!(
            "add element inet ow ow_download_marks {{ {download_marks} }}\n"
        ));
    }
    script.push_str(
        "add chain inet ow forward { type filter hook forward priority 10; policy accept; }\n",
    );

    if !limited.is_empty() {
        script.push_str(
            "add rule inet ow forward ip saddr @ow_limited_ips meta mark set ((meta mark & 0x000fffff) | (ip saddr map @ow_upload_marks))\n",
        );
        script.push_str(
            "add rule inet ow forward ip daddr @ow_limited_ips meta mark set ((meta mark & 0x000fffff) | (ip daddr map @ow_download_marks))\n",
        );
    }

    for device in policy.devices.values().filter(|device| device.paused) {
        script.push_str(&format!(
            "add rule inet ow forward ip saddr {} counter drop\n",
            device.ipv4
        ));
        script.push_str(&format!(
            "add rule inet ow forward ip daddr {} counter drop\n",
            device.ipv4
        ));
    }

    for action in [RuleAction::Allow, RuleAction::Block] {
        for device in policy.devices.values() {
            for rule in device.rules.values().filter(|rule| rule.action == action) {
                append_rule_pair(&mut script, device.ipv4, rule)?;
            }
        }
    }
    Ok(script)
}

pub fn mark_value(mark_slot: u16, download: bool) -> u32 {
    (u32::from(mark_slot) * 2 + u32::from(download)) << 20
}

fn append_rule_pair(
    script: &mut String,
    device_ip: std::net::Ipv4Addr,
    rule: &FilterRule,
) -> Result<(), String> {
    rule.validate()?;
    for outbound in [true, false] {
        let mut expressions = vec![format!(
            "ip {} {device_ip}",
            if outbound { "saddr" } else { "daddr" }
        )];
    
        match rule.protocol {
            Protocol::Tcp | Protocol::Udp => {
                let port = rule
                    .port
                    .ok_or_else(|| "transport rule is missing its port".to_owned())?;
                expressions.push(format!("meta l4proto {}", rule.protocol.nft_name()));
                expressions.push(format!(
                    "{} {} {port}",
                    rule.protocol.nft_name(),
                    if outbound { "dport" } else { "sport" }
                ));
            }
            Protocol::Icmp => expressions.push("meta l4proto icmp".to_owned()),
        }
    
        if let Some(destination) = rule.destination {
            expressions.push(format!(
                "ip {} {destination}",
                if outbound { "daddr" } else { "saddr" }
            ));
        }
        script.push_str(&format!(
            "add rule inet ow forward {} counter {}\n",
            expressions.join(" "),
            rule.action.verdict()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, str::FromStr};
    use crate::policy::{BandwidthLimit, FilterRule, Ipv4Cidr, Policy, Protocol, Rate, RuleAction};
    use super::{compile_ruleset, mark_value};

    #[test]
    fn compiles_isolated_table_and_bidirectional_device_rules() {
        let mut policy = Policy::default();
        policy
            .set_rule(
                "aa:bb:cc:dd:ee:01",
                Ipv4Addr::new(192, 0, 2, 10),
                "block-quic",
                FilterRule {
                    action: RuleAction::Block,
                    protocol: Protocol::Udp,
                    port: Some(443),
                    destination: Some(Ipv4Cidr::from_str("198.51.100.0/24").unwrap()),
                },
            )
            .unwrap();

        let script = compile_ruleset(&policy, false).unwrap();
        assert!(script.starts_with("add table inet ow"));
        assert!(script.contains("hook forward priority 10; policy accept"));
        assert!(script.contains(
            "ip saddr 192.0.2.10 meta l4proto udp udp dport 443 ip daddr 198.51.100.0/24 counter drop"
        ));
        assert!(script.contains(
            "ip daddr 192.0.2.10 meta l4proto udp udp sport 443 ip saddr 198.51.100.0/24 counter drop"
        ));
        assert!(!script.contains("flush ruleset"));
    }

    #[test]
    fn replaces_only_the_managed_table_and_places_pause_before_rules() {
        let mut policy = Policy::default();
        policy
            .pause_device("aa:bb:cc:dd:ee:01", Ipv4Addr::new(192, 0, 2, 10), true)
            .unwrap();
        let script = compile_ruleset(&policy, true).unwrap();
        assert!(script.starts_with("delete table inet ow\nadd table inet ow"));
        assert!(script.contains("ip saddr 192.0.2.10 counter drop"));
        assert!(script.contains("ip daddr 192.0.2.10 counter drop"));
        assert!(!script.contains("delete table inet filter"));
    }

    #[test]
    fn limited_devices_get_directional_marks_and_preserve_existing_low_mark_bits() {
        let mut policy = Policy::default();
        policy
            .set_limit(
                "aa:bb:cc:dd:ee:01",
                Ipv4Addr::new(192, 0, 2, 10),
                BandwidthLimit {
                    upload_rate: "512kbit".parse::<Rate>().unwrap(),
                    download_rate: "1.5mbit".parse::<Rate>().unwrap(),
                },
            )
            .unwrap();

        let script = compile_ruleset(&policy, false).unwrap();
        assert_eq!(mark_value(1, false), 0x0020_0000);
        assert_eq!(mark_value(1, true), 0x0030_0000);
        assert!(script.contains("ow_upload_marks { type ipv4_addr : mark; }"));
        assert!(script.contains("192.0.2.10 : 0x00200000"));
        assert!(script.contains("192.0.2.10 : 0x00300000"));
        assert!(script.contains("meta mark & 0x000fffff"));
    }

    #[test]
    fn generated_policy_contains_only_validated_literals() {
        let mut policy = Policy::default();
        policy
            .set_rule(
                "aa:bb:cc:dd:ee:01",
                Ipv4Addr::new(192, 0, 2, 10),
                "safe-id",
                FilterRule {
                    action: RuleAction::Allow,
                    protocol: Protocol::Tcp,
                    port: Some(80),
                    destination: None,
                },
            )
            .unwrap();
        let script = compile_ruleset(&policy, false).unwrap();
        assert!(!script.contains("safe-id"));
        assert!(!script.contains("; delete"));
    }
}
