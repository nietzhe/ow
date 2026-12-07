use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
};
use serde::{Deserialize, Serialize};
use crate::config::validate_interface_name;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SysctlSnapshot {
    pub interface: String,
    pub ip_forward: String,
    pub interface_send_redirects: String,
    pub all_send_redirects: String,
}

impl SysctlSnapshot {
    pub fn validate(&self) -> Result<(), String> {
        validate_interface_name(&self.interface)?;
        for (name, value) in [
            ("ip_forward", &self.ip_forward),
            ("interface send_redirects", &self.interface_send_redirects),
            ("all send_redirects", &self.all_send_redirects),
        ] {
            if !matches!(value.as_str(), "0" | "1") {
                return Err(format!("saved sysctl {name} value must be 0 or 1"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct SysctlManager {
    root: PathBuf,
    #[cfg(test)]
    skip_changes: bool,
}

impl Default for SysctlManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SysctlManager {
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/proc/sys"),
            #[cfg(test)]
            skip_changes: false,
        }
    }

    #[cfg(test)]
    fn at(root: PathBuf) -> Self {
        Self {
            root,
            #[cfg(test)]
            skip_changes: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn test_backend() -> Self {
        Self {
            root: PathBuf::new(),
            skip_changes: true,
        }
    }

    pub fn capture(&self, interface: &str) -> Result<SysctlSnapshot, String> {
        validate_interface_name(interface)?;
        #[cfg(test)]
        if self.skip_changes {
            return Ok(SysctlSnapshot {
                interface: interface.to_owned(),
                ip_forward: "0".to_owned(),
                interface_send_redirects: "1".to_owned(),
                all_send_redirects: "1".to_owned(),
            });
        }
        let snapshot = SysctlSnapshot {
            interface: interface.to_owned(),
            ip_forward: self.read_value("net/ipv4/ip_forward")?,
            interface_send_redirects: self
                .read_value(&format!("net/ipv4/conf/{interface}/send_redirects"))?,
            all_send_redirects: self.read_value("net/ipv4/conf/all/send_redirects")?,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }

    pub fn enable_forwarding(&self, snapshot: &SysctlSnapshot) -> Result<(), String> {
        snapshot.validate()?;
        #[cfg(test)]
        if self.skip_changes {
            return Ok(());
        }
  
        self.write_value("net/ipv4/ip_forward", "1")?;
        self.write_value(
            &format!("net/ipv4/conf/{}/send_redirects", snapshot.interface),
            "0",
        )?;
  
        self.write_value("net/ipv4/conf/all/send_redirects", "0")?;
        Ok(())
    }

    pub fn restore(&self, snapshot: &SysctlSnapshot) -> Result<(), String> {
        snapshot.validate()?;
        #[cfg(test)]
        if self.skip_changes {
            return Ok(());
        }
  
        let mut failures = Vec::new();
        for (path, value) in [
            (
                "net/ipv4/ip_forward".to_owned(),
                snapshot.ip_forward.as_str(),
            ),
            (
                format!("net/ipv4/conf/{}/send_redirects", snapshot.interface),
                snapshot.interface_send_redirects.as_str(),
            ),
            (
                "net/ipv4/conf/all/send_redirects".to_owned(),
                snapshot.all_send_redirects.as_str(),
            ),
        ] {
            if let Err(error) = self.write_value(&path, value) {
                failures.push(error);
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join("; "))
        }
    }

    fn read_value(&self, relative_path: &str) -> Result<String, String> {
        let path = self.root.join(relative_path);
        let value = fs::read_to_string(&path)
            .map_err(|error| format!("cannot read sysctl {}: {error}", path.display()))?;
        let value = value.trim().to_owned();
  
        if !matches!(value.as_str(), "0" | "1") {
            return Err(format!("unexpected sysctl value at {}", path.display()));
        }
  
        Ok(value)
    }

    fn write_value(&self, relative_path: &str, value: &str) -> Result<(), String> {
        if !matches!(value, "0" | "1") {
            return Err("sysctl value must be 0 or 1".to_owned());
        }
  
        let path = self.root.join(relative_path);
        let result = OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|mut file| file.write_all(format!("{value}\n").as_bytes()));
        result.map_err(|error| format!("cannot write sysctl {}: {error}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };
    use super::SysctlManager;

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn fixture_root() -> PathBuf {
        std::env::temp_dir().join(format!(
            "ow-sysctl-test-{}-{}",
            std::process::id(),
            TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn records_enables_and_restores_only_managed_values() {
        let root = fixture_root();
        let interface_path = root.join("net/ipv4/conf/enp3s0");
        fs::create_dir_all(&interface_path).unwrap();
        fs::create_dir_all(root.join("net/ipv4/conf/all")).unwrap();
        fs::write(root.join("net/ipv4/ip_forward"), "0\n").unwrap();
        fs::write(interface_path.join("send_redirects"), "1\n").unwrap();
        fs::write(root.join("net/ipv4/conf/all/send_redirects"), "1\n").unwrap();

        let manager = SysctlManager::at(root.clone());
        let snapshot = manager.capture("enp3s0").unwrap();
        manager.enable_forwarding(&snapshot).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("net/ipv4/ip_forward"))
                .unwrap()
                .trim(),
            "1"
        );
        assert_eq!(
            fs::read_to_string(interface_path.join("send_redirects"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(root.join("net/ipv4/conf/all/send_redirects"))
                .unwrap()
                .trim(),
            "0"
        );

        manager.restore(&snapshot).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("net/ipv4/ip_forward"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(interface_path.join("send_redirects"))
                .unwrap()
                .trim(),
            "1"
        );
        assert_eq!(
            fs::read_to_string(root.join("net/ipv4/conf/all/send_redirects"))
                .unwrap()
                .trim(),
            "1"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_invalid_saved_values() {
        let snapshot = super::SysctlSnapshot {
            interface: "enp3s0".to_owned(),
            ip_forward: "2".to_owned(),
            interface_send_redirects: "0".to_owned(),
            all_send_redirects: "0".to_owned(),
        };
        assert!(snapshot.validate().is_err());
    }
}
