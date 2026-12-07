use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::Ipv4Addr,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use serde::{Deserialize, Serialize};
use crate::{
    arp::NetworkSnapshot,
    policy::{validate_device_ipv4, MacAddress, Policy},
    tc::TcBaseline,
};

const STATE_SCHEMA_VERSION: u16 = 1;
const MAX_STATE_BYTES: u64 = 8 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceObservation {
    pub ipv4: Ipv4Addr,
    pub last_seen_unix: u64,
    pub ipv6_bypass_possible: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentState {
    pub schema_version: u16,
    pub revision: u64,
    pub policy: Policy,
    #[serde(default)]
    pub tc_baseline: Option<TcBaseline>,
    #[serde(default)]
    pub network_snapshot: Option<NetworkSnapshot>,
    #[serde(default)]
    pub observations: BTreeMap<String, DeviceObservation>,
}

impl Default for PersistentState {
    fn default() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            revision: 0,
            policy: Policy::default(),
            tc_baseline: None,
            network_snapshot: None,
            observations: BTreeMap::new(),
        }
    }
}

impl PersistentState {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != STATE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported state schema version {}",
                self.schema_version
            ));
        }

        self.policy.validate()?;
        if let Some(baseline) = &self.tc_baseline {
            baseline.validate()?;
        }
        
        if let Some(snapshot) = &self.network_snapshot {
            snapshot.validate()?;
        }
        
        if self.observations.len() > self.policy.devices.len() {
            return Err("state contains observations for unknown devices".to_owned());
        }
        
        for (device_id, observation) in &self.observations {
            let mac = device_id.parse::<MacAddress>()?;
            if mac.to_string() != *device_id {
                return Err("observation MAC keys must be canonical lowercase addresses".to_owned());
            }
        
            if !self.policy.devices.contains_key(device_id) {
                return Err("state contains an observation for an untracked device".to_owned());
            }
        
            validate_device_ipv4(observation.ipv4)?;
        }
        
        Ok(())
    }

    pub fn normalize(&mut self) -> Result<(), String> {
        if self.schema_version != STATE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported state schema version {}",
                self.schema_version
            ));
        }
        self.policy.normalize_marks()?;
        self.validate()
    }
}

#[derive(Clone, Debug)]
pub struct StateStore {
    path: PathBuf,
}

impl StateStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn load(&self) -> io::Result<PersistentState> {
        match fs::metadata(&self.path) {
            Ok(metadata) if metadata.len() > MAX_STATE_BYTES => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "state file exceeds 8 MiB",
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(PersistentState::default());
            }
            Err(error) => return Err(error),
        }
        let contents = fs::read(&self.path)?;
        if contents.len() as u64 > MAX_STATE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "state file exceeds 8 MiB",
            ));
        }
        let mut state: PersistentState = serde_json::from_slice(&contents)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        state
            .normalize()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(state)
    }

    pub fn save(&self, state: &PersistentState) -> io::Result<()> {
        state
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let parent = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "state path must have a parent directory",
                )
            })?;
        let file_name = self.path.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "state path must name a file")
        })?;
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary_path = parent.join(format!(
            ".{}.tmp-{}-{sequence}",
            file_name.to_string_lossy(),
            std::process::id()
        ));
        let result = self.write_and_replace(&temporary_path, parent, state);
        if result.is_err() {
            let _ = fs::remove_file(&temporary_path);
        }
        result
    }

    fn write_and_replace(
        &self,
        temporary_path: &Path,
        parent: &Path,
        state: &PersistentState,
    ) -> io::Result<()> {
        let contents = serde_json::to_vec_pretty(state)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(temporary_path)?;
        file.write_all(&contents)?;
        file.sync_all()?;
        drop(file);
        fs::rename(temporary_path, &self.path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        net::Ipv4Addr,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };
    use crate::policy::Policy;
    use super::{PersistentState, StateStore};

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn state_path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "ow-state-test-{}-{}.json",
            std::process::id(),
            TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn saves_atomically_with_private_permissions_and_loads_state() {
        let path = state_path();
        let store = StateStore::new(path.clone());
        let mut policy = Policy::default();
        policy
            .pause_device("aa:bb:cc:dd:ee:01", Ipv4Addr::new(192, 0, 2, 10), true)
            .unwrap();
        let state = PersistentState {
            revision: 1,
            policy,
            ..PersistentState::default()
        };

        store.save(&state).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.revision, 1);
        assert_eq!(loaded.policy.devices.len(), 1);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn migrates_milestone_two_device_state_with_default_limit_and_mark_slot() {
        let path = state_path();
        fs::write(
            &path,
            br#"{"schema_version":1,"revision":4,"policy":{"devices":{"aa:bb:cc:dd:ee:01":{"ipv4":"192.0.2.10","paused":true,"rules":{}}}}}"#,
        )
        .unwrap();
        let loaded = StateStore::new(path.clone()).load().unwrap();
        let device = &loaded.policy.devices["aa:bb:cc:dd:ee:01"];
        assert_eq!(device.mark_slot, 1);
        assert!(device.limit.is_none());
        assert!(loaded.tc_baseline.is_none());
        assert!(loaded.observations.is_empty());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_unknown_fields_and_unsupported_state_versions() {
        let path = state_path();
        fs::write(
            &path,
            br#"{"schema_version":1,"revision":0,"policy":{},"extra":true}"#,
        )
        .unwrap();
        assert!(StateStore::new(path.clone()).load().is_err());
        fs::write(
            &path,
            br#"{"schema_version":9,"revision":0,"policy":{"devices":{}}}"#,
        )
        .unwrap();
        assert!(StateStore::new(path.clone()).load().is_err());
        fs::remove_file(path).unwrap();
    }
}
