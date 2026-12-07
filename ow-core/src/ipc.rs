use std::{
    collections::HashSet,
    io,
    mem::size_of,
    net::Ipv4Addr,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    signal::unix::{signal, SignalKind},
    sync::{mpsc, Mutex},
    task::JoinSet,
    time::{interval, timeout, MissedTickBehavior},
};

use crate::{
    arp::{ArpBackend, NetworkSnapshot},
    config::Config,
    nft::NftBackend,
    policy::{BandwidthLimit, FilterRule, Ipv4Cidr, Policy, Protocol, Rate, RuleAction},
    power,
    reconcile::{is_stale, policy_ip_updates, unique_observed_ipv4, OBSERVATION_REFRESH_SECS},
    state::{DeviceObservation, PersistentState, StateStore},
    sysctl::SysctlManager,
    tc::TcBackend,
};

pub const PROTOCOL_VERSION: u16 = 1;
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const RECONCILE_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RpcRequest {
    jsonrpc: String,
    ow_version: u16,
    method: String,
    id: Value,
    #[serde(default)]
    params: Option<Value>,
}

#[derive(Debug)]
enum Frame {
    Line(Vec<u8>),
    Eof,
    Unterminated,
    TooLarge,
}

struct SocketPathGuard(PathBuf);

impl Drop for SocketPathGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_second: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(rate_per_second: u32, burst: u32) -> Self {
        Self {
            tokens: f64::from(burst),
            capacity: f64::from(burst),
            refill_per_second: f64::from(rate_per_second),
            last_refill: Instant::now(),
        }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.refill_per_second).min(self.capacity);
        
        if self.tokens < 1.0 {
            return false;
        }
        
        self.tokens -= 1.0;
        true
    }
}

#[derive(Clone)]
struct ControlPlane {
    state: Arc<Mutex<PersistentState>>,
    store: StateStore,
    nft: NftBackend,
    tc: TcBackend,
    arp: ArpBackend,
    sysctl: SysctlManager,
    lan_interface: Option<String>,
    suspended: Arc<AtomicBool>,
}

#[derive(Debug)]
enum UpdateError {
    Invalid(String),
    Internal(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceParams {
    device_id: String,
    ipv4: Ipv4Addr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSetParams {
    device_id: String,
    ipv4: Ipv4Addr,
    rule_id: String,
    action: RuleAction,
    protocol: Protocol,
    port: Option<u16>,
    destination: Option<Ipv4Cidr>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleClearParams {
    device_id: String,
    ipv4: Ipv4Addr,
    rule_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitSetParams {
    device_id: String,
    ipv4: Ipv4Addr,
    upload_rate: Rate,
    download_rate: Rate,
}

impl ControlPlane {
    async fn load(config: &Config, allow_wireless: bool) -> Result<Self, String> {
        let store = StateStore::new(config.state_path.clone());
        let mut state = store
            .load()
            .map_err(|error| format!("cannot load state: {error}"))?;
        let tc = TcBackend::new(config.lan_interface.clone(), allow_wireless)?;
        let arp = ArpBackend::new(config.lan_interface.clone())?;
        let sysctl = SysctlManager::new();
        let nft = NftBackend::new();

        let network_restore = match state.network_snapshot.as_ref() {
            Some(snapshot) => restore_network_snapshot(&arp, &sysctl, snapshot).await,
            None => Ok(()),
        };
        let nft_cleanup = nft.cleanup().await;
        let tc_restore = tc.restore(state.tc_baseline.as_ref()).await;
        let recovery_failures = [network_restore, nft_cleanup, tc_restore]
            .into_iter()
            .filter_map(Result::err)
            .collect::<Vec<_>>();
        
        if !recovery_failures.is_empty() {
            return Err(recovery_failures.join("; "));
        }
        
        state.network_snapshot = None;
        if !state.policy.has_limits() {
            state.tc_baseline = None;
        }

        if !state.policy.devices.is_empty() {
            tc.preflight_enforcement()?;
            
            let discovered = arp.scan_for_reconciliation().await?;
            let (updates, conflicts) = policy_ip_updates(&state.policy, &discovered);
            
            for device_id in conflicts {
                eprintln!("ow-core: startup reconciliation skipped ambiguous MAC {device_id}");
            }
            
            if !updates.is_empty() {
                state
                    .policy
                    .reconcile_ips(&updates)
                    .map_err(|error| format!("cannot reconcile saved device addresses: {error}"))?;
                state.revision = state.revision.checked_add(1).ok_or_else(|| {
                    "state revision overflow during startup reconciliation".to_owned()
                })?;
            }
            
            let interface = config
                .lan_interface
                .as_deref()
                .ok_or_else(|| "set lan_interface before applying a device policy".to_owned())?;
            let sysctl_snapshot = sysctl.capture(interface)?;
            state.network_snapshot = Some(arp.prepare(&state.policy, sysctl_snapshot).await?);
        }
        record_verified_targets(&mut state, unix_now());
        
        if state.policy.has_limits() && state.tc_baseline.is_none() {
            state.tc_baseline = Some(tc.capture_baseline().await?);
        }
        
        state.validate()?;
        store
            .save(&state)
            .map_err(|error| format!("cannot save state: {error}"))?;

        let setup = async {
            if let Some(snapshot) = &state.network_snapshot {
                sysctl.enable_forwarding(&snapshot.sysctls)?;
            }
        
            if state.policy.has_limits() {
                tc.apply(&state.policy, state.tc_baseline.as_ref()).await?;
            }
            nft.apply(&state.policy).await?;
        
            if let Some(snapshot) = &state.network_snapshot {
                arp.redirect(snapshot).await?;
            }
        
            Ok::<(), String>(())
        }
        .await;
        if let Err(error) = setup {
            if let Some(snapshot) = &state.network_snapshot {
                if let Err(restore_error) = restore_network_snapshot(&arp, &sysctl, snapshot).await
                {
                    eprintln!("ow-core: startup network rollback failed: {restore_error}");
                }
            }
            
            if let Err(restore_error) = tc.restore(state.tc_baseline.as_ref()).await {
                eprintln!("ow-core: startup tc rollback failed: {restore_error}");
            }
            
            if let Err(cleanup_error) = nft.cleanup().await {
                eprintln!("ow-core: startup nft cleanup failed: {cleanup_error}");
            }
            
            return Err(error);
        }
        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            store,
            nft,
            tc,
            arp,
            sysctl,
            lan_interface: config.lan_interface.clone(),
            suspended: Arc::new(AtomicBool::new(false)),
        })
    }

    async fn update<F>(&self, change: F) -> Result<PersistentState, UpdateError>
    where
        F: FnOnce(&mut Policy) -> Result<(), String>,
    {
        let mut state = self.state.lock().await;
        if self.suspended.load(Ordering::SeqCst) {
            return Err(UpdateError::Internal(
                "policy updates are unavailable while the host is suspended".to_owned(),
            ));
        }
        
        let old_network = state.network_snapshot.clone();
        let mut next = state.clone();
        
        change(&mut next.policy).map_err(UpdateError::Invalid)?;
        next.policy
            .normalize_marks()
            .map_err(UpdateError::Invalid)?;
        next.revision = state
            .revision
            .checked_add(1)
            .ok_or_else(|| UpdateError::Internal("state revision overflow".to_owned()))?;
        
        if !next.policy.devices.is_empty() {
            self.tc
                .preflight_enforcement()
                .map_err(UpdateError::Internal)?;
        }
        
        let tc_changed = tc_configuration_changed(&state.policy, &next.policy);
        if tc_changed && next.policy.has_limits() && next.tc_baseline.is_none() {
            next.tc_baseline = Some(
                self.tc
                    .capture_baseline()
                    .await
                    .map_err(UpdateError::Internal)?,
            );
        }

        if let Some(snapshot) = old_network.as_ref() {
            if let Err(error) = restore_network_snapshot(&self.arp, &self.sysctl, snapshot).await {
                if let Err(rollback_error) =
                    activate_network_snapshot(&self.arp, &self.sysctl, snapshot).await
                {
                    eprintln!("ow-core: could not reactivate old network state: {rollback_error}");
                }
                return Err(UpdateError::Internal(error));
            }
        }
        next.network_snapshot = if next.policy.devices.is_empty() {
            None
        } else {
            let prepared = async {
                let interface = self.lan_interface.as_deref().ok_or_else(|| {
                    "set lan_interface before applying a device policy".to_owned()
                })?;
        
                let sysctls = self.sysctl.capture(interface)?;
                self.arp.prepare(&next.policy, sysctls).await
            }
            .await;
            match prepared {
                Ok(snapshot) => Some(snapshot),
                Err(error) => {
                    if let Some(snapshot) = old_network.as_ref() {
                        if let Err(rollback_error) =
                            activate_network_snapshot(&self.arp, &self.sysctl, snapshot).await
                        {
                            eprintln!(
                                "ow-core: could not reactivate old network state: {rollback_error}"
                            );
                        }
                    }
                    return Err(UpdateError::Internal(error));
                }
            }
        };
        record_verified_targets(&mut next, unix_now());
        
        if let Err(error) = next.validate() {
            if let Some(snapshot) = old_network.as_ref() {
                if let Err(rollback_error) =
                    activate_network_snapshot(&self.arp, &self.sysctl, snapshot).await
                {
                    eprintln!("ow-core: could not reactivate old network state: {rollback_error}");
                }
            }
            return Err(UpdateError::Invalid(error));
        }
        
        if let Err(error) = self.store.save(&next) {
            if let Some(snapshot) = old_network.as_ref() {
                if let Err(rollback_error) =
                    activate_network_snapshot(&self.arp, &self.sysctl, snapshot).await
                {
                    eprintln!("ow-core: could not reactivate old network state: {rollback_error}");
                }
            }
        
            return Err(UpdateError::Internal(format!(
                "cannot persist state: {error}"
            )));
        }

        let apply_result = async {
            if let Some(snapshot) = &next.network_snapshot {
                self.sysctl.enable_forwarding(&snapshot.sysctls)?;
            }
        
            if tc_changed {
                self.tc
                    .apply(&next.policy, next.tc_baseline.as_ref())
                    .await?;
            }
        
            self.nft.apply(&next.policy).await?;
            if let Some(snapshot) = &next.network_snapshot {
                self.arp.redirect(snapshot).await?;
            }
        
            Ok::<(), String>(())
        }
        .await;
        if let Err(error) = apply_result {
            if let Some(snapshot) = &next.network_snapshot {
                if let Err(rollback_error) =
                    restore_network_snapshot(&self.arp, &self.sysctl, snapshot).await
                {
                    eprintln!("ow-core: cannot roll back new network state: {rollback_error}");
                }
            }
        
            if let Some(snapshot) = old_network.as_ref() {
                if let Err(rollback_error) =
                    activate_network_snapshot(&self.arp, &self.sysctl, snapshot).await
                {
                    eprintln!("ow-core: cannot restore previous network state: {rollback_error}");
                }
            }
        
            if tc_changed {
                let rollback_baseline = state.tc_baseline.as_ref().or(next.tc_baseline.as_ref());
                if let Err(rollback_error) = self.tc.apply(&state.policy, rollback_baseline).await {
                    eprintln!("ow-core: cannot roll back tc policy: {rollback_error}");
                }
            }
        
            if let Err(rollback_error) = self.nft.apply(&state.policy).await {
                eprintln!("ow-core: cannot roll back nft policy: {rollback_error}");
            }
        
            if let Err(rollback_error) = self.store.save(&state) {
                eprintln!("ow-core: cannot roll back state file: {rollback_error}");
            }
        
            return Err(UpdateError::Internal(error));
        }

        let mut committed = next;
        if !committed.policy.has_limits() && committed.tc_baseline.is_some() {
            let mut cleared_baseline = committed.clone();
            cleared_baseline.tc_baseline = None;
            match self.store.save(&cleared_baseline) {
                Ok(()) => committed = cleared_baseline,
                Err(error) => {
                    eprintln!("ow-core: could not clear restored tc baseline from state: {error}");
                }
            }
        }
        *state = committed.clone();
        Ok(committed)
    }

    async fn status(&self) -> Value {
        let state = self.state.lock().await.clone();
        let suspended = self.suspended.load(Ordering::SeqCst);
        let (measurements, measurement_error) = if suspended {
            (
                Default::default(),
                Some("traffic enforcement is suspended".to_owned()),
            )
        } else {
            match self.tc.measured_rates(&state.policy).await {
                Ok(measurements) => (measurements, None),
                Err(error) => (Default::default(), Some(error)),
            }
        };
        
        let now = unix_now();
        let devices: Vec<_> = state
            .policy
            .devices
            .iter()
            .map(|(device_id, policy)| {
                let observation = state.observations.get(device_id);
                let stale = is_stale(observation.map(|item| item.last_seen_unix), now);
                let limit = policy.limit.map(|limit| {
                    let measured = measurements.get(device_id).copied().unwrap_or_default();
                    json!({
                        "upload_rate": limit.upload_rate,
                        "download_rate": limit.download_rate,
                        "measured_upload_bps": measured.upload_bps,
                        "measured_download_bps": measured.download_bps
                    })
                });
                let identity_matches = observation.is_some_and(|item| item.ipv4 == policy.ipv4);
                let enforced = !suspended
                    && identity_matches
                    && state.network_snapshot.as_ref().is_some_and(|snapshot| {
                        snapshot
                            .targets
                            .iter()
                            .any(|target| target.ipv4 == policy.ipv4 && target.mac == *device_id)
                    });
                json!({
                    "device_id": device_id,
                    "ipv4": policy.ipv4,
                    "paused": policy.paused,
                    "rules": policy.rules.len(),
                    "limit": limit,
                    "enforced": enforced,
                    "stale": stale,
                    "observed_ipv4": observation.map(|item| item.ipv4),
                    "last_seen_unix": observation.map(|item| item.last_seen_unix),
                    "ipv6_bypass_possible": observation
                        .map(|item| item.ipv6_bypass_possible)
                        .unwrap_or(true),
                    "ipv6_guidance": "IPv6 is not redirected by ow; disable IPv6 on this device if appropriate"
                })
            })
            .collect();
        let enabled = !devices.is_empty();
        json!({
            "service": "ow-core",
            "version": env!("CARGO_PKG_VERSION"),
            "protocol_version": PROTOCOL_VERSION,
            "state": if suspended { "suspended" } else if enabled { "active" } else { "idle" },
            "enforcement_enabled": enabled && !suspended,
            "network_enforcement_active": state.network_snapshot.is_some() && !suspended,
            "revision": state.revision,
            "tc_measurement_error": measurement_error,
            "devices": devices
        })
    }

    async fn discover(&self) -> Result<Value, String> {
        let devices = self.arp.discover().await?;
        serde_json::to_value(json!({"devices": devices}))
            .map_err(|error| format!("cannot encode discovery result: {error}"))
    }

    async fn reconcile(&self) -> Result<(), String> {
        if self.suspended.load(Ordering::SeqCst) {
            return Ok(());
        }
        
        let policy = self.state.lock().await.policy.clone();
        if policy.devices.is_empty() {
            return Ok(());
        }
        
        let discovered = self.arp.scan_for_reconciliation().await?;
        let ipv6_neighbors = match self.arp.global_ipv6_neighbor_macs().await {
            Ok(neighbors) => Some(neighbors),
            Err(error) => {
                eprintln!("ow-core: IPv6 neighbor status unavailable: {error}");
                None
            }
        };
        
        let (updates, conflicts) = policy_ip_updates(&policy, &discovered);
        for device_id in conflicts {
            eprintln!(
                "ow-core: cannot reconcile {device_id}: multiple IPv4 addresses answered for its MAC"
            );
        }
        
        if !updates.is_empty() {
            let updates_for_policy = updates.clone();
            if let Err(error) = self
                .update(move |policy| policy.reconcile_ips(&updates_for_policy))
                .await
            {
                let detail = match error {
                    UpdateError::Invalid(message) | UpdateError::Internal(message) => message,
                };
                eprintln!("ow-core: DHCP address reconciliation failed: {detail}");
            }
        }
        self.record_observations(&discovered, ipv6_neighbors).await
    }

    async fn record_observations(
        &self,
        discovered: &[crate::arp::DiscoveredDevice],
        ipv6_neighbors: Option<HashSet<String>>,
    ) -> Result<(), String> {
        let (addresses, conflicts) = unique_observed_ipv4(discovered);
        let conflict_set: HashSet<_> = conflicts.into_iter().collect();
        let mut state = self.state.lock().await;
        let mut next = state.clone();
        let tracked: HashSet<_> = next.policy.devices.keys().cloned().collect();
        next.observations
            .retain(|device_id, _| tracked.contains(device_id));
        let now = unix_now();
        let mut changed = next.observations.len() != state.observations.len();
        
        for (device_id, policy) in &next.policy.devices {
            let ipv4 = if conflict_set.contains(device_id) {
                None
            } else {
                addresses.get(device_id)
            };
        
            let had_observation = next.observations.contains_key(device_id);
            if !had_observation && ipv4.is_none() {
                continue;
            }
        
            let observation = next
                .observations
                .entry(device_id.clone())
                .or_insert_with(|| DeviceObservation {
                    ipv4: *ipv4.expect("new observations require an IPv4 sighting"),
                    last_seen_unix: now,
                    ipv6_bypass_possible: true,
                });
            if !had_observation {
                changed = true;
            }
        
            let ipv6_bypass_possible = ipv6_neighbors
                .as_ref()
                .map(|neighbors| neighbors.contains(device_id))
                .unwrap_or(true);
        
            if observation.ipv6_bypass_possible != ipv6_bypass_possible {
                observation.ipv6_bypass_possible = ipv6_bypass_possible;
                changed = true;
            }
            if let Some(ipv4) = ipv4 {
                let address_changed = observation.ipv4 != *ipv4;
                if address_changed {
                    observation.ipv4 = *ipv4;
                    changed = true;
                }
        
                if now.saturating_sub(observation.last_seen_unix) >= OBSERVATION_REFRESH_SECS {
                    observation.last_seen_unix = now;
                    changed = true;
                }
        
                if policy.ipv4 != *ipv4 && address_changed {
                    eprintln!(
                        "ow-core: observed {device_id} at {ipv4}, but its policy is still assigned to {}",
                        policy.ipv4
                    );
                }
            }
        }
        if changed {
            self.store
                .save(&next)
                .map_err(|error| format!("cannot persist reconciliation observations: {error}"))?;
            *state = next;
        }
        Ok(())
    }

    async fn refresh_redirects(&self) -> Result<(), String> {
        if self.suspended.load(Ordering::SeqCst) {
            return Ok(());
        }
        
        let state = self.state.lock().await;
        if self.suspended.load(Ordering::SeqCst) {
            return Ok(());
        }
        
        if let Some(snapshot) = &state.network_snapshot {
            self.arp.redirect(snapshot).await?;
        }
        
        Ok(())
    }

    async fn suspend(&self) -> Result<(), String> {
        let state = self.state.lock().await;
        self.suspended.store(true, Ordering::SeqCst);
        let mut failures = Vec::new();
        
        if let Some(snapshot) = &state.network_snapshot {
            if let Err(error) = restore_network_snapshot(&self.arp, &self.sysctl, snapshot).await {
                failures.push(format!("network restore: {error}"));
            }
        }
        
        if let Err(error) = self.tc.restore(state.tc_baseline.as_ref()).await {
            failures.push(format!("tc restore: {error}"));
        }
        
        if let Err(error) = self.nft.cleanup().await {
            failures.push(format!("nft cleanup: {error}"));
        }
        
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join("; "))
        }
    }

    async fn resume(&self) -> Result<(), String> {
        let state = self.state.lock().await;
        if !self.suspended.load(Ordering::SeqCst) {
            return Ok(());
        }
        
        let result = async {
            if let Some(snapshot) = &state.network_snapshot {
                self.sysctl.enable_forwarding(&snapshot.sysctls)?;
            }
        
            if state.policy.has_limits() {
                self.tc
                    .apply(&state.policy, state.tc_baseline.as_ref())
                    .await?;
            }
        
            self.nft.apply(&state.policy).await?;
            if let Some(snapshot) = &state.network_snapshot {
                self.arp.redirect(snapshot).await?;
            }
        
            Ok::<(), String>(())
        }
        .await;
        if let Err(error) = result {
            if let Some(snapshot) = &state.network_snapshot {
                let _ = restore_network_snapshot(&self.arp, &self.sysctl, snapshot).await;
            }
        
            let _ = self.tc.restore(state.tc_baseline.as_ref()).await;
            let _ = self.nft.cleanup().await;
        
            return Err(error);
        }
        self.suspended.store(false, Ordering::SeqCst);
        Ok(())
    }

    async fn cleanup(&self) -> Result<(), String> {
        let mut state = self.state.lock().await;
        self.suspended.store(true, Ordering::SeqCst);
        
        let network_result = if let Some(snapshot) = &state.network_snapshot {
            restore_network_snapshot(&self.arp, &self.sysctl, snapshot).await
        } else {
            Ok(())
        };
        
        let tc_result = self.tc.restore(state.tc_baseline.as_ref()).await;
        let nft_result = self.nft.cleanup().await;
        
        if network_result.is_ok() && state.network_snapshot.is_some() {
            state.network_snapshot = None;
            if let Err(error) = self.store.save(&state) {
                eprintln!("ow-core: could not clear restored network snapshot: {error}");
            }
        }
        
        let failures = [network_result, tc_result, nft_result]
            .into_iter()
            .filter_map(Result::err)
            .collect::<Vec<_>>();
        
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join("; "))
        }
    }
}

async fn restore_network_snapshot(
    arp: &ArpBackend,
    sysctl: &SysctlManager,
    snapshot: &NetworkSnapshot,
) -> Result<(), String> {
    let arp_result = arp.restore(snapshot).await;
    let sysctl_result = sysctl.restore(&snapshot.sysctls);
    
    match (arp_result, sysctl_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(arp), Ok(())) => Err(arp),
        (Ok(()), Err(sysctl)) => Err(sysctl),
        (Err(arp), Err(sysctl)) => Err(format!("{arp}; sysctl restore also failed: {sysctl}")),
    }
}

async fn activate_network_snapshot(
    arp: &ArpBackend,
    sysctl: &SysctlManager,
    snapshot: &NetworkSnapshot,
) -> Result<(), String> {
    sysctl.enable_forwarding(&snapshot.sysctls)?;
    if let Err(error) = arp.redirect(snapshot).await {
        let restore = restore_network_snapshot(arp, sysctl, snapshot).await;
        return Err(match restore {
            Ok(()) => error,
            Err(restore_error) => format!("{error}; rollback failed: {restore_error}"),
        });
    }
    
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn record_verified_targets(state: &mut PersistentState, now: u64) {
    let tracked: HashSet<_> = state.policy.devices.keys().cloned().collect();
    state
        .observations
        .retain(|device_id, _| tracked.contains(device_id));
    let targets = state
        .network_snapshot
        .as_ref()
        .map(|snapshot| snapshot.targets.clone())
        .unwrap_or_default();
    
    for target in targets {
        if !tracked.contains(&target.mac) {
            continue;
        }
    
        let observation = state
            .observations
            .entry(target.mac)
            .or_insert(DeviceObservation {
                ipv4: target.ipv4,
                last_seen_unix: now,
                ipv6_bypass_possible: true,
            });
        observation.ipv4 = target.ipv4;
        observation.last_seen_unix = now;
    }
}

fn tc_configuration_changed(previous: &Policy, next: &Policy) -> bool {
    let signature = |policy: &Policy| {
        policy
            .devices
            .iter()
            .filter_map(|(device_id, device)| {
                device
                    .limit
                    .map(|limit| (device_id.clone(), device.mark_slot, limit))
            })
            .collect::<Vec<_>>()
    };
    
    signature(previous) != signature(next)
}

pub async fn restore_all(config: Config) -> io::Result<()> {
    let store = StateStore::new(config.state_path.clone());
    let mut state = store.load()?;
    let arp = ArpBackend::new(config.lan_interface.clone()).map_err(io::Error::other)?;
    let sysctl = SysctlManager::new();
    let tc = TcBackend::new(config.lan_interface.clone(), false).map_err(io::Error::other)?;
    let nft = NftBackend::new();

    let network_result = if let Some(snapshot) = &state.network_snapshot {
        restore_network_snapshot(&arp, &sysctl, snapshot).await
    } else {
        Ok(())
    };
    
    let tc_result = tc.restore(state.tc_baseline.as_ref()).await;
    let nft_result = nft.cleanup().await;
    let mut failures = [
        network_result.as_ref().err(),
        tc_result.as_ref().err(),
        nft_result.as_ref().err(),
    ]
    .into_iter()
    .flatten()
    .cloned()
    .collect::<Vec<_>>();
    
    if network_result.is_ok() && state.network_snapshot.is_some() {
        state.network_snapshot = None;
        if let Err(error) = store.save(&state) {
            failures.push(format!("cannot save restored state: {error}"));
        }
    }
    
    if failures.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(failures.join("; ")))
    }
}

pub async fn run(config: Config, allow_wireless: bool) -> io::Result<()> {
    let (listener, _socket_guard) = bind_socket(&config.socket_path).await?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let control = ControlPlane::load(&config, allow_wireless)
        .await
        .map_err(io::Error::other)?;
    let mut power_events = Some(power::subscribe_prepare_for_sleep());
    let mut redirect_refresh = interval(Duration::from_secs(1));
    redirect_refresh.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut reconciliation = interval(RECONCILE_INTERVAL);
    reconciliation.set_missed_tick_behavior(MissedTickBehavior::Skip);
    eprintln!("ow-core: listening on {}", config.socket_path.display());

    let mut connections = JoinSet::new();
    let mut redirect_failures = 0_u8;
    let mut accept_error = None;
    loop {
        tokio::select! {
            _ = sigint.recv() => break,
            _ = sigterm.recv() => break,
            event = next_power_event(&mut power_events) => {
                match event {
                    Some(true) => if let Err(error) = control.suspend().await {
                        eprintln!("ow-core: suspend restoration failed: {error}");
                    },
                    Some(false) => if let Err(error) = control.resume().await {
                        eprintln!("ow-core: resume enforcement failed: {error}");
                    },
                    None => power_events = None,
                }
            }
            _ = redirect_refresh.tick() => {
                match control.refresh_redirects().await {
                    Ok(()) => redirect_failures = 0,
                    Err(error) => {
                        redirect_failures = redirect_failures.saturating_add(1);
                        eprintln!("ow-core: ARP redirect refresh failed ({redirect_failures}/3): {error}");
                        if redirect_failures >= 3 {
                            if let Err(restore_error) = control.suspend().await {
                                eprintln!("ow-core: dead-man restoration failed: {restore_error}");
                            } else {
                                eprintln!("ow-core: redirect loop stalled; enforcement restored and suspended");
                            }
                            redirect_failures = 0;
                        }
                    }
                }
            }
            _ = reconciliation.tick() => {
                if let Err(error) = control.reconcile().await {
                    eprintln!("ow-core: device reconciliation failed: {error}");
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let connection_config = config.clone();
                        let connection_control = control.clone();
                        connections.spawn(async move {
                            if let Err(error) = serve_connection(stream, connection_config, connection_control).await {
                                if error.kind() != io::ErrorKind::PermissionDenied
                                    && error.kind() != io::ErrorKind::ConnectionReset
                                    && error.kind() != io::ErrorKind::BrokenPipe
                                {
                                    eprintln!("ow-core: IPC connection ended: {error}");
                                }
                            }
                        });
                    }
    
                    Err(error) => {
                        accept_error = Some(error);
                        break;
                    }
                }
            }
    
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    eprintln!("ow-core: IPC task failed: {error}");
                }
            }
        }
    }

    connections.abort_all();
    while connections.join_next().await.is_some() {}
    let cleanup_result = control.cleanup().await.map_err(io::Error::other);
    eprintln!("ow-core: control socket stopped");
    match (accept_error, cleanup_result) {
        (Some(accept_error), Err(cleanup_error)) => Err(io::Error::other(format!(
            "{accept_error}; control-plane cleanup failed: {cleanup_error}"
        ))),
        (Some(accept_error), Ok(())) => Err(accept_error),
        (None, cleanup_result) => cleanup_result,
    }
}

async fn next_power_event(events: &mut Option<mpsc::Receiver<bool>>) -> Option<bool> {
    match events {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}

async fn bind_socket(path: &Path) -> io::Result<(UnixListener, SocketPathGuard)> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control socket path must be absolute",
        ));
    }
    remove_stale_socket(path).await?;
    
    let listener = UnixListener::bind(path)?;
    let guard = SocketPathGuard(path.to_owned());
    
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok((listener, guard))
}

async fn remove_stale_socket(path: &Path) -> io::Result<()> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };

    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "refusing to replace a non-socket control path",
        ));
    }
    
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to replace a control socket owned by another user",
        ));
    }

    match UnixStream::connect(path).await {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "another ow-core instance is already listening",
        )),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) =>
        {
            std::fs::remove_file(path)
        }
        Err(error) => Err(error),
    }
}

async fn serve_connection(
    stream: UnixStream,
    config: Config,
    control: ControlPlane,
) -> io::Result<()> {
    if !peer_is_allowed(&stream, &config)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "IPC peer is not authorized",
        ));
    }

    let mut bucket = TokenBucket::new(config.requests_per_second, config.rate_limit_burst);
    let (read_half, write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut writer = write_half;

    loop {
        let frame = match timeout(
            READ_TIMEOUT,
            read_frame(&mut reader, config.max_request_bytes),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => return Ok(()),
        };

        match frame {
            Frame::Eof => return Ok(()),
            Frame::Unterminated => {
                write_error(
                    &mut writer,
                    Value::Null,
                    -32600,
                    "request must end with newline",
                )
                .await?;
                return Ok(());
            }
            Frame::TooLarge => {
                write_error(
                    &mut writer,
                    Value::Null,
                    -32600,
                    "request exceeds size limit",
                )
                .await?;
                return Ok(());
            }
            Frame::Line(line) => {
                if !bucket.take() {
                    let id = recover_id(&line);
                    write_error(
                        &mut writer,
                        id,
                        -32002,
                        "per-connection rate limit exceeded",
                    )
                    .await?;
                    return Ok(());
                }
                let response = handle_request(&line, &control).await;
                writer.write_all(&response).await?;
            }
        }
    }
}

async fn read_frame<R>(reader: &mut R, max_bytes: usize) -> io::Result<Frame>
where
    R: AsyncBufRead + Unpin,
{
    let mut frame = Vec::with_capacity(max_bytes.min(4096));
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(if frame.is_empty() {
                Frame::Eof
            } else {
                Frame::Unterminated
            });
        }

        let newline = available.iter().position(|byte| *byte == b'\n');
        let consumed = newline.map_or(available.len(), |position| position + 1);
        let appended = newline.unwrap_or(consumed);
    
        if frame.len().saturating_add(appended) > max_bytes {
            return Ok(Frame::TooLarge);
        }
        frame.extend_from_slice(&available[..appended]);
        reader.consume(consumed);

        if newline.is_some() {
            if frame.last() == Some(&b'\r') {
                frame.pop();
            }
            return Ok(Frame::Line(frame));
        }
    }
}

fn peer_is_allowed(stream: &UnixStream, config: &Config) -> io::Result<bool> {
    let credentials = stream.peer_cred()?;
    if config.allowed_uids.contains(&credentials.uid())
        || config.allowed_gids.contains(&credentials.gid())
    {
        return Ok(true);
    }

    if config.allowed_gids.is_empty() {
        return Ok(false);
    }

    let mut groups = vec![0 as libc::gid_t; 65_536];
    let mut byte_length = std::mem::size_of_val(groups.as_slice()) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERGROUPS,
            groups.as_mut_ptr().cast(),
            &mut byte_length,
        )
    };
    
    if result != 0 {
        return Ok(false);
    }

    let byte_length = byte_length as usize;
    if byte_length > std::mem::size_of_val(groups.as_slice())
        || !byte_length.is_multiple_of(size_of::<libc::gid_t>())
    {
        return Ok(false);
    }
    
    let group_count = byte_length / size_of::<libc::gid_t>();
    Ok(groups[..group_count]
        .iter()
        .any(|group| config.allowed_gids.contains(group)))
}

async fn handle_request(line: &[u8], control: &ControlPlane) -> Vec<u8> {
    let candidate_id = recover_id(line);
    let request: RpcRequest = match serde_json::from_slice(line) {
        Ok(request) => request,
        Err(_) => {
            let (code, message) = if serde_json::from_slice::<Value>(line).is_err() {
                (-32700, "parse error")
            } else {
                (-32600, "invalid request")
            };
    
            return error_response(candidate_id, code, message);
        }
    };

    if !is_valid_id(&request.id) {
        return error_response(Value::Null, -32600, "id must be a string or number");
    }
    
    if request.jsonrpc != "2.0" {
        return error_response(request.id, -32600, "jsonrpc must be \"2.0\"");
    }
    
    if request.ow_version != PROTOCOL_VERSION {
        return error_response(request.id, -32001, "unsupported ow protocol version");
    }

    let result = dispatch_method(&request.method, request.params, control).await;
    match result {
        Ok(result) => response(json!({
            "jsonrpc": "2.0",
            "ow_version": PROTOCOL_VERSION,
            "id": request.id,
            "result": result
        })),
        Err((code, message)) => error_response(request.id, code, &message),
    }
}

async fn dispatch_method(
    method: &str,
    params: Option<Value>,
    control: &ControlPlane,
) -> Result<Value, (i32, String)> {
    match method {
        "ping" => {
            require_no_params(params)?;
            Ok(json!({"ok": true, "service": "ow-core"}))
        }
        "status" => {
            require_no_params(params)?;
            Ok(control.status().await)
        }
        "discover" => {
            require_no_params(params)?;
            control.discover().await.map_err(|error| {
                eprintln!("ow-core: ARP discovery failed: {error}");
                (-32010, "network discovery failed".to_owned())
            })
        }
        "pause" | "resume" => {
            let params: DeviceParams = parse_params(params)?;
            let paused = method == "pause";
            let device_id = params.device_id;
            let update_device_id = device_id.clone();
            let ipv4 = params.ipv4;
            control
                .update(move |policy| policy.pause_device(&update_device_id, ipv4, paused))
                .await
                .map_err(update_fault)?;
            Ok(json!({"device_id": device_id, "paused": paused}))
        }
        "limit.set" => {
            let params: LimitSetParams = parse_params(params)?;
            let device_id = params.device_id;
            let ipv4 = params.ipv4;
            let limit = BandwidthLimit {
                upload_rate: params.upload_rate,
                download_rate: params.download_rate,
            };
            let update_device_id = device_id.clone();
            control
                .update(move |policy| policy.set_limit(&update_device_id, ipv4, limit))
                .await
                .map_err(update_fault)?;
            Ok(json!({
                "device_id": device_id,
                "upload_rate": limit.upload_rate,
                "download_rate": limit.download_rate,
                "updated": true
            }))
        }
        "limit.clear" => {
            let params: DeviceParams = parse_params(params)?;
            let device_id = params.device_id;
            let ipv4 = params.ipv4;
            let update_device_id = device_id.clone();
            control
                .update(move |policy| policy.clear_limit(&update_device_id, ipv4))
                .await
                .map_err(update_fault)?;
            Ok(json!({"device_id": device_id, "cleared": true}))
        }
        "rule.set" => {
            let params: RuleSetParams = parse_params(params)?;
            let device_id = params.device_id;
            let rule_id = params.rule_id;
            let rule = FilterRule {
                action: params.action,
                protocol: params.protocol,
                port: params.port,
                destination: params.destination,
            };
            let update_device_id = device_id.clone();
            let update_rule_id = rule_id.clone();
            control
                .update(move |policy| {
                    policy.set_rule(&update_device_id, params.ipv4, &update_rule_id, rule)
                })
                .await
                .map_err(update_fault)?;
            Ok(json!({"device_id": device_id, "rule_id": rule_id, "updated": true}))
        }
        "rule.clear" => {
            let params: RuleClearParams = parse_params(params)?;
            let device_id = params.device_id;
            let rule_id = params.rule_id;
            let update_device_id = device_id.clone();
            let update_rule_id = rule_id.clone();
            control
                .update(move |policy| {
                    policy.clear_rule(&update_device_id, params.ipv4, &update_rule_id)
                })
                .await
                .map_err(update_fault)?;
            Ok(json!({"device_id": device_id, "rule_id": rule_id, "cleared": true}))
        }
        _ => Err((-32601, "method not found".to_owned())),
    }
}

fn parse_params<T: DeserializeOwned>(params: Option<Value>) -> Result<T, (i32, String)> {
    let params = params.ok_or_else(|| (-32602, "params object is required".to_owned()))?;
    if !params.is_object() {
        return Err((-32602, "params must be an object".to_owned()));
    }
    
    serde_json::from_value(params).map_err(|_| (-32602, "invalid params".to_owned()))
}

fn require_no_params(params: Option<Value>) -> Result<(), (i32, String)> {
    if params.is_none_or(|params| params.as_object().is_some_and(|object| object.is_empty())) {
        Ok(())
    } else {
        Err((-32602, "this method accepts no parameters".to_owned()))
    }
}

fn update_fault(error: UpdateError) -> (i32, String) {
    match error {
        UpdateError::Invalid(message) => (-32602, message),
        UpdateError::Internal(message) => {
            eprintln!("ow-core: policy update failed: {message}");
            (-32010, "policy update failed".to_owned())
        }
    }
}

fn recover_id(line: &[u8]) -> Value {
    serde_json::from_slice::<Value>(line)
        .ok()
        .and_then(|value| value.get("id").cloned())
        .filter(is_valid_id)
        .unwrap_or(Value::Null)
}

fn is_valid_id(id: &Value) -> bool {
    id.is_string() || id.is_number()
}

fn error_response(id: Value, code: i32, message: &str) -> Vec<u8> {
    response(json!({
        "jsonrpc": "2.0",
        "ow_version": PROTOCOL_VERSION,
        "id": id,
        "error": {"code": code, "message": message}
    }))
}

fn response(value: Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(&value).expect("JSON-RPC response is serializable");
    bytes.push(b'\n');
    bytes
}

async fn write_error<W>(writer: &mut W, id: Value, code: i32, message: &str) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(&error_response(id, code, message)).await
}

#[cfg(test)]
mod tests {
    use std::{
        net::Ipv4Addr,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::{
            atomic::{AtomicBool, AtomicU64, Ordering},
            Arc,
        },
    };

    use serde_json::Value;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::UnixStream,
        sync::Mutex,
    };

    use super::{handle_request, serve_connection, ControlPlane, TokenBucket, PROTOCOL_VERSION};
    use crate::{
        arp::{ArpBackend, DiscoveredDevice},
        config::Config,
        nft::NftBackend,
        state::StateStore,
        sysctl::SysctlManager,
        tc::TcBackend,
    };

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn parse_response(bytes: &[u8]) -> Value {
        serde_json::from_slice(bytes).unwrap()
    }

    fn test_control_plane() -> (ControlPlane, PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "ow-ipc-state-{}-{}.json",
            std::process::id(),
            TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let store = StateStore::new(path.clone());
        let state = store.load().unwrap();
        (
            ControlPlane {
                state: Arc::new(Mutex::new(state)),
                store,
                nft: NftBackend::test_backend(),
                tc: TcBackend::test_backend(),
                arp: ArpBackend::test_backend(),
                sysctl: SysctlManager::test_backend(),
                lan_interface: Some("test0".to_owned()),
                suspended: Arc::new(AtomicBool::new(false)),
            },
            path,
        )
    }

    async fn call(control: &ControlPlane, request: &[u8]) -> Value {
        parse_response(&handle_request(request, control).await)
    }

    #[tokio::test]
    async fn handles_ping_and_status() {
        let (control, path) = test_control_plane();
        let ping = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"ping","id":7}"#,
        )
        .await;
        assert_eq!(ping["result"]["ok"], true);
        assert_eq!(ping["ow_version"], PROTOCOL_VERSION);

        let status = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"status","id":"s"}"#,
        )
        .await;
        assert_eq!(status["result"]["state"], "idle");
        assert_eq!(status["result"]["enforcement_enabled"], false);
        assert_eq!(status["result"]["tc_measurement_error"], Value::Null);
        let discover = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"discover","id":8}"#,
        )
        .await;
        assert_eq!(discover["result"]["devices"].as_array().unwrap().len(), 0);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn rule_pause_resume_and_clear_update_persisted_policy() {
        let (control, path) = test_control_plane();
        let set = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"rule.set","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10","rule_id":"block-quic","action":"block","protocol":"udp","port":443,"destination":"198.51.100.0/24"},"id":1}"#,
        )
        .await;
        assert_eq!(set["result"]["updated"], true);
        assert_eq!(
            StateStore::new(path.clone())
                .load()
                .unwrap()
                .policy
                .devices
                .len(),
            1
        );

        let pause = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"pause","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10"},"id":2}"#,
        )
        .await;
        assert_eq!(pause["result"]["paused"], true);
        let status = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"status","id":3}"#,
        )
        .await;
        assert_eq!(status["result"]["devices"][0]["paused"], true);
        assert_eq!(status["result"]["devices"][0]["enforced"], true);
        assert_eq!(status["result"]["devices"][0]["ipv6_bypass_possible"], true);

        let resume = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"resume","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10"},"id":4}"#,
        )
        .await;
        assert_eq!(resume["result"]["paused"], false);

        let clear = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"rule.clear","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10","rule_id":"block-quic"},"id":5}"#,
        )
        .await;
        assert_eq!(clear["result"]["cleared"], true);
        assert!(StateStore::new(path.clone())
            .load()
            .unwrap()
            .policy
            .devices
            .is_empty());
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn status_reports_stale_observations_and_ipv6_bypass() {
        let (control, path) = test_control_plane();
        let _ = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"pause","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10"},"id":1}"#,
        )
        .await;
        {
            let mut state = control.state.lock().await;
            let observation = state.observations.get_mut("aa:bb:cc:dd:ee:01").unwrap();
            observation.last_seen_unix = 1;
            observation.ipv6_bypass_possible = true;
            control.store.save(&state).unwrap();
        }

        let status = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"status","id":2}"#,
        )
        .await;
        assert_eq!(status["result"]["devices"][0]["stale"], true);
        assert_eq!(status["result"]["devices"][0]["ipv6_bypass_possible"], true);
        assert_eq!(status["result"]["devices"][0]["last_seen_unix"], 1);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn observation_of_a_new_ip_does_not_claim_the_old_policy_is_enforced() {
        let (control, path) = test_control_plane();
        let _ = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"pause","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10"},"id":1}"#,
        )
        .await;
        let discovered = [DiscoveredDevice {
            ipv4: Ipv4Addr::new(192, 0, 2, 11),
            device_id: "aa:bb:cc:dd:ee:01".to_owned(),
            vendor: None,
            hostname: None,
            randomized_mac: false,
        }];
        control
            .record_observations(&discovered, Some(Default::default()))
            .await
            .unwrap();

        let status = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"status","id":2}"#,
        )
        .await;
        let device = &status["result"]["devices"][0];
        assert_eq!(device["ipv4"], "192.0.2.10");
        assert_eq!(device["observed_ipv4"], "192.0.2.11");
        assert_eq!(device["enforced"], false);
        assert_eq!(device["stale"], false);
        assert_eq!(device["ipv6_bypass_possible"], false);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn suspend_and_resume_restore_and_reapply_managed_state() {
        let (control, path) = test_control_plane();
        let set = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"pause","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10"},"id":1}"#,
        )
        .await;
        assert_eq!(set["result"]["paused"], true);

        control.suspend().await.unwrap();
        let sleeping = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"status","id":2}"#,
        )
        .await;
        assert_eq!(sleeping["result"]["state"], "suspended");
        assert_eq!(sleeping["result"]["devices"][0]["enforced"], false);

        control.resume().await.unwrap();
        let resumed = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"status","id":3}"#,
        )
        .await;
        assert_eq!(resumed["result"]["network_enforcement_active"], true);
        assert_eq!(resumed["result"]["devices"][0]["enforced"], true);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn sets_reports_and_clears_directional_limits() {
        let (control, path) = test_control_plane();
        let set = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"limit.set","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10","upload_rate":"512kbit","download_rate":"1.5mbit"},"id":1}"#,
        )
        .await;
        assert_eq!(set["result"]["updated"], true);
        let saved = StateStore::new(path.clone()).load().unwrap();
        assert_eq!(saved.policy.devices["aa:bb:cc:dd:ee:01"].mark_slot, 1);
        assert_eq!(
            saved.policy.devices["aa:bb:cc:dd:ee:01"]
                .limit
                .unwrap()
                .upload_rate
                .to_string(),
            "512kbit"
        );
        assert_eq!(saved.tc_baseline.as_ref().unwrap().interface, "test0");
        assert_eq!(saved.network_snapshot.as_ref().unwrap().targets.len(), 1);

        let status = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"status","id":2}"#,
        )
        .await;
        assert_eq!(
            status["result"]["devices"][0]["limit"]["upload_rate"],
            "512kbit"
        );
        assert_eq!(
            status["result"]["devices"][0]["limit"]["measured_upload_bps"],
            Value::Null
        );

        let clear = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"limit.clear","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10"},"id":3}"#,
        )
        .await;
        assert_eq!(clear["result"]["cleared"], true);
        let cleared = StateStore::new(path.clone()).load().unwrap();
        assert!(cleared.policy.devices.is_empty());
        assert!(cleared.tc_baseline.is_none());
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn rejects_bad_schema_version_method_and_rule_params() {
        let (control, path) = test_control_plane();
        let unknown = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"ping","id":1,"extra":true}"#,
        )
        .await;
        assert_eq!(unknown["error"]["code"], -32600);

        let version = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":2,"method":"ping","id":1}"#,
        )
        .await;
        assert_eq!(version["error"]["code"], -32001);

        let method = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"device.add","id":1}"#,
        )
        .await;
        assert_eq!(method["error"]["code"], -32601);

        let params = call(
            &control,
            br#"{"jsonrpc":"2.0","ow_version":1,"method":"rule.set","params":{"device_id":"aa:bb:cc:dd:ee:01","ipv4":"192.0.2.10","rule_id":"bad;drop","action":"block","protocol":"udp","port":443,"extra":true},"id":1}"#,
        )
        .await;
        assert_eq!(params["error"]["code"], -32602);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn rejects_malformed_json() {
        let (control, path) = test_control_plane();
        let response = handle_request(b"{\"jsonrpc\":", &control).await;
        assert_eq!(parse_response(&response)["error"]["code"], -32700);
        assert_eq!(parse_response(&response)["id"], Value::Null);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn token_bucket_limits_a_connection() {
        let mut bucket = TokenBucket::new(1, 1);
        assert!(bucket.take());
        assert!(!bucket.take());
    }

    #[tokio::test]
    async fn frame_reader_enforces_size_and_newline_limits() {
        let (mut writer, reader) = tokio::io::duplex(16);
        writer.write_all(b"1234\n").await.unwrap();
        let mut reader = BufReader::new(reader);
        assert!(matches!(
            super::read_frame(&mut reader, 3).await.unwrap(),
            super::Frame::TooLarge
        ));

        let (mut writer, reader) = tokio::io::duplex(16);
        writer.write_all(b"partial").await.unwrap();
        writer.shutdown().await.unwrap();
        let mut reader = BufReader::new(reader);
        assert!(matches!(
            super::read_frame(&mut reader, 16).await.unwrap(),
            super::Frame::Unterminated
        ));
    }

    #[tokio::test]
    async fn unix_connection_authenticates_and_handles_ping() {
        let (control, path) = test_control_plane();
        let (server, mut client) = UnixStream::pair().unwrap();
        let config = Config {
            allowed_uids: vec![unsafe { libc::geteuid() }],
            rate_limit_burst: 1,
            ..Config::default()
        };
        let server_task =
            tokio::spawn(async move { serve_connection(server, config, control).await });
        client
            .write_all(b"{\"jsonrpc\":\"2.0\",\"ow_version\":1,\"method\":\"ping\",\"id\":1}\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        BufReader::new(&mut client)
            .read_until(b'\n', &mut response)
            .await
            .unwrap();
        assert_eq!(parse_response(&response)["result"]["ok"], true);
        client.shutdown().await.unwrap();
        server_task.await.unwrap().unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn rejects_unauthorized_peer() {
        let (control, path) = test_control_plane();
        let (server, _client) = UnixStream::pair().unwrap();
        let config = Config {
            allowed_uids: vec![unsafe { libc::geteuid() }.wrapping_add(1)],
            ..Config::default()
        };
        let error = serve_connection(server, config, control).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn control_socket_is_created_with_group_permissions() {
        let path = std::env::temp_dir().join(format!("ow-ipc-test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (listener, guard) = super::bind_socket(&path).await.unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o660);
        drop(listener);
        drop(guard);
        assert!(!path.exists());
    }
}
