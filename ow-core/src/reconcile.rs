use std::{collections::BTreeMap, net::Ipv4Addr};
use crate::{arp::DiscoveredDevice, policy::Policy};

pub const STALE_AFTER_SECS: u64 = 5 * 60;
pub const OBSERVATION_REFRESH_SECS: u64 = 60;

pub fn unique_observed_ipv4(
    discovered: &[DiscoveredDevice],
) -> (BTreeMap<String, Ipv4Addr>, Vec<String>) {
    let mut addresses: BTreeMap<String, Option<Ipv4Addr>> = BTreeMap::new();
    for device in discovered {
        let mac = device.device_id.to_ascii_lowercase();
        match addresses.entry(mac) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(Some(device.ipv4));
            }
            
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                if entry.get().is_some_and(|ipv4| ipv4 != device.ipv4) {
                    entry.insert(None);
                }
            }
        }
    }
    
    let mut unique = BTreeMap::new();
    let mut conflicts = Vec::new();
    
    for (mac, ipv4) in addresses {
        if let Some(ipv4) = ipv4 {
            unique.insert(mac, ipv4);
        } else {
            conflicts.push(mac);
        }
    }
    (unique, conflicts)
}

pub fn policy_ip_updates(
    policy: &Policy,
    discovered: &[DiscoveredDevice],
) -> (BTreeMap<String, Ipv4Addr>, Vec<String>) {
    let (addresses, conflicts) = unique_observed_ipv4(discovered);
    let conflicting_macs: std::collections::HashSet<_> = conflicts.into_iter().collect();
    let updates = policy
        .devices
        .iter()
        .filter_map(|(device_id, current)| {
            addresses
                .get(device_id)
                .filter(|ipv4| **ipv4 != current.ipv4)
                .map(|ipv4| (device_id.clone(), *ipv4))
        })
        .collect();
    let conflicts = policy
        .devices
        .keys()
        .filter(|device_id| conflicting_macs.contains(*device_id))
        .cloned()
        .collect();
    (updates, conflicts)
}

pub fn is_stale(last_seen_unix: Option<u64>, now_unix: u64) -> bool {
    last_seen_unix.is_none_or(|last_seen| now_unix.saturating_sub(last_seen) > STALE_AFTER_SECS)
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, net::Ipv4Addr};
    use crate::{arp::DiscoveredDevice, policy::Policy};
    use super::{is_stale, policy_ip_updates, STALE_AFTER_SECS};

    fn device(mac: &str, ipv4: Ipv4Addr) -> DiscoveredDevice {
        DiscoveredDevice {
            ipv4,
            device_id: mac.to_owned(),
            vendor: None,
            hostname: None,
            randomized_mac: false,
        }
    }

    #[test]
    fn maps_churn_by_mac_and_ignores_untracked_devices() {
        let mac = "aa:bb:cc:dd:ee:01";
        let mut policy = Policy::default();
        policy
            .pause_device(mac, Ipv4Addr::new(192, 0, 2, 10), true)
            .unwrap();
        let discovered = [
            device(mac, Ipv4Addr::new(192, 0, 2, 25)),
            device("aa:bb:cc:dd:ee:02", Ipv4Addr::new(192, 0, 2, 26)),
        ];

        let (updates, conflicts) = policy_ip_updates(&policy, &discovered);

        assert_eq!(updates.get(mac), Some(&Ipv4Addr::new(192, 0, 2, 25)));
        assert!(conflicts.is_empty());
        
        policy.reconcile_ips(&updates).unwrap();
        assert_eq!(policy.devices[mac].ipv4, Ipv4Addr::new(192, 0, 2, 25));
    }

    #[test]
    fn reconciles_multiple_ip_changes_atomically() {
        let first = "aa:bb:cc:dd:ee:01";
        let second = "aa:bb:cc:dd:ee:02";
        let mut policy = Policy::default();
        policy
            .pause_device(first, Ipv4Addr::new(192, 0, 2, 10), true)
            .unwrap();
        policy
            .pause_device(second, Ipv4Addr::new(192, 0, 2, 11), true)
            .unwrap();
        let mut updates = BTreeMap::new();
        updates.insert(first.to_owned(), Ipv4Addr::new(192, 0, 2, 11));
        updates.insert(second.to_owned(), Ipv4Addr::new(192, 0, 2, 10));

        policy.reconcile_ips(&updates).unwrap();

        assert_eq!(policy.devices[first].ipv4, Ipv4Addr::new(192, 0, 2, 11));
        assert_eq!(policy.devices[second].ipv4, Ipv4Addr::new(192, 0, 2, 10));
    }

    #[test]
    fn refuses_ambiguous_mac_observations() {
        let mac = "aa:bb:cc:dd:ee:01";
        let mut policy = Policy::default();
        policy
            .pause_device(mac, Ipv4Addr::new(192, 0, 2, 10), true)
            .unwrap();
        let discovered = [
            device(mac, Ipv4Addr::new(192, 0, 2, 25)),
            device(mac, Ipv4Addr::new(192, 0, 2, 26)),
        ];

        let (updates, conflicts) = policy_ip_updates(&policy, &discovered);

        assert!(updates.is_empty());
        assert_eq!(conflicts, [mac]);
    }

    #[test]
    fn marks_missing_or_old_observations_stale() {
        assert!(is_stale(None, 10_000));
        assert!(is_stale(Some(10_000 - STALE_AFTER_SECS - 1), 10_000));
        assert!(!is_stale(Some(10_000 - STALE_AFTER_SECS), 10_000));
        assert!(!is_stale(Some(10_000), 10_000));
    }
}
