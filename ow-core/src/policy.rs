use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    net::Ipv4Addr,
    str::FromStr,
};
use serde::{Deserialize, Serialize};

const MAX_DEVICES: usize = 1024;
const MAX_RULES_PER_DEVICE: usize = 256;
const MAX_RULES_TOTAL: usize = 4096;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Allow,
    Block,
}

impl RuleAction {
    pub fn verdict(self) -> &'static str {
        match self {
            Self::Allow => "accept",
            Self::Block => "drop",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

impl Protocol {
    pub fn nft_name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RateUnit {
    Bit,
    Kbit,
    Mbit,
    Gbit,
}

impl RateUnit {
    fn suffix(self) -> &'static str {
        match self {
            Self::Bit => "bit",
            Self::Kbit => "kbit",
            Self::Mbit => "mbit",
            Self::Gbit => "gbit",
        }
    }

    fn multiplier(self) -> u64 {
        match self {
            Self::Bit => 1,
            Self::Kbit => 1_000,
            Self::Mbit => 1_000_000,
            Self::Gbit => 1_000_000_000,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rate {
    milli_units: u64,
    unit: RateUnit,
    bits_per_second: u64,
}

impl Rate {
    pub fn bits_per_second(self) -> u64 {
        self.bits_per_second
    }
}

impl FromStr for Rate {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (number, unit) = [
            ("gbit", RateUnit::Gbit),
            ("mbit", RateUnit::Mbit),
            ("kbit", RateUnit::Kbit),
            ("bit", RateUnit::Bit),
        ]
        .into_iter()
        .find_map(|(suffix, unit)| value.strip_suffix(suffix).map(|number| (number, unit)))
        .ok_or_else(|| "rate unit must be bit, kbit, mbit, or gbit".to_owned())?;
        
        let (whole, fraction) = match number.split_once('.') {
            Some((whole, fraction))
                if !fraction.is_empty() && fraction.len() <= 3 && !fraction.contains('.') =>
            {
                (whole, fraction)
            }
            Some(_) => return Err("rate precision must be at most three decimal places".to_owned()),
            None => (number, ""),
        };
        
        if whole.is_empty()
            || !whole.bytes().all(|byte| byte.is_ascii_digit())
            || !fraction.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err("rate must be a non-negative decimal followed by a unit".to_owned());
        }
        
        let whole = whole
            .parse::<u64>()
            .map_err(|_| "rate value is out of range".to_owned())?;
        
        let mut fraction_digits = fraction.to_owned();
        while fraction_digits.len() < 3 {
            fraction_digits.push('0');
        }
        
        let fraction_milli = if fraction_digits.is_empty() {
            0
        } else {
            fraction_digits
                .parse::<u64>()
                .map_err(|_| "invalid rate fraction".to_owned())?
        };
        
        let milli_units = whole
            .checked_mul(1000)
            .and_then(|value| value.checked_add(fraction_milli))
            .ok_or_else(|| "rate value is out of range".to_owned())?;
        let numerator = milli_units
            .checked_mul(unit.multiplier())
            .ok_or_else(|| "rate value is out of range".to_owned())?;
        
        if numerator % 1000 != 0 {
            return Err("rate is not an integral number of bits per second".to_owned());
        }
        
        let bits_per_second = numerator / 1000;
        if !(8_000..=10_000_000_000).contains(&bits_per_second) {
            return Err("rate must be between 8kbit and 10gbit".to_owned());
        }
        
        Ok(Self {
            milli_units,
            unit,
            bits_per_second,
        })
    }
}

impl fmt::Display for Rate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.milli_units / 1000;
        let fraction = self.milli_units % 1000;
        
        if fraction == 0 {
            write!(formatter, "{whole}{}", self.unit.suffix())
        } else {
            let mut fraction = format!("{fraction:03}");
            while fraction.ends_with('0') {
                fraction.pop();
            }
            write!(formatter, "{whole}.{fraction}{}", self.unit.suffix())
        }
    }
}

impl Serialize for Rate {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Rate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_str(&value).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FilterRule {
    pub action: RuleAction,
    pub protocol: Protocol,
    pub port: Option<u16>,
    pub destination: Option<Ipv4Cidr>,
}

impl FilterRule {
    pub fn validate(&self) -> Result<(), String> {
        match (self.protocol, self.port) {
            (Protocol::Tcp | Protocol::Udp, Some(1..=u16::MAX)) => Ok(()),
            (Protocol::Tcp | Protocol::Udp, _) => {
                Err("TCP/UDP rules require a port in 1..=65535".to_owned())
            }
            (Protocol::Icmp, None) => Ok(()),
            (Protocol::Icmp, Some(_)) => Err("ICMP rules do not accept a port".to_owned()),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BandwidthLimit {
    pub upload_rate: Rate,
    pub download_rate: Rate,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePolicy {
    pub ipv4: Ipv4Addr,
    pub paused: bool,
    pub rules: BTreeMap<String, FilterRule>,
    #[serde(default)]
    pub limit: Option<BandwidthLimit>,
    #[serde(default)]
    pub mark_slot: u16,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub devices: BTreeMap<String, DevicePolicy>,
}

impl Policy {
    pub fn pause_device(
        &mut self,
        device_id: &str,
        ipv4: Ipv4Addr,
        paused: bool,
    ) -> Result<(), String> {
        let mac = MacAddress::from_str(device_id)?;
        validate_device_ipv4(ipv4)?;
        self.ensure_unique_ip(&mac, ipv4)?;
        
        let key = mac.to_string();
        let device = self.ensure_device(&key, ipv4)?;
        
        device.ipv4 = ipv4;
        device.paused = paused;
        
        self.remove_empty_device(&key);
        self.validate()
    }

    pub fn set_rule(
        &mut self,
        device_id: &str,
        ipv4: Ipv4Addr,
        rule_id: &str,
        rule: FilterRule,
    ) -> Result<(), String> {
        let mac = MacAddress::from_str(device_id)?;
        validate_rule_id(rule_id)?;
        validate_device_ipv4(ipv4)?;
        rule.validate()?;
        self.ensure_unique_ip(&mac, ipv4)?;
        
        let key = mac.to_string();
        let device = self.ensure_device(&key, ipv4)?;
        
        device.ipv4 = ipv4;
        device.rules.insert(rule_id.to_owned(), rule);
        
        self.validate()
    }

    pub fn clear_rule(
        &mut self,
        device_id: &str,
        ipv4: Ipv4Addr,
        rule_id: &str,
    ) -> Result<(), String> {
        let mac = MacAddress::from_str(device_id)?;
        validate_rule_id(rule_id)?;
        validate_device_ipv4(ipv4)?;
        self.ensure_unique_ip(&mac, ipv4)?;
        
        let key = mac.to_string();
        let device = self
            .devices
            .get_mut(&key)
            .ok_or_else(|| "device policy not found".to_owned())?;
        
        if device.rules.remove(rule_id).is_none() {
            return Err("rule not found".to_owned());
        }
        device.ipv4 = ipv4;
        
        self.remove_empty_device(&key);
        self.validate()
    }

    pub fn set_limit(
        &mut self,
        device_id: &str,
        ipv4: Ipv4Addr,
        limit: BandwidthLimit,
    ) -> Result<(), String> {
        let mac = MacAddress::from_str(device_id)?;
        validate_device_ipv4(ipv4)?;
        self.ensure_unique_ip(&mac, ipv4)?;
        
        let key = mac.to_string();
        let device = self.ensure_device(&key, ipv4)?;
        
        device.ipv4 = ipv4;
        device.limit = Some(limit);
        
        self.validate()
    }

    pub fn clear_limit(&mut self, device_id: &str, ipv4: Ipv4Addr) -> Result<(), String> {
        let mac = MacAddress::from_str(device_id)?;
        validate_device_ipv4(ipv4)?;
        self.ensure_unique_ip(&mac, ipv4)?;
        
        let key = mac.to_string();
        let device = self
            .devices
            .get_mut(&key)
            .ok_or_else(|| "device policy not found".to_owned())?;
        
        if device.limit.take().is_none() {
            return Err("bandwidth limit not found".to_owned());
        }
        
        device.ipv4 = ipv4;
        self.remove_empty_device(&key);
        self.validate()
    }

    pub fn has_limits(&self) -> bool {
        self.devices.values().any(|device| device.limit.is_some())
    }

    pub fn reconcile_ips(&mut self, addresses: &BTreeMap<String, Ipv4Addr>) -> Result<(), String> {
        let mut next = self.clone();
        for (device_id, ipv4) in addresses {
            let mac = MacAddress::from_str(device_id)?;
            if mac.to_string() != *device_id {
                return Err(
                    "reconciliation MAC keys must be canonical lowercase addresses".to_owned(),
                );
            }
        
            validate_device_ipv4(*ipv4)?;
            let device = next
                .devices
                .get_mut(device_id)
                .ok_or_else(|| format!("device policy for {device_id} not found"))?;
            device.ipv4 = *ipv4;
        }
        next.validate()?;
        *self = next;
        
        Ok(())
    }

    pub fn normalize_marks(&mut self) -> Result<(), String> {
        let mut used = HashSet::new();
        for device in self.devices.values() {
            if device.mark_slot != 0
                && (device.mark_slot > MAX_DEVICES as u16 || !used.insert(device.mark_slot))
            {
                return Err("policy contains an invalid or duplicate mark slot".to_owned());
            }
        }
        
        for device in self
            .devices
            .values_mut()
            .filter(|device| device.mark_slot == 0)
        {
            let slot = (1..=MAX_DEVICES as u16)
                .find(|slot| !used.contains(slot))
                .ok_or_else(|| "no mark slots remain".to_owned())?;
            device.mark_slot = slot;
            used.insert(slot);
        }
        
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.devices.len() > MAX_DEVICES {
            return Err(format!("policy exceeds {MAX_DEVICES} devices"));
        }
        
        let mut addresses = HashSet::new();
        let mut slots = HashSet::new();
        let mut total_rules = 0_usize;
        
        for (device_id, device) in &self.devices {
            let mac = MacAddress::from_str(device_id)?;
            if mac.to_string() != *device_id {
                return Err("device MAC keys must be canonical lowercase addresses".to_owned());
            }
        
            validate_device_ipv4(device.ipv4)?;
            if !addresses.insert(device.ipv4) {
                return Err("multiple device policies cannot share an IPv4 address".to_owned());
            }
        
            if device.mark_slot == 0
                || device.mark_slot > MAX_DEVICES as u16
                || !slots.insert(device.mark_slot)
            {
                return Err("device policy has an invalid or duplicate mark slot".to_owned());
            }
        
            if !device.paused && device.rules.is_empty() && device.limit.is_none() {
                return Err("empty device policies are not persisted".to_owned());
            }
        
            if device.rules.len() > MAX_RULES_PER_DEVICE {
                return Err(format!(
                    "device policy exceeds {MAX_RULES_PER_DEVICE} rules"
                ));
            }
        
            total_rules += device.rules.len();
            if total_rules > MAX_RULES_TOTAL {
                return Err(format!("policy exceeds {MAX_RULES_TOTAL} rules"));
            }
        
            for (rule_id, rule) in &device.rules {
                validate_rule_id(rule_id)?;
                rule.validate()?;
            }
        }
        
        Ok(())
    }

    fn ensure_device(&mut self, key: &str, ipv4: Ipv4Addr) -> Result<&mut DevicePolicy, String> {
        if !self.devices.contains_key(key) {
            let mark_slot = (1..=MAX_DEVICES as u16)
                .find(|slot| {
                    !self
                        .devices
                        .values()
                        .any(|device| device.mark_slot == *slot)
                })
                .ok_or_else(|| "no mark slots remain".to_owned())?;
            self.devices.insert(
                key.to_owned(),
                DevicePolicy {
                    ipv4,
                    paused: false,
                    rules: BTreeMap::new(),
                    limit: None,
                    mark_slot,
                },
            );
        }
        
        Ok(self.devices.get_mut(key).expect("device was inserted"))
    }

    fn ensure_unique_ip(&self, mac: &MacAddress, ipv4: Ipv4Addr) -> Result<(), String> {
        let key = mac.to_string();
        if self
            .devices
            .iter()
            .any(|(id, policy)| id != &key && policy.ipv4 == ipv4)
        {
            return Err("IPv4 address is already assigned to another device policy".to_owned());
        }
        
        Ok(())
    }

    fn remove_empty_device(&mut self, key: &str) {
        if self.devices.get(key).is_some_and(|device| {
            !device.paused && device.rules.is_empty() && device.limit.is_none()
        }) {
            self.devices.remove(key);
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    pub fn octets(&self) -> [u8; 6] {
        self.0
    }
}

impl FromStr for MacAddress {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let parts: Vec<_> = value.split(':').collect();
        if parts.len() != 6 || parts.iter().any(|part| part.len() != 2) {
            return Err("device_id must be a six-octet MAC address".to_owned());
        }
        
        let mut octets = [0_u8; 6];
        for (index, part) in parts.iter().enumerate() {
            octets[index] = u8::from_str_radix(part, 16)
                .map_err(|_| "device_id must be a hexadecimal MAC address".to_owned())?;
        }
        
        if octets[0] & 1 != 0 || octets.iter().all(|octet| *octet == 0) {
            return Err("device_id must be a unicast, non-zero MAC address".to_owned());
        }
        
        Ok(Self(octets))
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, octet) in self.0.iter().enumerate() {
            if index != 0 {
                formatter.write_str(":")?;
            }
            write!(formatter, "{octet:02x}")?;
        }
        
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix: u8,
}

impl FromStr for Ipv4Cidr {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) if !prefix.contains('/') => (
                address,
                prefix
                    .parse::<u8>()
                    .map_err(|_| "destination prefix must be in 0..=32".to_owned())?,
            ),
            Some(_) => return Err("destination must be an IPv4 address or CIDR".to_owned()),
            None => (value, 32),
        };
        
        if prefix > 32 {
            return Err("destination prefix must be in 0..=32".to_owned());
        }

        let address = Ipv4Addr::from_str(address)
            .map_err(|_| "destination must be an IPv4 address or CIDR".to_owned())?;
        let address_bits = u32::from(address);
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(prefix))
        };

        Ok(Self {
            network: Ipv4Addr::from(address_bits & mask),
            prefix,
        })
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix)
    }
}

impl Serialize for Ipv4Cidr {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Ipv4Cidr {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_str(&value).map_err(serde::de::Error::custom)
    }
}

pub fn validate_rule_id(rule_id: &str) -> Result<(), String> {
    if rule_id.is_empty()
        || rule_id.len() > 32
        || !rule_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err("rule_id must be 1-32 ASCII letters, digits, '_' or '-'".to_owned());
    }

    Ok(())
}

pub fn validate_device_ipv4(ipv4: Ipv4Addr) -> Result<(), String> {
    if ipv4.is_unspecified() || ipv4.is_multicast() || ipv4.is_broadcast() {
        return Err("device IPv4 must be a unicast address".to_owned());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, str::FromStr};
    use super::{
        BandwidthLimit, FilterRule, Ipv4Cidr, MacAddress, Policy, Protocol, Rate, RuleAction,
    };

    #[test]
    fn parses_supported_rate_units_and_bounds() {
        let upload = Rate::from_str("512kbit").unwrap();
        let download = Rate::from_str("1.5mbit").unwrap();
        assert_eq!(upload.bits_per_second(), 512_000);
        assert_eq!(download.bits_per_second(), 1_500_000);
        assert_eq!(download.to_string(), "1.5mbit");
        assert!(Rate::from_str("7kbit").is_err());
        assert!(Rate::from_str("1.0001mbit").is_err());
        assert!(Rate::from_str("1mbps").is_err());
    }

    #[test]
    fn parses_and_canonicalizes_identity_and_destination() {
        assert_eq!(
            MacAddress::from_str("AA:BB:CC:DD:EE:FF")
                .unwrap()
                .to_string(),
            "aa:bb:cc:dd:ee:ff"
        );
        
        assert_eq!(
            Ipv4Cidr::from_str("192.0.2.15/24").unwrap().to_string(),
            "192.0.2.0/24"
        );
    }

    #[test]
    fn rejects_invalid_mac_cidr_and_transport_fields() {
        assert!(MacAddress::from_str("ff:ff:ff:ff:ff:ff").is_err());
        assert!(Ipv4Cidr::from_str("192.0.2.1/33").is_err());
        assert!(FilterRule {
            action: RuleAction::Block,
            protocol: Protocol::Tcp,
            port: None,
            destination: None,
        }
        .validate()
        .is_err());
    }

    #[test]
    fn mark_slots_remain_stable_when_a_limited_device_changes_address() {
        let mut policy = Policy::default();
        let limit = BandwidthLimit {
            upload_rate: Rate::from_str("512kbit").unwrap(),
            download_rate: Rate::from_str("1.5mbit").unwrap(),
        };
        policy
            .set_limit("aa:bb:cc:dd:ee:01", Ipv4Addr::new(192, 0, 2, 10), limit)
            .unwrap();
        let original_slot = policy.devices["aa:bb:cc:dd:ee:01"].mark_slot;
        policy
            .set_limit("aa:bb:cc:dd:ee:01", Ipv4Addr::new(192, 0, 2, 11), limit)
            .unwrap();
        assert_eq!(policy.devices["aa:bb:cc:dd:ee:01"].mark_slot, original_slot);
    }

    #[test]
    fn policy_tracks_pause_and_rules_by_mac_and_rejects_ip_collision() {
        let mut policy = Policy::default();
        policy
            .pause_device("aa:bb:cc:dd:ee:01", Ipv4Addr::new(192, 0, 2, 10), true)
            .unwrap();
        assert_eq!(policy.devices.len(), 1);
        assert!(policy
            .pause_device("aa:bb:cc:dd:ee:02", Ipv4Addr::new(192, 0, 2, 10), true,)
            .is_err());
    }
}
