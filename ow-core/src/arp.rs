use std::{
    collections::{HashMap, HashSet},
    ffi::{CStr, CString},
    net::{Ipv4Addr, Ipv6Addr},
    os::fd::RawFd,
    str::FromStr,
    sync::OnceLock,
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::{
    config::validate_interface_name,
    policy::{MacAddress, Policy},
    sysctl::SysctlSnapshot,
};

const ETH_P_ARP: u16 = 0x0806;
const ETH_P_IPV4: u16 = 0x0800;
const ARP_PACKET_LEN: usize = 60;
const MAX_SCAN_HOSTS: u64 = 4096;
const RESOLVE_TIMEOUT: Duration = Duration::from_millis(400);
const SCAN_REPLY_WINDOW: Duration = Duration::from_millis(350);
const IP_BINARY: &str = "/usr/sbin/ip";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArpTarget {
    pub ipv4: Ipv4Addr,
    pub mac: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSnapshot {
    pub interface: String,
    pub host_ipv4: Ipv4Addr,
    pub host_mac: String,
    pub gateway_ipv4: Ipv4Addr,
    pub gateway_mac: String,
    pub targets: Vec<ArpTarget>,
    pub sysctls: SysctlSnapshot,
}

impl NetworkSnapshot {
    pub fn validate(&self) -> Result<(), String> {
        validate_interface_name(&self.interface)?;
        if self.host_ipv4.is_unspecified() || self.gateway_ipv4.is_unspecified() {
            return Err("saved network snapshot contains an unspecified IPv4 address".to_owned());
        }
        
        if self.gateway_ipv4 == self.host_ipv4
            || self.sysctls.interface != self.interface
            || self.host_ipv4.is_multicast()
            || self.gateway_ipv4.is_multicast()
        {
            return Err(
                "saved network snapshot has inconsistent interface or gateway data".to_owned(),
            );
        }
        
        let host_mac = MacAddress::from_str(&self.host_mac)?;
        let gateway_mac = MacAddress::from_str(&self.gateway_mac)?;
        
        if host_mac == gateway_mac {
            return Err("saved network snapshot host and gateway MACs must differ".to_owned());
        }
        
        self.sysctls.validate()?;
        
        if self.targets.len() > 1024 {
            return Err("saved network snapshot exceeds 1024 targets".to_owned());
        }
        
        let mut addresses = HashSet::new();
        for target in &self.targets {
            if target.ipv4.is_unspecified()
                || target.ipv4 == self.host_ipv4
                || target.ipv4 == self.gateway_ipv4
                || target.ipv4.is_multicast()
                || target.ipv4.is_broadcast()
                || !addresses.insert(target.ipv4)
            {
                return Err(
                    "saved network snapshot contains an invalid or duplicate target".to_owned(),
                );
            }
        
            let target_mac = MacAddress::from_str(&target.mac)?;
            if target_mac == host_mac || target_mac == gateway_mac {
                return Err("saved network target MAC conflicts with host or gateway".to_owned());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveredDevice {
    pub ipv4: Ipv4Addr,
    pub device_id: String,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub randomized_mac: bool,
}

#[derive(Clone, Debug)]
pub struct ArpBackend {
    interface: Option<String>,
    #[cfg(test)]
    skip_commands: bool,
}

impl ArpBackend {
    pub fn new(interface: Option<String>) -> Result<Self, String> {
        if let Some(interface) = interface.as_deref() {
            validate_interface_name(interface)?;
        }
        
        Ok(Self {
            interface,
            #[cfg(test)]
            skip_commands: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn test_backend() -> Self {
        Self {
            interface: Some("test0".to_owned()),
            skip_commands: true,
        }
    }

    pub async fn discover(&self) -> Result<Vec<DiscoveredDevice>, String> {
        let interface = self.require_interface()?;
        #[cfg(test)]
        if self.skip_commands {
            return Ok(Vec::new());
        }
        
        tokio::task::spawn_blocking(move || scan_on_interface(&interface, true))
            .await
            .map_err(|error| format!("ARP discovery task failed: {error}"))?
    }

    pub async fn scan_for_reconciliation(&self) -> Result<Vec<DiscoveredDevice>, String> {
        let interface = self.require_interface()?;
        #[cfg(test)]
        if self.skip_commands {
            return Ok(Vec::new());
        }
        
        tokio::task::spawn_blocking(move || scan_on_interface(&interface, false))
            .await
            .map_err(|error| format!("ARP reconciliation scan failed: {error}"))?
    }

    pub async fn global_ipv6_neighbor_macs(&self) -> Result<HashSet<String>, String> {
        let interface = self.require_interface()?;
        let output = Command::new(IP_BINARY)
            .args(["-6", "neigh", "show", "dev", &interface])
            .output()
            .await
            .map_err(|error| format!("cannot execute {IP_BINARY}: {error}"))?;
        
        if !output.status.success() {
            let detail: String = String::from_utf8_lossy(&output.stderr)
                .trim()
                .chars()
                .take(512)
                .collect();
            return Err(if detail.is_empty() {
                format!("{IP_BINARY} exited with {}", output.status)
            } else {
                format!("{IP_BINARY} failed: {detail}")
            });
        }
        
        Ok(parse_global_ipv6_neighbor_macs(&String::from_utf8_lossy(
            &output.stdout,
        )))
    }

    pub async fn prepare(
        &self,
        policy: &Policy,
        sysctls: SysctlSnapshot,
    ) -> Result<NetworkSnapshot, String> {
        policy.validate()?;
        let interface = self.require_interface()?;
        #[cfg(test)]
        if self.skip_commands {
            return Ok(NetworkSnapshot {
                interface: interface.clone(),
                host_ipv4: Ipv4Addr::new(192, 0, 2, 1),
                host_mac: "02:00:00:00:00:01".to_owned(),
                gateway_ipv4: Ipv4Addr::new(192, 0, 2, 254),
                gateway_mac: "02:00:00:00:00:fe".to_owned(),
                targets: policy
                    .devices
                    .iter()
                    .map(|(device_id, device)| ArpTarget {
                        ipv4: device.ipv4,
                        mac: device_id.clone(),
                    })
                    .collect(),
                sysctls,
            });
        }
        let policy = policy.clone();
        tokio::task::spawn_blocking(move || prepare_network(&interface, policy, sysctls))
            .await
            .map_err(|error| format!("ARP preflight task failed: {error}"))?
    }

    pub async fn redirect(&self, snapshot: &NetworkSnapshot) -> Result<(), String> {
        snapshot.validate()?;
        #[cfg(test)]
        if self.skip_commands {
            return Ok(());
        }
        
        let snapshot = snapshot.clone();
        
        tokio::task::spawn_blocking(move || redirect_snapshot(&snapshot))
            .await
            .map_err(|error| format!("ARP redirect task failed: {error}"))?
    }

    pub async fn restore(&self, snapshot: &NetworkSnapshot) -> Result<(), String> {
        snapshot.validate()?;
        #[cfg(test)]
        if self.skip_commands {
            return Ok(());
        }
        
        let snapshot = snapshot.clone();
        
        tokio::task::spawn_blocking(move || restore_snapshot(&snapshot))
            .await
            .map_err(|error| format!("ARP restoration task failed: {error}"))?
    }

    fn require_interface(&self) -> Result<String, String> {
        self.interface.clone().ok_or_else(|| {
            "set lan_interface in the daemon config before using ARP discovery or enforcement"
                .to_owned()
        })
    }
}

#[derive(Clone, Copy)]
struct InterfaceInfo {
    ipv4: Ipv4Addr,
    netmask: Ipv4Addr,
    mac: [u8; 6],
    ifindex: i32,
}

struct ArpSocket(RawFd);

impl Drop for ArpSocket {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

impl ArpSocket {
    fn bind(interface: &str) -> Result<Self, String> {
        let name = CString::new(interface).map_err(|_| "invalid interface name".to_owned())?;
        let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
        
        if ifindex == 0 {
            return Err(format!("interface {interface:?} does not exist"));
        }
        
        let protocol = i32::from(ETH_P_ARP.to_be());
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                protocol,
            )
        };
        
        if fd < 0 {
            return Err(format!("cannot open ARP packet socket: {}", io_error()));
        }
        
        let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        address.sll_family = libc::AF_PACKET as u16;
        address.sll_protocol = ETH_P_ARP.to_be();
        address.sll_ifindex = ifindex as i32;
        
        let result = unsafe {
            libc::bind(
                fd,
                (&address as *const libc::sockaddr_ll).cast(),
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        
        if result != 0 {
            let error = io_error();
            unsafe { libc::close(fd) };
            return Err(format!("cannot bind ARP socket to {interface}: {error}"));
        }
        
        Ok(Self(fd))
    }

    fn send_frame(&self, frame: &[u8], ifindex: i32, destination: [u8; 6]) -> Result<(), String> {
        let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        address.sll_family = libc::AF_PACKET as u16;
        address.sll_protocol = ETH_P_ARP.to_be();
        address.sll_ifindex = ifindex;
        address.sll_halen = 6;
        address.sll_addr[..6].copy_from_slice(&destination);
        
        let sent = unsafe {
            libc::sendto(
                self.0,
                frame.as_ptr().cast(),
                frame.len(),
                0,
                (&address as *const libc::sockaddr_ll).cast(),
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        
        if sent < 0 {
            return Err(format!("cannot send ARP frame: {}", io_error()));
        }
        
        if sent as usize != frame.len() {
            return Err("short write while sending ARP frame".to_owned());
        }
        
        Ok(())
    }

    fn resolve_many(
        &self,
        info: InterfaceInfo,
        targets: &[Ipv4Addr],
        timeout: Duration,
    ) -> Result<HashMap<Ipv4Addr, [u8; 6]>, String> {
        for target in targets {
            let frame = build_arp_request(info.mac, info.ipv4, *target);
            self.send_frame(&frame, info.ifindex, [0xff; 6])?;
            thread::sleep(Duration::from_micros(250));
        }
        
        let requested: HashSet<_> = targets.iter().copied().collect();
        let deadline = Instant::now() + timeout;
        let mut resolved = HashMap::new();
        
        while Instant::now() < deadline {
            let Some((ip, mac)) = self.receive_until(deadline)? else {
                break;
            };
            
            if requested.contains(&ip) && mac != info.mac {
                resolved.insert(ip, mac);
            }
            
            if resolved.len() == requested.len() {
                break;
            }
        }
        Ok(resolved)
    }

    fn receive_until(&self, deadline: Instant) -> Result<Option<(Ipv4Addr, [u8; 6])>, String> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            
            if remaining.is_zero() {
                return Ok(None);
            }
            
            let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
            let mut poll_fd = libc::pollfd {
                fd: self.0,
                events: libc::POLLIN,
                revents: 0,
            };
    
            let result = unsafe { libc::poll(&mut poll_fd, 1, timeout_ms) };        
            if result == 0 {
                return Ok(None);
            }
            
            if result < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                
                return Err(format!("cannot wait for ARP reply: {error}"));
            }
            
            let mut buffer = [0_u8; 2048];
            let mut source: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut source_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            let received = unsafe {
                libc::recvfrom(
                    self.0,
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                    (&mut source as *mut libc::sockaddr_ll).cast(),
                    &mut source_len,
                )
            };
            
            if received < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                
                return Err(format!("cannot receive ARP reply: {error}"));
            }
            
            if source.sll_pkttype == libc::PACKET_OUTGOING {
                continue;
            }
            
            if let Some(reply) = parse_arp_reply(&buffer[..received as usize]) {
                return Ok(Some(reply));
            }
        }
    }
}

fn prepare_network(
    interface: &str,
    policy: Policy,
    sysctls: SysctlSnapshot,
) -> Result<NetworkSnapshot, String> {
    if sysctls.interface != interface {
        return Err("sysctl snapshot does not match the LAN interface".to_owned());
    }
    
    sysctls.validate()?;
    let info = interface_info(interface)?;
    let gateway_ipv4 = default_gateway(interface)?;
    
    if !in_subnet(gateway_ipv4, info.ipv4, info.netmask) {
        return Err("default gateway is outside the configured LAN interface subnet".to_owned());
    }
    subnet_hosts(info.ipv4, info.netmask)?;
    
    let mut selected = Vec::with_capacity(policy.devices.len() + 1);
    selected.push(gateway_ipv4);
    
    for (device_id, device) in &policy.devices {
        if !in_subnet(device.ipv4, info.ipv4, info.netmask) {
            return Err(format!(
                "device {device_id} at {} is outside the LAN interface subnet",
                device.ipv4
            ));
        }
        
        if device.ipv4 == gateway_ipv4 {
            return Err("a policy target cannot be the default gateway".to_owned());
        }
        
        selected.push(device.ipv4);
    }
    
    selected.sort_unstable();
    selected.dedup();
    
    let socket = ArpSocket::bind(interface)?;
    let resolved = socket.resolve_many(info, &selected, RESOLVE_TIMEOUT)?;
    let gateway_mac = resolved
        .get(&gateway_ipv4)
        .copied()
        .ok_or_else(|| format!("could not resolve default gateway {gateway_ipv4} over ARP"))?;

    let mut targets = Vec::with_capacity(policy.devices.len());
    for (device_id, device) in &policy.devices {
        let Some(actual_mac) = resolved.get(&device.ipv4).copied() else {
            return Err(format!(
                "device {device_id} at {} did not answer ARP",
                device.ipv4
            ));
        };
        let expected = MacAddress::from_str(device_id)?;
        if mac_string(actual_mac) != expected.to_string() {
            return Err(format!(
                "device {device_id} at {} answered ARP with a different MAC address",
                device.ipv4
            ));
        }
        targets.push(ArpTarget {
            ipv4: device.ipv4,
            mac: device_id.clone(),
        });
    }

    let snapshot = NetworkSnapshot {
        interface: interface.to_owned(),
        host_ipv4: info.ipv4,
        host_mac: mac_string(info.mac),
        gateway_ipv4,
        gateway_mac: mac_string(gateway_mac),
        targets,
        sysctls,
    };
    snapshot.validate()?;
    Ok(snapshot)
}

fn scan_on_interface(
    interface: &str,
    resolve_hostnames: bool,
) -> Result<Vec<DiscoveredDevice>, String> {
    let info = interface_info(interface)?;
    let hosts = subnet_hosts(info.ipv4, info.netmask)?;
    let socket = ArpSocket::bind(interface)?;
    let mut resolved = socket.resolve_many(info, &hosts, SCAN_REPLY_WINDOW)?;
    
    resolved.remove(&info.ipv4);
    let mut devices: Vec<_> = resolved
        .into_iter()
        .map(|(ipv4, mac)| {
            let device_id = mac_string(mac);
            let randomized_mac = mac[0] & 0x02 != 0;
            DiscoveredDevice {
                ipv4,
                vendor: vendor_for(mac),
                hostname: if resolve_hostnames {
                    reverse_hostname(ipv4)
                } else {
                    None
                },
                device_id,
                randomized_mac,
            }
        })
        .collect();
    devices.sort_by_key(|device| u32::from(device.ipv4));
    Ok(devices)
}

fn redirect_snapshot(snapshot: &NetworkSnapshot) -> Result<(), String> {
    let interface = interface_info(&snapshot.interface)?;
    if interface.mac != MacAddress::from_str(&snapshot.host_mac)?.octets() {
        return Err("LAN interface MAC changed since the ARP snapshot was saved".to_owned());
    }
    
    let socket = ArpSocket::bind(&snapshot.interface)?;
    send_redirect_round(&socket, interface.ifindex, snapshot, false)
}

fn restore_snapshot(snapshot: &NetworkSnapshot) -> Result<(), String> {
    let interface = interface_info(&snapshot.interface)?;
    if interface.mac != MacAddress::from_str(&snapshot.host_mac)?.octets() {
        return Err(
            "LAN interface MAC changed; refusing ARP restoration with stale identity".to_owned(),
        );
    }

    let socket = ArpSocket::bind(&snapshot.interface)?;
    let mut failures = Vec::new();
    
    for round in 0..3 {
        if let Err(error) = send_redirect_round(&socket, interface.ifindex, snapshot, true) {
            failures.push(error);
        }
        
        if round < 2 {
            thread::sleep(Duration::from_millis(100));
        }
    }
    
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

fn send_redirect_round(
    socket: &ArpSocket,
    ifindex: i32,
    snapshot: &NetworkSnapshot,
    restore: bool,
) -> Result<(), String> {
    let mut failures = Vec::new();
    for target in &snapshot.targets {
        let [gateway_frame, target_frame] = redirect_frames_for_target(snapshot, target, restore)?;
        let gateway_mac = MacAddress::from_str(&snapshot.gateway_mac)?.octets();
        let target_mac = MacAddress::from_str(&target.mac)?.octets();
        
        if let Err(error) = socket.send_frame(&gateway_frame, ifindex, gateway_mac) {
            failures.push(error);
        }
        
        if let Err(error) = socket.send_frame(&target_frame, ifindex, target_mac) {
            failures.push(error);
        }
    }
    
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

fn redirect_frames_for_target(
    snapshot: &NetworkSnapshot,
    target: &ArpTarget,
    restore: bool,
) -> Result<[[u8; ARP_PACKET_LEN]; 2], String> {
    let host_mac = MacAddress::from_str(&snapshot.host_mac)?.octets();
    let gateway_mac = MacAddress::from_str(&snapshot.gateway_mac)?.octets();
    let target_mac = MacAddress::from_str(&target.mac)?.octets();
    let gateway_advertised_mac = if restore { target_mac } else { host_mac };
    let target_advertised_mac = if restore { gateway_mac } else { host_mac };
    let gateway_frame = build_arp_reply(
        gateway_advertised_mac,
        gateway_mac,
        gateway_advertised_mac,
        target.ipv4,
        snapshot.gateway_ipv4,
    );
    let target_frame = build_arp_reply(
        target_advertised_mac,
        target_mac,
        target_advertised_mac,
        snapshot.gateway_ipv4,
        target.ipv4,
    );
    Ok([gateway_frame, target_frame])
}

fn interface_info(interface: &str) -> Result<InterfaceInfo, String> {
    validate_interface_name(interface)?;
    let name = CString::new(interface).map_err(|_| "invalid interface name".to_owned())?;
    let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if ifindex == 0 {
        return Err(format!("interface {interface:?} does not exist"));
    }

    let (ipv4, netmask) = interface_ipv4(interface)?;
    let mac_text = std::fs::read_to_string(format!("/sys/class/net/{interface}/address"))
        .map_err(|error| format!("cannot read LAN interface MAC: {error}"))?;
    let mac = MacAddress::from_str(mac_text.trim())?.octets();
    
    Ok(InterfaceInfo {
        ipv4,
        netmask,
        mac,
        ifindex: ifindex as i32,
    })
}

fn interface_ipv4(interface: &str) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    let expected = CString::new(interface).map_err(|_| "invalid interface name".to_owned())?;
    let mut list = std::ptr::null_mut();
    
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(format!(
            "cannot enumerate interface addresses: {}",
            io_error()
        ));
    }
    
    let mut current = list;
    let mut selected = None;
    while !current.is_null() {
        let item = unsafe { &*current };
        if !item.ifa_name.is_null()
            && !item.ifa_addr.is_null()
            && unsafe { CStr::from_ptr(item.ifa_name) }.to_bytes() == expected.as_bytes()
            && item.ifa_flags & libc::IFF_UP as u32 != 0
            && unsafe { (*item.ifa_addr).sa_family as i32 } == libc::AF_INET
        {
            let address = unsafe { &*(item.ifa_addr.cast::<libc::sockaddr_in>()) };
            let netmask = if item.ifa_netmask.is_null() {
                None
            } else {
                let mask = unsafe { &*(item.ifa_netmask.cast::<libc::sockaddr_in>()) };
                Some(Ipv4Addr::from(mask.sin_addr.s_addr.to_ne_bytes()))
            };
            
            if let Some(netmask) = netmask {
                let ipv4 = Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes());
                if !ipv4.is_unspecified() && !ipv4.is_loopback() {
                    selected = Some((ipv4, netmask));
                    break;
                }
            }
        }
        current = item.ifa_next;
    }

    unsafe { libc::freeifaddrs(list) };
    let (ipv4, netmask) = selected
        .ok_or_else(|| format!("interface {interface} has no usable IPv4 address and netmask"))?;
    let mask = u32::from(netmask);
    let inverse = !mask;
    if inverse & inverse.wrapping_add(1) != 0 {
        return Err(format!(
            "interface {interface} has a non-contiguous IPv4 netmask"
        ));
    }
    
    Ok((ipv4, netmask))
}

fn default_gateway(interface: &str) -> Result<Ipv4Addr, String> {
    let routes = std::fs::read_to_string("/proc/net/route")
        .map_err(|error| format!("cannot read IPv4 routes: {error}"))?;
    let gateway = routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 8 || fields[0] != interface || fields[1] != "00000000" {
                return None;
            }
            
            let flags = u16::from_str_radix(fields[3], 16).ok()?;
            if flags & 1 == 0 {
                return None;
            }
            
            let metric = fields[6].parse::<u32>().ok()?;
            let raw_gateway = u32::from_str_radix(fields[2], 16).ok()?;
            
            Some((metric, Ipv4Addr::from(raw_gateway.to_le_bytes())))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gateway)| gateway)
        .filter(|gateway| !gateway.is_unspecified());
    gateway.ok_or_else(|| format!("no usable default IPv4 route on {interface}"))
}

fn subnet_hosts(ipv4: Ipv4Addr, netmask: Ipv4Addr) -> Result<Vec<Ipv4Addr>, String> {
    let mask = u32::from(netmask);
    let network = u32::from(ipv4) & mask;
    let host_bits = 32 - mask.count_ones();
    if host_bits < 2 {
        return Err("LAN subnet must have at least two host addresses".to_owned());
    }

    let total = 1_u64 << host_bits;
    let hosts = total - 2;
    if hosts > MAX_SCAN_HOSTS {
        return Err(format!(
            "LAN subnet has {hosts} hosts; ARP discovery is capped at {MAX_SCAN_HOSTS}"
        ));
    }
    
    let broadcast = network + total as u32 - 1;
    Ok(((network + 1)..broadcast).map(Ipv4Addr::from).collect())
}

fn in_subnet(ipv4: Ipv4Addr, interface_ip: Ipv4Addr, netmask: Ipv4Addr) -> bool {
    u32::from(ipv4) & u32::from(netmask) == u32::from(interface_ip) & u32::from(netmask)
}

fn build_arp_request(
    host_mac: [u8; 6],
    host_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
) -> [u8; ARP_PACKET_LEN] {
    let mut frame = [0_u8; ARP_PACKET_LEN];
    frame[..6].fill(0xff);
    frame[6..12].copy_from_slice(&host_mac);
    frame[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    frame[14..16].copy_from_slice(&1_u16.to_be_bytes());
    frame[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&1_u16.to_be_bytes());
    frame[22..28].copy_from_slice(&host_mac);
    frame[28..32].copy_from_slice(&host_ip.octets());
    frame[38..42].copy_from_slice(&target_ip.octets());
    frame
}

fn build_arp_reply(
    ethernet_source: [u8; 6],
    recipient_mac: [u8; 6],
    advertised_mac: [u8; 6],
    advertised_ip: Ipv4Addr,
    recipient_ip: Ipv4Addr,
) -> [u8; ARP_PACKET_LEN] {
    let mut frame = [0_u8; ARP_PACKET_LEN];
    frame[..6].copy_from_slice(&recipient_mac);
    frame[6..12].copy_from_slice(&ethernet_source);
    frame[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    frame[14..16].copy_from_slice(&1_u16.to_be_bytes());
    frame[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&2_u16.to_be_bytes());
    frame[22..28].copy_from_slice(&advertised_mac);
    frame[28..32].copy_from_slice(&advertised_ip.octets());
    frame[32..38].copy_from_slice(&recipient_mac);
    frame[38..42].copy_from_slice(&recipient_ip.octets());
    frame
}

fn parse_arp_reply(frame: &[u8]) -> Option<(Ipv4Addr, [u8; 6])> {
    if frame.len() < 42
        || frame[12..14] != ETH_P_ARP.to_be_bytes()
        || frame[14..16] != 1_u16.to_be_bytes()
        || frame[16..18] != ETH_P_IPV4.to_be_bytes()
        || frame[18] != 6
        || frame[19] != 4
        || frame[20..22] != 2_u16.to_be_bytes()
    {
        return None;
    }
    
    let mut mac = [0_u8; 6];
    mac.copy_from_slice(&frame[22..28]);
    MacAddress::from_str(&mac_string(mac)).ok()?;
    
    let ip = Ipv4Addr::new(frame[28], frame[29], frame[30], frame[31]);
    Some((ip, mac))
}

fn mac_string(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn oui_database() -> &'static HashMap<[u8; 3], String> {
    static DATABASE: OnceLock<HashMap<[u8; 3], String>> = OnceLock::new();
    DATABASE.get_or_init(|| {
        include_str!("../data/oui")
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    return None;
                }
    
                let (prefix, vendor) = line.split_once(char::is_whitespace)?;
                if prefix.len() != 6 {
                    return None;
                }
    
                let prefix = u32::from_str_radix(prefix, 16).ok()?;
                Some((
                    [
                        ((prefix >> 16) & 0xff) as u8,
                        ((prefix >> 8) & 0xff) as u8,
                        (prefix & 0xff) as u8,
                    ],
                    vendor.trim().to_owned(),
                ))
            })
            .collect()
    })
}

fn vendor_for(mac: [u8; 6]) -> Option<String> {
    oui_database().get(&[mac[0], mac[1], mac[2]]).cloned()
}

fn is_global_unicast_ipv6(address: Ipv6Addr) -> bool {
    let octets = address.octets();
    let global_unicast_range = octets[0] & 0xe0 == 0x20;
    let documentation_range = octets[..4] == [0x20, 0x01, 0x0d, 0xb8];
    global_unicast_range
        && !documentation_range
        && !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
}

fn parse_global_ipv6_neighbor_macs(output: &str) -> HashSet<String> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let address = fields.next()?.parse::<Ipv6Addr>().ok()?;
    
            if !is_global_unicast_ipv6(address) {
                return None;
            }
    
            let fields: Vec<_> = fields.collect();
            let mac = fields
                .windows(2)
                .find(|pair| pair[0] == "lladdr")
                .map(|pair| pair[1])?;
            MacAddress::from_str(mac).ok().map(|mac| mac.to_string())
        })
        .collect()
}

fn reverse_hostname(ipv4: Ipv4Addr) -> Option<String> {
    let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    address.sin_family = libc::AF_INET as libc::sa_family_t;
    address.sin_addr.s_addr = u32::from_ne_bytes(ipv4.octets());
    
    let mut hostname = [0_i8; 1025];
    let result = unsafe {
        libc::getnameinfo(
            (&address as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            hostname.as_mut_ptr(),
            hostname.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    
    if result != 0 {
        return None;
    }
    
    let hostname = unsafe { CStr::from_ptr(hostname.as_ptr()) }
        .to_string_lossy()
        .trim_end_matches('.')
        .to_owned();
    (!hostname.is_empty()).then_some(hostname)
}

fn io_error() -> String {
    std::io::Error::last_os_error().to_string()
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, str::FromStr};
    use super::{
        build_arp_reply, build_arp_request, in_subnet, parse_arp_reply,
        parse_global_ipv6_neighbor_macs, redirect_frames_for_target, subnet_hosts, ArpBackend,
        NetworkSnapshot,
    };
    use crate::sysctl::SysctlSnapshot;

    #[test]
    fn creates_and_parses_ethernet_arp_frames() {
        let host_mac = [0x02, 0, 0, 0, 0, 1];
        let target_mac = [0x02, 0, 0, 0, 0, 2];
        let host_ip = Ipv4Addr::new(192, 0, 2, 1);
        let target_ip = Ipv4Addr::new(192, 0, 2, 20);
        let request = build_arp_request(host_mac, host_ip, target_ip);
        assert_eq!(request.len(), 60);
        assert_eq!(&request[20..22], &[0, 1]);
        assert_eq!(&request[38..42], &target_ip.octets());

        let reply = build_arp_reply(host_mac, target_mac, target_mac, target_ip, host_ip);
        let (found_ip, found_mac) = parse_arp_reply(&reply).unwrap();
        assert_eq!(found_ip, target_ip);
        assert_eq!(found_mac, target_mac);
        assert!(parse_arp_reply(&request).is_none());
    }

    #[test]
    fn redirect_and_restore_frames_keep_ethernet_and_arp_sender_addresses_aligned() {
        let snapshot = NetworkSnapshot {
            interface: "enp3s0".to_owned(),
            host_ipv4: Ipv4Addr::new(192, 0, 2, 1),
            host_mac: "02:00:00:00:00:01".to_owned(),
            gateway_ipv4: Ipv4Addr::new(192, 0, 2, 254),
            gateway_mac: "02:00:00:00:00:fe".to_owned(),
            targets: vec![super::ArpTarget {
                ipv4: Ipv4Addr::new(192, 0, 2, 20),
                mac: "02:00:00:00:00:14".to_owned(),
            }],
            sysctls: SysctlSnapshot {
                interface: "enp3s0".to_owned(),
                ip_forward: "0".to_owned(),
                interface_send_redirects: "1".to_owned(),
                all_send_redirects: "1".to_owned(),
            },
        };

        for restoring in [false, true] {
            let [gateway_frame, target_frame] =
                redirect_frames_for_target(&snapshot, &snapshot.targets[0], restoring).unwrap();
            assert_eq!(&gateway_frame[6..12], &gateway_frame[22..28]);
            assert_eq!(&target_frame[6..12], &target_frame[22..28]);
        }
    }

    #[test]
    fn enumerates_only_bounded_subnet_host_addresses() {
        let hosts = subnet_hosts(
            Ipv4Addr::new(192, 0, 2, 17),
            Ipv4Addr::new(255, 255, 255, 0),
        )
        .unwrap();
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(hosts[253], Ipv4Addr::new(192, 0, 2, 254));
        assert!(subnet_hosts(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(255, 0, 0, 0)).is_err());
        assert!(in_subnet(
            Ipv4Addr::new(192, 0, 2, 8),
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(255, 255, 255, 0)
        ));
    }

    #[test]
    fn validates_persisted_network_snapshot_before_using_it() {
        let snapshot = NetworkSnapshot {
            interface: "enp3s0".to_owned(),
            host_ipv4: Ipv4Addr::new(192, 0, 2, 1),
            host_mac: "02:00:00:00:00:01".to_owned(),
            gateway_ipv4: Ipv4Addr::new(192, 0, 2, 254),
            gateway_mac: "02:00:00:00:00:fe".to_owned(),
            targets: vec![super::ArpTarget {
                ipv4: Ipv4Addr::new(192, 0, 2, 20),
                mac: "02:00:00:00:00:14".to_owned(),
            }],
            sysctls: SysctlSnapshot {
                interface: "enp3s0".to_owned(),
                ip_forward: "0".to_owned(),
                interface_send_redirects: "1".to_owned(),
                all_send_redirects: "1".to_owned(),
            },
        };

        assert!(snapshot.validate().is_ok());
        let mut duplicate = snapshot.clone();
        duplicate.targets.push(duplicate.targets[0].clone());
        assert!(duplicate.validate().is_err());
    }

    #[tokio::test]
    async fn requires_interface_for_discovery() {
        let backend = ArpBackend::new(None).unwrap();
        assert!(backend
            .discover()
            .await
            .unwrap_err()
            .contains("lan_interface"));
    }

    #[test]
    fn ipv6_neighbor_lookup_keeps_only_global_addresses_with_valid_mac_addresses() {
        let neighbors = parse_global_ipv6_neighbor_macs(
            r#"2606:4700:4700::1111 dev enp3s0 lladdr aa:bb:cc:dd:ee:01 REACHABLE
fe80::1 dev enp3s0 lladdr aa:bb:cc:dd:ee:02 REACHABLE
2606:4700:4700::2222 dev enp3s0 FAILED
"#,
        );
        assert_eq!(neighbors, ["aa:bb:cc:dd:ee:01".to_owned()].into());
    }

    #[test]
    fn oui_lookup_is_bounded_to_bundled_prefixes() {
        let mac = [0x00, 0x00, 0x0c, 0x10, 0x20, 0x30];
        assert_eq!(
            super::vendor_for(mac).as_deref(),
            Some("Cisco Systems, Inc.")
        );
        
        assert_eq!(super::vendor_for([0x02, 0xaa, 0xbb, 0, 0, 1]), None);
        assert!(super::MacAddress::from_str("02:00:00:00:00:01").is_ok());
    }
}
