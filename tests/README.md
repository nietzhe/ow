# Integration tests

The namespace/veth integration suite is not implemented yet. Unit coverage includes ARP frame construction/parsing, bounded scans, sysctl restoration, policy reconciliation by MAC, stale-device decisions, IPv6 neighbor parsing, and suspend/resume orchestration. The standalone `--restore-all` path and automatic reconciliation loop do not yet have end-to-end tests.

When adding live enforcement tests, use isolated fake gateway/target namespaces and never test against a live LAN. Packet-level ARP behavior, sysctl/nft/tc effects, crash recovery, DHCP churn under traffic, and throughput have not been verified in network namespaces; they require Linux networking capabilities such as `CAP_NET_ADMIN` and `CAP_NET_RAW`.
