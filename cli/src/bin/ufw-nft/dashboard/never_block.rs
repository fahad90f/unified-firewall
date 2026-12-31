//! Addresses no block may ever touch.
//!
//! Behind a proxy such as Cloudflare every visitor arrives from the proxy's
//! addresses, so one block takes the site down for part of the world. Blocking
//! the gateway takes the host offline, and blocking the operator's own SSH
//! address takes away the only way to undo it. All three have looked like an
//! "attack source" to an automatic rule at some point.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ufw_shared::policy_types::Cidr;

const CONFIG: &str = "/etc/unified-firewall/never-block.conf";
/// Used when the file is missing: an installation that lost it must not start
/// blocking its proxy. An empty file is a decision and is respected.
const SHIPPED: &str = include_str!("../../../../../build/linux/never-block.conf");

/// Why `ip` must not be blocked, or `None` if it may be.
pub fn reason(ip: IpAddr) -> Option<String> {
    let ip = super::canonical_ip(ip);
    let (ranges, _) = configured();
    if let Some(c) = ranges.iter().find(|c| c.contains(ip)) {
        return Some(format!("it is in {c}, listed in {CONFIG}"));
    }
    if gateways().contains(&ip) {
        return Some("it is this host's gateway".into());
    }
    if crate::ssh_guard::clients().contains(&ip) {
        return Some("someone is logged in over SSH from it".into());
    }
    None
}

/// The configured ranges, and the lines that could not be understood.
pub fn configured() -> (Vec<Cidr>, Vec<String>) {
    match std::fs::read_to_string(CONFIG) {
        Ok(text) => parse(&text),
        Err(_) => parse(SHIPPED),
    }
}

fn parse(text: &str) -> (Vec<Cidr>, Vec<String>) {
    let mut bad = Vec::new();
    let good = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            let c = Cidr::parse(l);
            if c.is_none() {
                bad.push(l.to_string());
            }
            c
        })
        .collect();
    (good, bad)
}

fn gateways() -> Vec<IpAddr> {
    let read = |p| std::fs::read_to_string(p).unwrap_or_default();
    let mut out = gateways_v4(&read("/proc/net/route"));
    out.extend(gateways_v6(&read("/proc/net/ipv6_route")));
    out
}

/// `Iface Destination Gateway Flags …`, addresses as hex in host byte order.
fn gateways_v4(table: &str) -> Vec<IpAddr> {
    table
        .lines()
        .skip(1)
        .filter_map(|l| {
            let gw = u32::from_str_radix(l.split_whitespace().nth(2)?, 16).ok()?;
            (gw != 0).then(|| IpAddr::V4(Ipv4Addr::from(gw.to_ne_bytes())))
        })
        .collect()
}

/// `dest prefix source prefix next-hop …`, addresses as 32 hex digits.
fn gateways_v6(table: &str) -> Vec<IpAddr> {
    table
        .lines()
        .filter_map(|l| {
            let hop = u128::from_str_radix(l.split_whitespace().nth(4)?, 16).ok()?;
            (hop != 0).then(|| IpAddr::V6(Ipv6Addr::from(hop)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_list_matches_the_shipped_policy() {
        let (ranges, bad) = parse(SHIPPED);
        assert_eq!(bad, Vec::<String>::new());
        let policy = include_str!("../../../../../policies/server/web_server_behind_proxy.yaml");
        let in_policy: Vec<Cidr> = policy
            .lines()
            .filter_map(|l| Cidr::parse(l.trim().strip_prefix("- ")?))
            .filter(|c| ranges.iter().any(|r| r.is_v4() == c.is_v4()))
            .collect();
        for r in &ranges {
            assert!(in_policy.contains(r), "{r} is not in the policy");
        }
        assert_eq!(ranges.len(), 22);
    }

    #[test]
    fn comments_are_skipped_and_typos_are_reported() {
        let (good, bad) = parse("# x\n10.0.0.0/8 # office\n\n2001:db8::7\n300.1.1.1\n");
        assert_eq!(good.len(), 2);
        assert_eq!(bad, ["300.1.1.1"]);
    }

    #[test]
    fn gateways_are_read_from_the_kernels_tables() {
        let v4 = "Iface\tDestination\tGateway \tFlags\n\
                  eth0\t00000000\t010200C0\t0003\t0\t0\t0\t00000000\n\
                  eth0\t000200C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n";
        if cfg!(target_endian = "little") {
            assert_eq!(gateways_v4(v4), ["192.0.2.1".parse::<IpAddr>().unwrap()]);
        }
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
                  fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n\
                  fe800000000000000000000000000000 40 00000000000000000000000000000000 00 \
                  00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n";
        assert_eq!(gateways_v6(v6), ["fe80::1".parse::<IpAddr>().unwrap()]);
    }
}
