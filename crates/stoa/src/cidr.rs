//! CIDR ranges for the operator-allowed callback networks, and the floor of
//! addresses that can never be allowed (link-local, cloud metadata, "this
//! host" and multicast), whatever an operator configures.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

fn mask_v4(bits: u8) -> u32 {
    if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    }
}

fn mask_v6(bits: u8) -> u128 {
    if bits == 0 {
        0
    } else {
        u128::MAX << (128 - bits)
    }
}

impl Cidr {
    /// First and last address of the range as comparable integers.
    fn bounds(&self) -> (u128, u128) {
        match self.addr {
            IpAddr::V4(a) => {
                let m = mask_v4(self.prefix);
                let lo = u32::from(a) & m;
                (lo as u128, (lo | !m) as u128)
            }
            IpAddr::V6(a) => {
                let m = mask_v6(self.prefix);
                let lo = u128::from(a) & m;
                (lo, lo | !m)
            }
        }
    }

    fn same_family(&self, ip: IpAddr) -> bool {
        self.addr.is_ipv4() == ip.is_ipv4()
    }

    /// IPv4-mapped IPv6 addresses are matched as their IPv4 form.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if !self.same_family(ip) {
            return false;
        }
        let n = match ip {
            IpAddr::V4(a) => u32::from(a) as u128,
            IpAddr::V6(a) => u128::from(a),
        };
        let (lo, hi) = self.bounds();
        (lo..=hi).contains(&n)
    }

    fn overlaps(&self, other: &Cidr) -> bool {
        if self.addr.is_ipv4() != other.addr.is_ipv4() {
            return false;
        }
        let (a, b) = (self.bounds(), other.bounds());
        a.0 <= b.1 && b.0 <= a.1
    }

    /// True when this range overlaps a never-allowable network. Single
    /// metadata hosts inside broader ranges are refused at connect time
    /// instead (see `in_floor`).
    pub fn touches_floor(&self) -> bool {
        floor_networks().iter().any(|f| f.overlaps(self))
    }
}

impl FromStr for Cidr {
    type Err = String;

    /// `a.b.c.d/n` or `x::y/n`; a bare address is a single-host range.
    /// Host bits must be zero so a typo cannot silently widen a range.
    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (ip, prefix) = match s.split_once('/') {
            Some((ip, p)) => (ip, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = ip.parse().map_err(|_| format!("not an IP range: {s}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix: u8 = match prefix {
            Some(p) => p.parse().map_err(|_| format!("bad prefix length: {s}"))?,
            None => max,
        };
        if prefix > max {
            return Err(format!("prefix length out of range: {s}"));
        }
        let c = Cidr { addr, prefix };
        let (lo, _) = c.bounds();
        let network = match addr {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from(lo as u32)),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(lo)),
        };
        if network != addr {
            return Err(format!("host bits set, did you mean {network}/{prefix}"));
        }
        Ok(c)
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Whole networks that no range may overlap.
fn floor_networks() -> &'static [Cidr] {
    static FLOOR: std::sync::OnceLock<Vec<Cidr>> = std::sync::OnceLock::new();
    FLOOR.get_or_init(|| {
        [
            "0.0.0.0/8",          // "this host"
            "169.254.0.0/16",     // link-local, incl. 169.254.169.254 metadata
            "224.0.0.0/4",        // multicast
            "255.255.255.255/32", // broadcast
            "::/128",
            "fe80::/10", // link-local
            "ff00::/8",  // multicast
        ]
        .iter()
        .map(|s| s.parse().expect("floor range"))
        .collect()
    })
}

/// Metadata endpoints that sit inside ranges operators legitimately allow
/// (CGNAT/tailnet, ULA): a range may contain them, a connection may not.
fn floor_hosts() -> &'static [Cidr] {
    static HOSTS: std::sync::OnceLock<Vec<Cidr>> = std::sync::OnceLock::new();
    HOSTS.get_or_init(|| {
        [
            "100.100.100.200/32", // Alibaba metadata
            "192.0.0.192/32",     // Oracle metadata
            "fd00:ec2::254/128",  // AWS IPv6 metadata
        ]
        .iter()
        .map(|s| s.parse().expect("floor host"))
        .collect()
    })
}

/// Is `ip` an address no operator setting may ever allow? Looks through
/// IPv4-mapped and 6to4 embeddings so they cannot smuggle one in.
pub fn in_floor(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if let IpAddr::V6(v6) = ip {
        let s = v6.segments();
        if s[0] == 0x2002 {
            let v4 = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
            if in_floor(IpAddr::V4(v4)) {
                return true;
            }
        }
    }
    floor_networks()
        .iter()
        .chain(floor_hosts())
        .any(|f| f.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> Cidr {
        s.parse().unwrap()
    }

    #[test]
    fn parse_and_contain() {
        assert!(c("192.168.1.0/24").contains("192.168.1.77".parse().unwrap()));
        assert!(!c("192.168.1.0/24").contains("192.168.2.1".parse().unwrap()));
        assert!(c("fd00::/8").contains("fd12::1".parse().unwrap()));
        assert!(c("10.0.0.5").contains("10.0.0.5".parse().unwrap()));
        assert!(c("10.0.0.0/8").contains("::ffff:10.1.1.1".parse().unwrap()));
        for bad in [
            "",
            "nope",
            "10.0.0.0/33",
            "10.0.0.1/24",
            "::/129",
            "10.0.0.0/x",
        ] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn floor_ranges_are_refused() {
        for r in [
            "169.254.0.0/16",
            "169.254.169.254",
            "0.0.0.0/0",
            "::/0",
            "fe80::/10",
            "224.0.0.0/3",
        ] {
            assert!(c(r).touches_floor(), "{r}");
        }
        for r in [
            "10.0.0.0/8",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "fd00::/8",
            "127.0.0.0/8",
        ] {
            assert!(!c(r).touches_floor(), "{r}");
        }
    }

    #[test]
    fn floor_addresses() {
        for ip in [
            "169.254.169.254",
            "169.254.1.1",
            "100.100.100.200",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "2002:a9fe:a9fe::1",
            "0.0.0.0",
            "224.0.0.1",
        ] {
            assert!(in_floor(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["10.0.0.1", "100.64.0.1", "8.8.8.8", "127.0.0.1", "fd12::1"] {
            assert!(!in_floor(ip.parse().unwrap()), "{ip}");
        }
    }
}
