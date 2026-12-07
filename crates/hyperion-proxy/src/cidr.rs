use std::net::IpAddr;
use std::str::FromStr;

/// An IPv4 or IPv6 source network. Host bits in the input address are ignored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CidrNet {
    addr: IpAddr,
    prefix: u8,
}

impl CidrNet {
    /// Matches an address from the same family against this network's prefix.
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(network) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(network) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error(
    "expected an IPv4 address with a /0 to /32 prefix or an IPv6 address with a /0 to /128 prefix"
)]
pub struct ParseCidrError;

impl FromStr for CidrNet {
    type Err = ParseCidrError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = value.split_once('/').ok_or(ParseCidrError)?;
        let addr: IpAddr = addr.parse().map_err(|_| ParseCidrError)?;
        if !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(ParseCidrError);
        }
        let prefix = prefix.parse::<u8>().map_err(|_| ParseCidrError)?;
        let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max_prefix {
            return Err(ParseCidrError);
        }
        Ok(Self { addr, prefix })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_cidr_boundaries() -> Result<(), Box<dyn std::error::Error>> {
        for (cidr, inside, outside) in [
            (
                "100.64.0.0/10",
                ["100.64.0.0", "100.127.255.255"],
                ["100.63.255.255", "100.128.0.0"],
            ),
            (
                "10.0.0.42/24",
                ["10.0.0.0", "10.0.0.255"],
                ["9.255.255.255", "10.0.1.0"],
            ),
            (
                "127.0.0.1/32",
                ["127.0.0.1", "127.0.0.1"],
                ["127.0.0.2", "::1"],
            ),
            (
                "fd7a:115c:a1e0::/48",
                [
                    "fd7a:115c:a1e0::",
                    "fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff",
                ],
                [
                    "fd7a:115c:a1df:ffff:ffff:ffff:ffff:ffff",
                    "fd7a:115c:a1e1::",
                ],
            ),
            ("::1/128", ["::1", "::1"], ["::", "::2"]),
            ("0.0.0.0/0", ["0.0.0.0", "255.255.255.255"], ["::", "::1"]),
            (
                "::/0",
                ["::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
                ["0.0.0.0", "127.0.0.1"],
            ),
        ] {
            let net: CidrNet = cidr.parse()?;
            for ip in inside {
                assert!(net.contains(ip.parse()?), "{ip} should match {cidr}");
            }
            for ip in outside {
                assert!(!net.contains(ip.parse()?), "{ip} should not match {cidr}");
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_malformed_cidrs() {
        for cidr in [
            "127.0.0.1",
            "127.0.0.1/",
            "127.0.0.1/33",
            "::1/129",
            "::1/256",
            "::1/-1",
            "::1/+64",
            "::1/64/128",
            "127.0.0.256/24",
            "fe80::1%eth0/64",
        ] {
            assert!(cidr.parse::<CidrNet>().is_err(), "accepted {cidr}");
        }
    }
}
