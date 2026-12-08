//! Validate mesh IP packet lengths before reading source and destination addresses.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MTU: usize = 1280;

pub fn endpoints(p: &[u8]) -> Option<(IpAddr, IpAddr)> {
    if p.len() > MTU {
        return None;
    }
    match p.first()? >> 4 {
        4 if p.len() >= 20
            && p[0] & 15 >= 5
            && usize::from(p[0] & 15) * 4 <= p.len()
            && usize::from(u16::from_be_bytes([p[2], p[3]])) == p.len() =>
        {
            let ip = |i| Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3]).into();
            Some((ip(12), ip(16)))
        }
        6 if p.len() >= 40 && usize::from(u16::from_be_bytes([p[4], p[5]])) + 40 == p.len() => {
            let ip = |i| Ipv6Addr::from(<[u8; 16]>::try_from(&p[i..i + 16]).unwrap()).into();
            Some((ip(8), ip(24)))
        }
        _ => None,
    }
}
