//! RFC 9297 capsules carried on the CONNECT stream, independent of DATA boundaries.
use anyhow::{Context, Result, ensure};
use bytes::{Buf, Bytes, BytesMut};
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn varint(buf: &mut &[u8]) -> Option<u64> {
    let first = *buf.first()?;
    let len = 1 << (first >> 6);
    let mut v = (first & 63) as u64;
    for &b in buf.get(1..len)? {
        v = (v << 8) | b as u64;
    }
    *buf = &buf[len..];
    Some(v)
}
fn put(v: u64, out: &mut Vec<u8>) {
    let (size, tag) = match v {
        0..64 => (1, 0),
        64..16384 => (2, 64),
        16384..1073741824 => (4, 128),
        _ => (8, 192),
    };
    let mut bytes = v.to_be_bytes();
    bytes[8 - size] |= tag;
    out.extend_from_slice(&bytes[8 - size..]);
}
pub fn next(buf: &mut BytesMut) -> Result<Option<(u64, Bytes)>> {
    let mut data = &buf[..];
    let (Some(ty), Some(len)) = (varint(&mut data), varint(&mut data)) else {
        return Ok(None);
    };
    ensure!(len <= 65536, "capsule too large");
    if data.len() < len as usize {
        return Ok(None);
    }
    buf.advance(buf.len() - data.len());
    Ok(Some((ty, buf.split_to(len as usize).freeze())))
}
fn frame(ty: u8, payload: Vec<u8>) -> Bytes {
    let mut buf = vec![ty];
    put(payload.len() as u64, &mut buf);
    buf.extend(payload);
    buf.into()
}
/// Standard H2 DATAGRAM capsules prefix IP with Context ID 0; mihomo H2 omits it.
pub fn packet(packet: Vec<u8>, context_id: bool) -> Bytes {
    let mut out = Vec::with_capacity(packet.len() + 8);
    out.push(0);
    put((packet.len() + usize::from(context_id)) as u64, &mut out);
    if context_id {
        out.push(0)
    }
    out.extend(packet);
    out.into()
}
fn addr(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(ip) => out.extend(ip.octets()),
        IpAddr::V6(ip) => out.extend(ip.octets()),
    }
}
fn assignment(out: &mut Vec<u8>, ip: IpAddr, id: u64) {
    put(id, out);
    out.push(if ip.is_ipv4() { 4 } else { 6 });
    addr(out, ip);
    out.push(if ip.is_ipv4() { 32 } else { 128 });
}
pub fn assign(ips: &[IpAddr], request: Option<&[u8]>) -> Result<Bytes> {
    let mut remaining = ips.to_vec();
    let mut out = vec![];
    if let Some(mut req) = request {
        ensure!(!req.is_empty(), "empty address request");
        while !req.is_empty() {
            let id = varint(&mut req).context("truncated request ID")?;
            ensure!(id != 0, "zero request ID");
            let (len, zero): (usize, IpAddr) = match req.first() {
                Some(4) => (4, Ipv4Addr::UNSPECIFIED.into()),
                Some(6) => (16, Ipv6Addr::UNSPECIFIED.into()),
                _ => anyhow::bail!("invalid address family"),
            };
            ensure!(
                req.len() >= len + 2 && req[len + 1] as usize <= len * 8,
                "invalid requested prefix"
            );
            let ip = remaining
                .iter()
                .position(|a| a.is_ipv4() == zero.is_ipv4())
                .map(|i| remaining.remove(i))
                .unwrap_or(zero);
            assignment(&mut out, ip, id);
            req = &req[len + 2..];
        }
    }
    for ip in remaining {
        assignment(&mut out, ip, 0)
    }
    Ok(frame(1, out))
}
pub fn routes(nets: &[IpNet]) -> Bytes {
    let mut out = vec![];
    for n in nets {
        out.push(if n.addr().is_ipv4() { 4 } else { 6 });
        addr(&mut out, n.network());
        addr(&mut out, n.broadcast());
        out.push(0);
    }
    frame(3, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragmented_and_coalesced() {
        let mut b = BytesMut::from(&[0x40, 2, 0x40][..]);
        assert!(next(&mut b).unwrap().is_none());
        b.extend_from_slice(&[1, 42, 3, 0]);
        assert_eq!(
            next(&mut b).unwrap().unwrap(),
            (2, Bytes::from_static(&[42]))
        );
        assert_eq!(next(&mut b).unwrap().unwrap().0, 3);
        assert!(b.is_empty());
    }
    #[test]
    fn address_request_ids() {
        let ip = "10.0.0.2".parse().unwrap();
        let req = [0x40, 65, 4, 0, 0, 0, 0, 0];
        assert_eq!(
            &assign(&[ip], Some(&req)).unwrap()[..],
            &[1, 8, 0x40, 65, 4, 10, 0, 0, 2, 32]
        );
        assert!(assign(&[ip], Some(&req[..6])).is_err());
    }
}
