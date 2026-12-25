//! Discover a single IPv4 endpoint published as A + HTTPS, without changing TLS identity.
use crate::{Network, Peer, Tun};
use anyhow::{Context, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use system_resolver::{CLASS_IN, Record};
use tokio::time::{Duration, sleep, timeout};

const A: u16 = 1;
const HTTPS: u16 = 65;

fn number(data: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(data.split_off(..2)?.try_into().ok()?))
}

// RFC 9460: only ServiceMode with TargetName "." and explicit ALPN and port.
fn service(mut data: &[u8], alpn: &[u8]) -> Option<(u16, u16)> {
    let priority = number(&mut data)?;
    if priority == 0 || *data.split_off_first()? != 0 {
        return None;
    }
    let mut matches = false;
    let mut port = None;
    let mut previous = 0;
    while !data.is_empty() {
        let key = number(&mut data)?;
        // Keys must increase. Also reject key 0 (unsupported mandatory parameters).
        if key <= previous {
            return None;
        }
        previous = key;
        let len = number(&mut data)? as usize;
        let mut value = data.split_off(..len)?;
        match key {
            1 => {
                while !value.is_empty() {
                    let n = *value.split_off_first()? as usize;
                    if n == 0 {
                        return None;
                    }
                    matches |= value.split_off(..n)? == alpn;
                }
            }
            3 if len == 2 => port = number(&mut value).filter(|p| *p != 0),
            3 => return None,
            _ => {}
        }
    }
    matches.then_some((priority, port?))
}

fn endpoint(addresses: &[Record], services: &[Record], network: Network) -> Option<SocketAddrV4> {
    // The system resolver may return CNAMEs alongside the requested records.
    let mut ips = addresses
        .iter()
        .filter(|r| r.class == CLASS_IN && r.rtype == A);
    let bytes: [u8; 4] = ips.next()?.rdata.as_slice().try_into().ok()?;
    let ip = Ipv4Addr::from(bytes);
    // Don't switch back and forth between round-robin answers or use Fake-IP.
    if ips.next().is_some()
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
        || matches!(ip.octets(), [198, 18 | 19, ..])
    {
        return None;
    }
    let alpn = match network {
        Network::H2 => b"h2",
        Network::H3 => b"h3",
    };
    let (_, port) = services
        .iter()
        .filter(|r| r.class == CLASS_IN && r.rtype == HTTPS)
        .filter_map(|r| service(&r.rdata, alpn))
        .min()?;
    Some(SocketAddrV4::new(ip, port))
}

async fn query(name: &str, kind: u16) -> Result<Vec<Record>> {
    // res_query is blocking. Never stall the single-threaded tunnel runtime.
    let fqdn = format!("{name}.");
    Ok(tokio::task::spawn_blocking(move || system_resolver::lookup(&fqdn, kind)).await??)
}

async fn lookup(name: &str, network: Network) -> Result<Option<SocketAddrV4>> {
    let (addresses, services) = timeout(Duration::from_secs(6), async {
        tokio::try_join!(query(name, A), query(name, HTTPS))
    })
    .await
    .context("system DNS lookup timed out")??;
    Ok(endpoint(&addresses, &services, network))
}

pub async fn run(peer: &mut Peer, tun: &Tun) -> Result<()> {
    let name = peer.sni.trim_end_matches('.').to_owned();
    if name.parse::<IpAddr>().is_ok()
        || !name.contains('.')
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return crate::run(peer, tun).await;
    }
    let mut next = lookup(&name, peer.network).await.unwrap_or_else(|e| {
        eprintln!("DNS discovery: {e:#}; using configured endpoint");
        None
    });
    loop {
        if let Some(addr) = next {
            eprintln!("DNS {name}: {addr}");
            peer.server = addr.ip().to_string();
            peer.port = addr.port();
        }
        // Keep polling independently of packet processing. Only a complete,
        // different answer can cancel the tunnel and release its TUN device.
        next = tokio::select! {
            result = crate::run(peer, tun) => return result,
            changed = async {
                loop {
                    sleep(Duration::from_secs(60)).await;
                    if let Ok(Some(addr)) = lookup(&name, peer.network).await
                        && (peer.port != addr.port() || peer.server != addr.ip().to_string()) {
                        break addr;
                    }
                }
            } => Some(changed),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rr(kind: u16, data: &[u8]) -> Record {
        Record::new(
            "mesh.example.org",
            kind,
            CLASS_IN,
            Duration::from_secs(60),
            data.to_vec(),
        )
    }

    // Priority 2, target ".", ALPN h2 + http/1.1, port 12645.
    const H2: &[u8] = b"\0\x02\0\0\x01\0\x0c\x02h2\x08http/1.1\0\x03\0\x02\x31\x65";

    #[test]
    fn selects_matching_service_by_priority() {
        let ips = [rr(5, b"\0"), rr(A, &[192, 0, 2, 5])];
        let services = [
            rr(HTTPS, b"\0\x01\0\0\x01\0\x03\x02h3\0\x03\0\x02\x01\xbb"),
            rr(HTTPS, b"\0\x03\0\0\x01\0\x03\x02h2\0\x03\0\x02\x04\xd2"),
            rr(HTTPS, H2),
        ];
        assert_eq!(
            endpoint(&ips, &services, Network::H2).unwrap().to_string(),
            "192.0.2.5:12645"
        );
        assert_eq!(endpoint(&ips, &services, Network::H3).unwrap().port(), 443);
    }

    #[test]
    fn rejects_incomplete_or_unrelated_services() {
        for n in 0..H2.len() {
            assert!(service(&H2[..n], b"h2").is_none());
        }
        for (index, value) in [(1, 0), (2, 1), (4, 0), (7, 20), (20, 1), (22, 1)] {
            let mut bad = H2.to_vec();
            bad[index] = value;
            assert!(service(&bad, b"h2").is_none());
        }
        let mut zero_port = H2.to_vec();
        zero_port[H2.len() - 2..].fill(0);
        assert!(service(&zero_port, b"h2").is_none());
        assert!(service(H2, b"h3").is_none());
    }

    #[test]
    fn rejects_missing_fake_or_ambiguous_addresses() {
        let services = [rr(HTTPS, H2)];
        for ips in [
            vec![],
            vec![rr(A, &[198, 18, 0, 10])],
            vec![rr(A, &[192, 0, 2, 5]), rr(A, &[192, 0, 2, 6])],
        ] {
            assert!(endpoint(&ips, &services, Network::H2).is_none());
        }
    }
}
