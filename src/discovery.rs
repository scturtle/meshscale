//! Discover a single IPv4 endpoint published as A + HTTPS, without changing TLS identity.
use crate::{Network, Peer, Tun};
use anyhow::{Context, Result, ensure};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use tokio::{
    process::Command,
    time::{Duration, sleep, timeout},
};

fn endpoint(answer: &str, network: Network) -> Option<SocketAddrV4> {
    let alpn = match network {
        Network::H2 => "h2",
        Network::H3 => "h3",
    };
    let mut ips = answer
        .lines()
        .filter_map(|line| line.parse::<Ipv4Addr>().ok());
    let ip = ips.next()?;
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
    let (_, port) = answer
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let priority = fields.next()?.parse::<u16>().ok()?;
            if priority == 0 || fields.next()? != "." {
                return None;
            }
            let mut matches = false;
            let mut port = None;
            for field in fields {
                let (key, value) = field.split_once('=')?;
                match key {
                    "alpn" => matches = value.trim_matches('"').split(',').any(|s| s == alpn),
                    "port" => port = value.parse::<u16>().ok().filter(|p| *p != 0),
                    "mandatory" => return None,
                    _ => (),
                }
            }
            matches.then_some((priority, port?))
        })
        .min()?;
    Some(SocketAddrV4::new(ip, port))
}

async fn lookup(name: &str, network: Network) -> Result<Option<SocketAddrV4>> {
    // Bypass LAN DNS interception. One bounded dig process, no shell or profile data.
    let fqdn = format!("{name}.");
    let out = timeout(
        Duration::from_secs(6),
        Command::new("dig")
            .args([
                "-r",
                "@1.1.1.1",
                "+https",
                "+tls-ca",
                "+tls-hostname=cloudflare-dns.com",
                "+time=2",
                "+tries=1",
                "+short",
                &fqdn,
                "A",
                &fqdn,
                "HTTPS",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await?
    .context("run dig for DNS discovery")?;
    ensure!(out.status.success(), "dig exited with {}", out.status);
    Ok(endpoint(std::str::from_utf8(&out.stdout)?, network))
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
    #[test]
    fn selects_matching_service_by_priority() {
        let answer = "192.0.2.5\n1 . alpn=\"h3\" port=443\n3 . port=1234 alpn=h2\n2 . alpn=\"h2,http/1.1\" port=12645\n";
        assert_eq!(
            endpoint(answer, Network::H2).unwrap().to_string(),
            "192.0.2.5:12645"
        );
        assert_eq!(endpoint(answer, Network::H3).unwrap().port(), 443);
    }
    #[test]
    fn ignores_incomplete_or_unrelated_answers() {
        for rr in [
            "",
            "1 . alpn=h2",
            "1 . alpn=h2 port=0",
            "1 . alpn=h2 port=65536",
            "1 . alpn=h3 port=8443",
            "1 elsewhere. alpn=h2 port=443",
            "0 . alpn=h2 port=443",
        ] {
            assert!(endpoint(&format!("192.0.2.5\n{rr}"), Network::H2).is_none());
        }
        for ip in ["", "198.18.0.10", "192.0.2.5\n192.0.2.6"] {
            assert!(endpoint(&format!("{ip}\n1 . alpn=h2 port=443"), Network::H2).is_none());
        }
    }
}
