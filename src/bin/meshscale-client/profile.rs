//! Native JSON profiles contain one peer and optional TUN settings.
use anyhow::{Context, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    peer: Peer,
    tun: Option<Tun>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) struct Peer {
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub public_key: String,
    pub private_key: String,
    pub ip: Ipv4Net,
    pub ipv6: Option<Ipv6Net>,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Tun {
    pub device: String,
    #[serde(rename = "ipv4")]
    pub ipv4_network: Ipv4Net,
    #[serde(rename = "ipv6")]
    pub ipv6_network: Ipv6Net,
}
impl Default for Tun {
    fn default() -> Self {
        Self {
            device: "msmesh0".into(),
            ipv4_network: "100.112.77.0/24".parse().unwrap(),
            ipv6_network: "fd7a:115c:a1e0:77::/64".parse().unwrap(),
        }
    }
}

pub(super) fn load(path: &Path) -> Result<(Peer, Tun)> {
    parse(&std::fs::read(path).context("read profile")?)
}

fn parse(contents: &[u8]) -> Result<(Peer, Tun)> {
    let Profile { peer, tun } = serde_json::from_slice(contents)
        .context("expected a native meshscale-client JSON profile")?;
    // With no TUN settings, infer the usual /24 and /64 from the peer.
    let tun = match tun {
        Some(tun) => tun,
        None => {
            let mut tun = Tun::default();
            tun.ipv4_network = Ipv4Net::new(peer.ip.addr(), 24)?.trunc();
            if let Some(ipv6) = peer.ipv6 {
                tun.ipv6_network = Ipv6Net::new(ipv6.addr(), 64)?.trunc();
            }
            tun
        }
    };
    Ok((peer, tun))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn peer() -> Value {
        json!({
            "server": "mesh.example.org", "port": 443, "sni": "mesh.example.org",
            "public-key": "test", "private-key": "test",
            "ip": "100.112.77.4/32", "ipv6": "fd7a:115c:a1e0:77::4/128"
        })
    }

    #[test]
    fn reads_explicit_tun() -> Result<()> {
        let profile = json!({
            "peer": peer(),
            "tun": {"ipv4": "100.112.77.0/25", "ipv6": "fd7a:115c:a1e0:77::/80"}
        });
        let (_, tun) = parse(&serde_json::to_vec(&profile)?)?;
        assert_eq!(tun.ipv4_network.prefix_len(), 25);
        assert_eq!(tun.ipv6_network.prefix_len(), 80);
        assert_eq!(tun.device, "msmesh0");
        Ok(())
    }

    #[test]
    fn infers_tun_from_peer() -> Result<()> {
        let profile = json!({"peer": peer()});
        let (_, tun) = parse(&serde_json::to_vec(&profile)?)?;
        assert_eq!(tun.ipv4_network.to_string(), "100.112.77.0/24");
        assert_eq!(tun.ipv6_network.to_string(), "fd7a:115c:a1e0:77::/64");
        Ok(())
    }

    #[test]
    fn rejects_old_formats() -> Result<()> {
        for profile in [
            json!({"proxies": [peer()]}),
            json!({"peer": peer(), "meshscale-tun": {}}),
            json!({"peer": peer(), "tun": {"ipv4-network": "100.112.77.0/24"}}),
            json!({"peer": peer(), "tun": {"ipv6-network": "fd7a:115c:a1e0:77::/64"}}),
        ] {
            assert!(parse(&serde_json::to_vec(&profile)?).is_err());
        }
        Ok(())
    }
}
