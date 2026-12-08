//! Native profiles contain one `peer`; also accept existing JSON-formatted mihomo H2 files.
use anyhow::{Context, Result, bail, ensure};
use ipnet::{Ipv4Net, Ipv6Net};
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
struct Profile {
    peer: Option<Peer>,
    #[serde(default)]
    proxies: Vec<LegacyProxy>,
    // Do not interpret mihomo's `tun` block: its DNS/routing options have different semantics.
    #[serde(default, rename = "meshscale-tun")]
    tun: Tun,
}

#[derive(Deserialize)]
struct LegacyProxy {
    #[serde(rename = "type")]
    kind: String,
    network: String,
    #[serde(flatten)]
    peer: Peer,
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
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(super) struct Tun {
    pub device: String,
    pub ipv4_network: Ipv4Net,
    pub ipv6_network: Ipv6Net,
}
impl Default for Tun {
    fn default() -> Self {
        Self {
            device: "msmesh0".into(),
            ipv4_network: "10.77.0.0/24".parse().unwrap(),
            ipv6_network: "fd77::/64".parse().unwrap(),
        }
    }
}

pub(super) fn load(path: &Path) -> Result<(Peer, Tun)> {
    let Profile {
        peer,
        mut proxies,
        tun,
    } = serde_json::from_slice(&std::fs::read(path).context("read profile")?)
        .context("expected JSON profile from clients.py")?;
    let peer = match (peer, proxies.len()) {
        (Some(p), 0) => p,
        (None, 1) => {
            let p = proxies.pop().unwrap();
            ensure!(
                p.kind == "masque" && p.network == "h2",
                "expected a MASQUE H2 profile"
            );
            p.peer
        }
        _ => bail!("expected one native peer or one legacy H2 proxy"),
    };
    Ok((peer, tun))
}
