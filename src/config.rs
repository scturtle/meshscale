use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boring::{memcmp, pkey::PKey, sha::sha256};
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub certificate: String,
    pub private_key: String,
    pub peers: Vec<Peer>,
    pub tun: Option<Tun>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tun {
    pub name: String,
    pub addresses: Vec<IpNet>,
    #[serde(default)]
    pub routes: Vec<IpNet>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub addresses: Vec<IpAddr>,
    pub auth: Auth,
    /// Exact TCP destinations available to this certificate via ordinary H3 CONNECT.
    #[serde(default)]
    pub l4_targets: Vec<SocketAddr>,
}
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Auth {
    Basic { username: String, password: String },
    Spki { public_key: String },
}
#[derive(Default)]
pub struct Access {
    pub basic: Vec<([u8; 32], usize)>,
    pub keys: HashMap<Vec<u8>, usize>,
    pub owners: HashMap<IpAddr, usize>,
    pub routes: Vec<IpNet>,
}
impl Access {
    pub fn new(c: &Config) -> Result<Self> {
        ensure!(!c.peers.is_empty(), "at least one peer is required");
        let mut a = Self::default();
        let mut names = HashSet::new();
        for (id, p) in c.peers.iter().enumerate() {
            validate_families(p.addresses.iter().copied())?;
            for &ip in &p.addresses {
                ensure!(
                    a.owners.insert(ip, id).is_none(),
                    "duplicate peer address {ip}"
                );
                a.routes.push(ip.into());
            }
            match &p.auth {
                Auth::Basic { username, password } => {
                    ensure!(
                        p.l4_targets.is_empty(),
                        "l4_targets requires SPKI authentication"
                    );
                    ensure!(
                        !username.is_empty()
                            && !username.contains(':')
                            && !password.is_empty()
                            && names.insert(username),
                        "invalid or duplicate Basic account"
                    );
                    a.basic
                        .push((sha256(format!("{username}:{password}").as_bytes()), id));
                }
                Auth::Spki { public_key } => {
                    let der = STANDARD
                        .decode(public_key)
                        .context("invalid base64 public_key")?;
                    PKey::public_key_from_der(&der)?
                        .ec_key()
                        .context("expected an EC SPKI key")?;
                    ensure!(a.keys.insert(der, id).is_none(), "duplicate client key");
                }
            }
        }
        if let Some(t) = &c.tun {
            validate_families(t.addresses.iter().map(IpNet::addr))?;
            for n in &t.addresses {
                ensure!(
                    !a.owners.contains_key(&n.addr()),
                    "server address assigned to peer"
                );
                a.routes.push(n.addr().into());
            }
            for ip in a.owners.keys() {
                ensure!(
                    t.addresses.iter().any(|n| n.contains(ip)),
                    "{ip} not in TUN networks (missing return route)"
                );
            }
            a.routes.extend(t.routes.iter().map(IpNet::trunc));
        }
        a.routes = IpNet::aggregate(&a.routes);
        Ok(a)
    }
    pub fn basic_peer(&self, header: &[u8]) -> Option<usize> {
        let (scheme, cred) = std::str::from_utf8(header).ok()?.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let h = sha256(&STANDARD.decode(cred).ok()?);
        self.basic
            .iter()
            .find(|(key, _)| memcmp::eq(key, &h))
            .map(|(_, id)| *id)
    }
}
fn validate_families(ips: impl Iterator<Item = IpAddr>) -> Result<()> {
    let mut families = HashSet::new();
    for ip in ips {
        ensure!(
            !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_loopback()
                && families.insert(ip.is_ipv4()),
            "expected at most one unicast address per family: {ip}"
        );
    }
    ensure!(!families.is_empty(), "missing addresses");
    Ok(())
}
