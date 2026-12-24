//! Linux system TUN ↔ authenticated CONNECT-IP. No DNS or policy-routing changes.
mod client_h2;
mod client_h3;
mod client_tls;
mod discovery;

use anyhow::{Context, Result, bail, ensure};
use bytes::BytesMut;
use ipnet::{Ipv4Net, Ipv6Net};
use meshscale::{
    capsule,
    packet::{MTU, endpoints},
};
use serde::Deserialize;
use std::{net::IpAddr, path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use tun_rs::DeviceBuilder;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    peer: Peer,
    tun: Option<Tun>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Peer {
    #[serde(default)]
    network: Network,
    server: String,
    port: u16,
    sni: String,
    public_key: String,
    // Consume Mihomo metadata here, not in the strict flattened Auth variants.
    #[serde(rename = "name")]
    _name: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(rename = "mtu")]
    _mtu: Option<u16>,
    #[serde(rename = "udp")]
    _udp: Option<bool>,
    #[serde(flatten)]
    auth: Auth,
}

// Never fall back from one authentication scheme to the other.
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Auth {
    Spki {
        #[serde(rename = "private-key")]
        private_key: String,
        ip: Ipv4Net,
        ipv6: Option<Ipv6Net>,
    },
    Basic {
        username: String,
        password: String,
    },
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Network {
    #[default]
    H2,
    H3,
}

impl Peer {
    fn authority(&self) -> String {
        match self.server.parse::<std::net::Ipv6Addr>() {
            Ok(v6) => format!("[{v6}]:{}", self.port),
            Err(_) => format!("{}:{}", self.server, self.port),
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Tun {
    device: String,
    #[serde(rename = "ipv4")]
    ipv4_network: Ipv4Net,
    #[serde(rename = "ipv6")]
    ipv6_network: Ipv6Net,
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

fn load_profile(path: &Path) -> Result<(Peer, Tun)> {
    parse(&std::fs::read(path).context("read profile")?)
}

fn parse(contents: &[u8]) -> Result<(Peer, Tun)> {
    let Profile { peer, tun } = serde_json::from_slice(contents)
        .context("expected a native meshscale-client JSON profile")?;
    ensure!(
        matches!(peer.kind.as_deref(), None | Some("masque")),
        "expected peer type masque"
    );
    // Infer networks only from static local configuration, never from the server.
    let tun = match (&peer.auth, tun) {
        (_, Some(tun)) => tun,
        (Auth::Spki { ip, ipv6, .. }, None) => {
            let mut tun = Tun {
                ipv4_network: Ipv4Net::new(ip.addr(), 24)?.trunc(),
                ..Tun::default()
            };
            if let Some(ipv6) = ipv6 {
                tun.ipv6_network = Ipv6Net::new(ipv6.addr(), 64)?.trunc();
            }
            tun
        }
        (Auth::Basic { .. }, None) => Tun::default(),
    };
    Ok((peer, tun))
}

async fn run(p: &Peer, t: &Tun) -> Result<()> {
    ensure!(
        !t.device.is_empty()
            && t.device.len() < 16
            && t.device
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
        "invalid interface name"
    );
    ensure!(
        !Path::new("/sys/class/net").join(&t.device).exists(),
        "interface {} already exists",
        t.device
    );
    let standard = matches!(p.auth, Auth::Basic { .. });
    let mut buf = BytesMut::new();
    enum Session {
        H2(hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>),
        H3(client_h3::Session),
    }
    let (session, (ip, ipv6)) = timeout(Duration::from_secs(15), async {
        match (p.network, &p.auth) {
            (Network::H2, _) => client_h2::connect(p, &mut buf)
                .await
                .map(|(stream, addresses)| (Session::H2(stream), addresses)),
            (Network::H3, Auth::Spki { ip, ipv6, .. }) => {
                let session = client_h3::connect(p).await?;
                Ok((Session::H3(session), (*ip, *ipv6)))
            }
            (Network::H3, Auth::Basic { .. }) => bail!("Basic authentication requires H2"),
        }
    })
    .await
    .with_context(|| format!("{:?} setup timed out", p.network))??;
    ensure!(
        t.ipv4_network.prefix_len() > 0
            && t.ipv4_network.contains(&ip.addr())
            && ip.prefix_len() == 32,
        "IPv4 identity outside selected mesh network"
    );
    if let Some(v6) = ipv6 {
        ensure!(
            t.ipv6_network.prefix_len() > 0
                && t.ipv6_network.contains(&v6.addr())
                && v6.prefix_len() == 128,
            "IPv6 identity outside selected mesh network"
        );
    }
    let mut builder = DeviceBuilder::new().name(&t.device).mtu(MTU as u16).ipv4(
        ip.addr(),
        t.ipv4_network.prefix_len(),
        None,
    );
    if let Some(v6) = ipv6 {
        builder = builder.ipv6(v6.addr(), t.ipv6_network.prefix_len());
    }
    let tun = builder
        .build_async()
        .context("create system TUN (requires CAP_NET_ADMIN)")?;
    eprintln!(
        "{}: {} connected to {}:{} ({:?})",
        t.device,
        ip.addr(),
        p.server,
        p.port,
        p.network
    );
    let local =
        |addr| addr == IpAddr::V4(ip.addr()) || ipv6.is_some_and(|n| addr == IpAddr::V6(n.addr()));
    let mesh = |ip| match ip {
        IpAddr::V4(v) => t.ipv4_network.contains(&v),
        IpAddr::V6(v) => ipv6.is_some() && t.ipv6_network.contains(&v),
    };
    let outbound = |packet: &[u8]| endpoints(packet).is_some_and(|(s, d)| local(s) && mesh(d));
    let inbound = |packet: &[u8]| endpoints(packet).is_some_and(|(s, d)| mesh(s) && local(d));
    let stream = match session {
        Session::H2(stream) => stream,
        Session::H3(session) => {
            return tokio::select! {
                r = session.run(&tun, outbound, inbound) => r,
                r = tokio::signal::ctrl_c() => Ok(r?),
            };
        }
    };
    let (mut rd, mut wr) = tokio::io::split(stream);
    let upload = async {
        let mut packet = [0; MTU + 1];
        let mut batch = Vec::with_capacity(capsule::H2_IO_CHUNK);
        loop {
            tun.readable().await?;
            batch.clear();
            // Drain what's ready; don't wait for more packets to fill the batch.
            for _ in 0..capsule::H2_BATCH_PACKETS {
                let n = match tun.try_recv(&mut packet) {
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e.into()),
                };
                if outbound(&packet[..n]) {
                    capsule::append_packet(&mut batch, &packet[..n], standard);
                }
            }
            if !batch.is_empty() {
                wr.write_all(&batch).await?;
            }
        }
    };
    let download = async {
        loop {
            // The read that delivered ADDRESS_ASSIGN may also include packet data.
            while let Some((ty, data)) = capsule::next(&mut buf)? {
                if standard && ty == 1 {
                    ensure!(
                        client_h2::assignment(&data)? == (ip, ipv6),
                        "tunnel address changed"
                    );
                }
                let mut packet = &data[..];
                if ty != 0 || (standard && capsule::varint(&mut packet) != Some(0)) {
                    continue;
                }
                // Never inject packets bound for the host's LAN, even when IP forwarding is enabled.
                if inbound(packet) {
                    tun.send(packet).await?;
                }
            }
            buf.reserve(capsule::H2_IO_CHUNK);
            ensure!(rd.read_buf(&mut buf).await? > 0, "server closed tunnel");
        }
    };
    tokio::select! {r=upload=>r,r=download=>r,r=tokio::signal::ctrl_c()=>Ok(r?)}
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let path = match args.as_slice() {
        [] => Path::new("client.json"),
        [file] => Path::new(file),
        _ => bail!("usage: meshscale-client [PROFILE.json]"),
    };
    let (mut peer, tun) = load_profile(path)?;
    discovery::run(&mut peer, &tun).await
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
    fn selects_transport_without_fallback() -> Result<()> {
        let mut profile = json!({"peer": peer()});
        assert_eq!(
            parse(&serde_json::to_vec(&profile)?)?.0.network,
            Network::H2
        );
        profile["peer"]["network"] = json!("h3");
        assert_eq!(
            parse(&serde_json::to_vec(&profile)?)?.0.network,
            Network::H3
        );
        profile["peer"]["network"] = json!("h3-l4proxy");
        assert!(parse(&serde_json::to_vec(&profile)?).is_err());
        Ok(())
    }

    #[test]
    fn accepts_mihomo_metadata_without_relaxing_auth() -> Result<()> {
        let mut p = peer();
        p["name"] = json!("home");
        p["type"] = json!("masque");
        p["mtu"] = json!(1280);
        p["udp"] = json!(true);
        let mut profile = json!({"peer": p});
        let (p, _) = parse(&serde_json::to_vec(&profile)?)?;
        assert!(matches!(p.auth, Auth::Spki { .. }));
        profile["peer"]["password"] = json!("unexpected");
        assert!(parse(&serde_json::to_vec(&profile)?).is_err());
        Ok(())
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
    fn basic_auth_does_not_accept_static_credentials() -> Result<()> {
        let mut profile = json!({"peer":{
            "server":"mesh.example.org", "port":443, "sni":"mesh.example.org",
            "public-key":"test", "username":"alice", "password":"secret"
        }});
        let (peer, _) = parse(&serde_json::to_vec(&profile)?)?;
        assert!(matches!(peer.auth, Auth::Basic { .. }));
        profile["peer"]["ip"] = json!("100.112.77.2/32");
        assert!(parse(&serde_json::to_vec(&profile)?).is_err());
        profile["peer"]["private-key"] = json!("test");
        assert!(parse(&serde_json::to_vec(&profile)?).is_err());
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
