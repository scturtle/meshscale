//! Linux system TUN ↔ authenticated H2 tunnel. No DNS or policy-routing changes.
mod client_h2;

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
    server: String,
    port: u16,
    sni: String,
    public_key: String,
    private_key: String,
    ip: Ipv4Net,
    ipv6: Option<Ipv6Net>,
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

async fn run(p: &Peer, t: Tun) -> Result<()> {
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
    ensure!(
        t.ipv4_network.prefix_len() > 0
            && t.ipv4_network.contains(&p.ip.addr())
            && p.ip.prefix_len() == 32,
        "IPv4 identity outside selected mesh network"
    );
    if let Some(v6) = p.ipv6 {
        ensure!(
            t.ipv6_network.prefix_len() > 0
                && t.ipv6_network.contains(&v6.addr())
                && v6.prefix_len() == 128,
            "IPv6 identity outside selected mesh network"
        );
    }
    let stream = timeout(Duration::from_secs(15), client_h2::connect(p))
        .await
        .context("H2 setup timed out")??;
    let mut builder = DeviceBuilder::new().name(&t.device).mtu(MTU as u16).ipv4(
        p.ip.addr(),
        t.ipv4_network.prefix_len(),
        None,
    );
    if let Some(v6) = p.ipv6 {
        builder = builder.ipv6(v6.addr(), t.ipv6_network.prefix_len());
    }
    let tun = builder
        .build_async()
        .context("create system TUN (requires CAP_NET_ADMIN)")?;
    eprintln!(
        "{}: {} connected to {}:{} (H2)",
        t.device,
        p.ip.addr(),
        p.server,
        p.port
    );
    let local =
        |ip| ip == IpAddr::V4(p.ip.addr()) || p.ipv6.is_some_and(|n| ip == IpAddr::V6(n.addr()));
    let mesh = |ip| match ip {
        IpAddr::V4(v) => t.ipv4_network.contains(&v),
        IpAddr::V6(v) => p.ipv6.is_some() && t.ipv6_network.contains(&v),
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
                if endpoints(&packet[..n]).is_some_and(|(s, d)| local(s) && mesh(d)) {
                    capsule::append_packet(&mut batch, &packet[..n], false);
                }
            }
            wr.write_all(&batch).await?;
        }
    };
    let download = async {
        let mut buf = BytesMut::new();
        loop {
            buf.reserve(capsule::H2_IO_CHUNK);
            ensure!(rd.read_buf(&mut buf).await? > 0, "server closed tunnel");
            while let Some((ty, packet)) = capsule::next(&mut buf)? {
                // Never inject packets bound for the host's LAN, even when IP forwarding is enabled.
                if ty == 0 && endpoints(&packet).is_some_and(|(s, d)| mesh(s) && local(d)) {
                    tun.send(&packet).await?;
                }
            }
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
    let (peer, tun) = load_profile(path)?;
    run(&peer, tun).await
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
