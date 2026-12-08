//! Linux system TUN ↔ authenticated H2 tunnel. No DNS or policy-routing changes.
mod h2;
mod profile;

use anyhow::{Context, Result, bail, ensure};
use bytes::BytesMut;
use meshscale::{
    capsule,
    packet::{MTU, endpoints},
};
use profile::{Peer, Tun};
use std::{net::IpAddr, path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use tun_rs::DeviceBuilder;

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
    let stream = timeout(Duration::from_secs(15), h2::connect(p))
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
        loop {
            let n = tun.recv(&mut packet).await?;
            if endpoints(&packet[..n]).is_some_and(|(s, d)| local(s) && mesh(d)) {
                wr.write_all(&capsule::packet(packet[..n].to_vec(), false))
                    .await?;
            }
        }
    };
    let download = async {
        let mut buf = BytesMut::new();
        let mut chunk = [0; 4096];
        loop {
            let n = rd.read(&mut chunk).await?;
            ensure!(n > 0, "server closed tunnel");
            buf.extend_from_slice(&chunk[..n]);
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
    let [file] = args.as_slice() else {
        bail!("usage: meshscale-client PROFILE.json")
    };
    let (peer, tun) = profile::load(Path::new(file))?;
    run(&peer, tun).await
}
