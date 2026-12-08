//! mihomo h3-l4proxy: one ordinary CONNECT stream per target TCP socket.
use crate::{
    router::Hub,
    server::{header, reject},
};
use anyhow::{Context, Result};
use bytes::Bytes;
use futures::SinkExt;
use quiche::h3::Header;
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Semaphore,
    time::timeout,
};
use tokio_quiche::http3::driver::{InboundFrame, IncomingH3Headers, OutboundFrame};

static CONNECTIONS: Semaphore = Semaphore::const_new(128);

pub async fn serve(mut req: IncomingH3Headers, hub: &Hub, cert: Option<usize>) -> Result<()> {
    let Some(peer) = cert else {
        return reject(req, "403").await;
    };
    let allowed = &hub.cfg.peers[peer].l4_targets;
    if allowed.is_empty() {
        return reject(req, "403").await;
    }
    // mihomo resolves DNS locally. Dial the exact checked address (no second lookup).
    let Some(target) = header(&req.headers, b":authority")
        .and_then(|h| std::str::from_utf8(h).ok())
        .and_then(|h| h.parse::<SocketAddr>().ok())
    else {
        return reject(req, "400").await;
    };
    if !allowed.contains(&target) {
        return reject(req, "403").await;
    }
    let Ok(_permit) = CONNECTIONS.try_acquire() else {
        return reject(req, "503").await;
    };
    let socket = match timeout(Duration::from_secs(8), TcpStream::connect(target)).await {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => return reject(req, "502").await,
        Err(_) => return reject(req, "504").await,
    };
    let (mut rd, mut wr) = socket.into_split();
    req.send
        .send(OutboundFrame::Headers(
            vec![Header::new(b":status", b"200")],
            None,
        ))
        .await?;
    // Don't cancel the opposite pump on FIN: a TCP server may reply only after EOF.
    let upload = async {
        let mut fin = req.read_fin;
        while !fin {
            let Some(InboundFrame::Body(bytes, end)) = req.recv.recv().await else {
                anyhow::bail!("CONNECT upload reset")
            };
            wr.write_all(&bytes).await?;
            fin = end;
        }
        wr.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let download = async {
        let sender = req
            .send
            .get_ref()
            .context("closed CONNECT response")?
            .clone();
        let mut buf = [0u8; 16384];
        loop {
            let n = tokio::select! { r=rd.read(&mut buf)=>r?, _=sender.closed()=>anyhow::bail!("CONNECT response reset") };
            req.send
                .send(OutboundFrame::Body(
                    Bytes::copy_from_slice(&buf[..n]),
                    n == 0,
                ))
                .await?;
            if n == 0 {
                break;
            }
        }
        Ok(())
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}
