//! TLS/TCP HTTP/2 entry point. Hyper's upgraded CONNECT I/O is flow-controlled DATA.
use crate::{
    capsule,
    router::{Hub, now},
    tls, tunnel,
};
use anyhow::{Result, ensure};
use boring::ssl::{AlpnError, Ssl, select_next_proto};
use bytes::{Bytes, BytesMut};
use http_body_util::Empty;
use hyper::{
    HeaderMap, Method, Request, Response, body::Incoming, ext::Protocol, server::conn::http2,
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::{convert::Infallible, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{Semaphore, mpsc},
    time::timeout,
};
use tokio_boring::SslStreamBuilder;

const H2_RECV_WINDOW: u32 = 2 * 1024 * 1024;

pub async fn serve(hub: Arc<Hub>) -> Result<()> {
    let mut builder = tls::context(&hub)?;
    builder.set_alpn_select_callback(|_, offer| {
        select_next_proto(b"\x02h2", offer).ok_or(AlpnError::ALERT_FATAL)
    });
    let ctx = builder.build();
    let listener = TcpListener::bind(hub.cfg.listen).await?;
    let connections = Arc::new(Semaphore::new(256));
    eprintln!("{} MASQUE HTTP/2 listening on {}", now(), hub.cfg.listen);
    loop {
        let (socket, _) = listener.accept().await?;
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        // Batch queued capsules ourselves; don't hold small writes waiting for a TCP ACK.
        let _ = socket.set_nodelay(true);
        let handshake = SslStreamBuilder::new(Ssl::new(&ctx)?, socket);
        let hub = hub.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(stream)) = timeout(Duration::from_secs(10), handshake.accept()).await else {
                return;
            };
            if stream.ssl().selected_alpn_protocol() != Some(b"h2") {
                return;
            }
            let cert = tls::peer_id(stream.ssl(), &hub);
            let service = service_fn(move |req| {
                std::future::ready(Ok::<_, Infallible>(request(req, hub.clone(), cert)))
            });
            if let Err(e) = http2::Builder::new(TokioExecutor::new())
                // Detect lost TCP paths even when no peer is sending IP packets.
                .timer(TokioTimer::new())
                .keep_alive_interval(Duration::from_secs(30))
                .keep_alive_timeout(Duration::from_secs(15))
                .enable_connect_protocol()
                .initial_connection_window_size(H2_RECV_WINDOW)
                .initial_stream_window_size(H2_RECV_WINDOW)
                .max_concurrent_streams(8)
                .max_header_list_size(16384)
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                // Hyper may also end a keepalive timeout with a clean GOAWAY.
                eprintln!("{} H2 connection closed: cert_peer={cert:?} {e}", now());
            }
        });
    }
}
#[derive(Clone, Copy)]
enum Mode {
    Standard,
    Cloudflare,
}
fn single<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a [u8]> {
    let mut all = headers.get_all(key).iter();
    let val = all.next()?.as_bytes();
    all.next().is_none().then_some(val)
}
fn authorize(
    req: &Request<Incoming>,
    hub: &Hub,
    cert: Option<usize>,
) -> Result<(usize, Mode), &'static str> {
    if req.method() != Method::CONNECT {
        return Err("405");
    }
    match req.extensions().get::<Protocol>().map(Protocol::as_str) {
        Some("connect-ip") => {
            if single(req.headers(), "capsule-protocol") != Some(b"?1") {
                return Err("400");
            }
            let path = req.uri().path_and_query().ok_or("404")?.as_str();
            let id = tunnel::standard_peer(
                hub,
                path.as_bytes(),
                single(req.headers(), "authorization"),
            )?;
            Ok((id, Mode::Standard))
        }
        None if single(req.headers(), "cf-connect-proto") == Some(b"cf-connect-ip") => {
            cert.map(|id| (id, Mode::Cloudflare)).ok_or("403")
        }
        _ => Err("404"),
    }
}
fn request(
    mut req: Request<Incoming>,
    hub: Arc<Hub>,
    cert: Option<usize>,
) -> Response<Empty<Bytes>> {
    let accepted = authorize(&req, &hub, cert).and_then(|(id, mode)| {
        hub.register(id, crate::router::Transport::H2)
            .map(|(lease, rx)| (id, mode, lease, rx))
            .ok_or("409")
    });
    let (id, mode, lease, rx) = match accepted {
        Ok(s) => s,
        Err(status) => {
            let mut response = Response::builder().status(status);
            if status == "401" {
                response = response.header("www-authenticate", "Basic realm=\"meshscale\"");
            }
            return response.body(Empty::new()).unwrap();
        }
    };
    let upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let result = match upgrade.await {
            Ok(io) => session(TokioIo::new(io), hub, id, mode, rx).await,
            Err(e) => Err(e.into()),
        };
        lease.finish(result);
    });
    Response::builder()
        .header("capsule-protocol", "?1")
        .body(Empty::new())
        .unwrap()
}
async fn session(
    io: TokioIo<hyper::upgrade::Upgraded>,
    hub: Arc<Hub>,
    id: usize,
    mode: Mode,
    mut packets: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(io);
    let (tx, mut replies) = mpsc::channel::<Bytes>(8);
    let upload = async {
        let mut pending = BytesMut::new();
        loop {
            pending.reserve(capsule::H2_IO_CHUNK);
            if rd.read_buf(&mut pending).await? == 0 {
                ensure!(pending.is_empty(), "truncated capsule");
                return Ok(());
            }
            while let Some((ty, data)) = capsule::next(&mut pending)? {
                match mode {
                    Mode::Standard => {
                        if let Some(reply) = tunnel::on_capsule(&hub, id, ty, &data).await? {
                            tx.send(reply).await?;
                        }
                    }
                    // mihomo H2's type-0 capsule contains raw IP, NOT a Context ID.
                    Mode::Cloudflare if ty == 0 => hub.route_peer_packet(id, &data).await?,
                    Mode::Cloudflare => {}
                }
            }
        }
    };
    let download = async {
        let context_id = matches!(mode, Mode::Standard);
        if context_id {
            for frame in tunnel::settings(&hub, id)? {
                wr.write_all(&frame).await?;
            }
        }
        let mut ready = Vec::with_capacity(capsule::H2_BATCH_PACKETS);
        let mut batch = Vec::with_capacity(capsule::H2_IO_CHUNK);
        loop {
            tokio::select! {
                Some(reply) = replies.recv() => wr.write_all(&reply).await?,
                // recv_many waits for one packet, not a full batch.
                n = packets.recv_many(&mut ready, capsule::H2_BATCH_PACKETS) => {
                    if n == 0 { return Ok(()) }
                    batch.clear();
                    for packet in ready.drain(..) {
                        capsule::append_packet(&mut batch, &packet, context_id);
                    }
                    wr.write_all(&batch).await?;
                }
            }
        }
    };
    tokio::select! {r=upload=>r,r=download=>r}
}
