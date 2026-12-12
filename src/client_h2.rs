//! Meshscale's SPKI-authenticated H2 CONNECT mode (also used by mihomo).
use crate::Peer;
use anyhow::{Context, Result, ensure};
use boring::ssl::Ssl;
use bytes::Bytes;
use http_body_util::Empty;
use hyper::{Method, Request, client::conn::http2, http::uri::Authority};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_boring::SslStreamBuilder;

pub(super) async fn connect(p: &Peer) -> Result<TokioIo<hyper::upgrade::Upgraded>> {
    let socket = TcpStream::connect((p.server.as_str(), p.port))
        .await
        .context("TCP connect")?;
    socket.set_nodelay(true)?;
    let mut ctx = crate::client_tls::pinned_context(p)?;
    ctx.set_alpn_protos(b"\x02h2")?;
    let mut ssl = Ssl::new(&ctx.build())?;
    ssl.set_hostname(&p.sni)?;
    let tls = SslStreamBuilder::new(ssl, socket)
        .connect()
        .await
        .context("pinned TLS handshake")?;
    ensure!(
        tls.ssl().selected_alpn_protocol() == Some(b"h2"),
        "server did not negotiate h2"
    );
    let (mut tx, conn) = http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(15))
        // After CONNECT upgrades and tx drops, Hyper considers this tunnel idle.
        .keep_alive_while_idle(true)
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let host = p.authority();
    let req = Request::builder()
        .method(Method::CONNECT)
        .uri(host.parse::<Authority>()?)
        .header("cf-connect-proto", "cf-connect-ip")
        .body(Empty::<Bytes>::new())?;
    let res = tx.send_request(req).await?;
    ensure!(
        res.status() == 200,
        "CONNECT returned {} (409: identity already online)",
        res.status()
    );
    Ok(TokioIo::new(hyper::upgrade::on(res).await?))
}
