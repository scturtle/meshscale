//! Meshscale's SPKI-authenticated H2 CONNECT mode (also used by mihomo).
use super::profile::Peer;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boring::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::EcKey,
    hash::MessageDigest,
    pkey::PKey,
    ssl::{Ssl, SslAlert, SslContextBuilder, SslMethod, SslVerifyError, SslVerifyMode, SslVersion},
    x509::{X509, X509NameBuilder},
};
use bytes::Bytes;
use http_body_util::Empty;
use hyper::{Method, Request, client::conn::http2, http::uri::Authority};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_boring::SslStreamBuilder;

/// A pinned server key is the trust anchor (no insecure fallback, even for tests).
fn client_ssl(p: &Peer) -> Result<Ssl> {
    let pin = PKey::public_key_from_der(&STANDARD.decode(&p.public_key)?)?;
    let key = PKey::from_ec_key(EcKey::private_key_from_der(
        &STANDARD.decode(&p.private_key)?,
    )?)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "meshscale client")?;
    let name = name.build();
    // Server identifies the client by SPKI, not by this self-signed certificate's lifetime.
    let mut cert = X509::builder()?;
    cert.set_version(2)?;
    let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
    cert.set_serial_number(&serial)?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(&name)?;
    cert.set_pubkey(&key)?;
    cert.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    cert.set_not_after(Asn1Time::days_from_now(1)?.as_ref())?;
    cert.sign(&key, MessageDigest::sha256())?;
    let mut ctx = SslContextBuilder::new(SslMethod::tls())?;
    ctx.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    ctx.set_alpn_protos(b"\x02h2")?;
    ctx.set_certificate(&cert.build())?;
    ctx.set_private_key(&key)?;
    ctx.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
        if ssl
            .peer_certificate()
            .and_then(|c| c.public_key().ok())
            .is_some_and(|k| k.public_eq(&pin))
        {
            Ok(())
        } else {
            Err(SslVerifyError::Invalid(SslAlert::ACCESS_DENIED))
        }
    });
    let mut ssl = Ssl::new(&ctx.build())?;
    ssl.set_hostname(&p.sni)?;
    Ok(ssl)
}

pub(super) async fn connect(p: &Peer) -> Result<TokioIo<hyper::upgrade::Upgraded>> {
    let socket = TcpStream::connect((p.server.as_str(), p.port))
        .await
        .context("TCP connect")?;
    socket.set_nodelay(true)?;
    let tls = SslStreamBuilder::new(client_ssl(p)?, socket)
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
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let host = match p.server.parse::<std::net::Ipv6Addr>() {
        Ok(v6) => format!("[{v6}]:{}", p.port),
        Err(_) => format!("{}:{}", p.server, p.port),
    };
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
