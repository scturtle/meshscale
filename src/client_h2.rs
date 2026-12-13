//! H2: standard CONNECT-IP with Basic auth, or the SPKI mode used by mihomo.
use crate::{Auth, Peer};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boring::ssl::Ssl;
use bytes::{Bytes, BytesMut};
use http_body_util::Empty;
use hyper::{
    Method, Request,
    client::conn::http2,
    ext::Protocol,
    header::{AUTHORIZATION, HeaderValue},
    http::uri::Authority,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use ipnet::{Ipv4Net, Ipv6Net};
use meshscale::capsule;
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use tokio::{io::AsyncReadExt, net::TcpStream};
use tokio_boring::SslStreamBuilder;

fn request(p: &Peer) -> Result<Request<Empty<Bytes>>> {
    let host = p.authority();
    let req = Request::builder().method(Method::CONNECT);
    let req = match &p.auth {
        Auth::Spki { .. } => req
            .uri(host.parse::<Authority>()?)
            .header("cf-connect-proto", "cf-connect-ip"),
        Auth::Basic { username, password } => {
            ensure!(
                !username.is_empty() && !username.contains(':') && !password.is_empty(),
                "invalid Basic credentials"
            );
            let encoded = STANDARD.encode(format!("{username}:{password}"));
            let mut auth = HeaderValue::from_str(&format!("Basic {encoded}"))?;
            auth.set_sensitive(true);
            req.uri(format!("https://{host}/.well-known/masque/ip/*/*/"))
                .extension(Protocol::from_static("connect-ip"))
                .header("capsule-protocol", "?1")
                .header(AUTHORIZATION, auth)
        }
    }
    .body(Empty::<Bytes>::new())?;
    Ok(req)
}

type Addresses = (Ipv4Net, Option<Ipv6Net>);

/// RFC 9484 ADDRESS_ASSIGN. This client supports one host address per family.
pub(super) fn assignment(mut data: &[u8]) -> Result<Addresses> {
    let (mut v4, mut v6) = (None, None);
    while !data.is_empty() {
        // We never issue ADDRESS_REQUEST, so only unsolicited assignments are valid.
        ensure!(
            capsule::varint(&mut data) == Some(0),
            "invalid assignment ID"
        );
        match data.split_off_first() {
            Some(4) if v4.is_none() => {
                let bytes: [u8; 4] = data
                    .split_off(..4)
                    .context("truncated IPv4 assignment")?
                    .try_into()?;
                ensure!(data.split_off_first() == Some(&32), "expected IPv4 /32");
                v4 = Some(Ipv4Net::from(Ipv4Addr::from(bytes)));
            }
            Some(6) if v6.is_none() => {
                let bytes: [u8; 16] = data
                    .split_off(..16)
                    .context("truncated IPv6 assignment")?
                    .try_into()?;
                ensure!(data.split_off_first() == Some(&128), "expected IPv6 /128");
                v6 = Some(Ipv6Net::from(Ipv6Addr::from(bytes)));
            }
            _ => anyhow::bail!("invalid or unsupported ADDRESS_ASSIGN"),
        }
    }
    Ok((v4.context("no assigned IPv4 address")?, v6))
}

pub(super) async fn connect(
    p: &Peer,
    buf: &mut BytesMut,
) -> Result<(TokioIo<hyper::upgrade::Upgraded>, Addresses)> {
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
    let (mut tx, mut conn) = http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        // Keep a high-RTT download from stalling on HTTP/2 flow control.
        .initial_stream_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024)
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(15))
        // After CONNECT upgrades and tx drops, Hyper considers this tunnel idle.
        .keep_alive_while_idle(true)
        .handshake(TokioIo::new(tls))
        .await?;
    let req = request(p)?;
    if matches!(p.auth, Auth::Basic { .. }) {
        // Hyper exposes the peer's SETTINGS flag but no notification for it.
        // The setup timeout bounds this wait; never send :protocol before opt-in.
        while !conn.is_extended_connect_protocol_enabled() {
            tokio::select! {
                result = &mut conn => {
                    result?;
                    anyhow::bail!("server closed before extended CONNECT");
                }
                _ = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
        }
    }
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let res = tx.send_request(req).await?;
    ensure!(res.status() == 200, "CONNECT returned {}", res.status());
    if matches!(p.auth, Auth::Basic { .. }) {
        ensure!(
            res.headers()
                .get("capsule-protocol")
                .is_some_and(|v| v == "?1"),
            "server did not negotiate capsules"
        );
    }
    let mut stream = TokioIo::new(hyper::upgrade::on(res).await?);
    let addresses = match p.auth {
        Auth::Spki { ip, ipv6, .. } => (ip, ipv6),
        Auth::Basic { .. } => read_assignment(&mut stream, buf).await?,
    };
    Ok((stream, addresses))
}

async fn read_assignment(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    buf: &mut BytesMut,
) -> Result<Addresses> {
    loop {
        ensure!(
            stream.read_buf(buf).await? > 0,
            "tunnel closed before ADDRESS_ASSIGN"
        );
        while let Some((ty, data)) = capsule::next(buf)? {
            if ty == 1 {
                return assignment(&data);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn assignment_preserves_following_datagrams() -> Result<()> {
        let ips = ["100.112.77.2".parse()?, "fd7a:115c:a1e0:77::2".parse()?];
        let mut data = capsule::assign(&ips, None)?.to_vec();
        capsule::append_packet(&mut data, b"packet", true);
        let mut buf = BytesMut::new();
        let (ip, ipv6) = read_assignment(&mut &data[..], &mut buf).await?;
        assert_eq!(ip.to_string(), "100.112.77.2/32");
        assert_eq!(ipv6.unwrap().to_string(), "fd7a:115c:a1e0:77::2/128");
        let (ty, payload) = capsule::next(&mut buf)?.unwrap();
        assert_eq!(ty, 0);
        assert_eq!(&payload[..], b"\0packet");
        Ok(())
    }

    #[test]
    fn rejects_invalid_assignments() {
        let v4 = [0, 4, 10, 0, 0, 1, 32];
        assert!(assignment(&v4).is_ok());
        assert!(assignment(&v4.repeat(2)).is_err());
        for n in 0..v4.len() {
            assert!(assignment(&v4[..n]).is_err());
        }
        assert!(assignment(&[0, 4, 10, 0, 0, 1, 24]).is_err());
        assert!(assignment(&[0, 6, 1]).is_err());
        assert!(assignment(&[1, 4, 10, 0, 0, 1, 32]).is_err());
    }
}
