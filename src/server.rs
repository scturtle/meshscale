use crate::{capsule, l4, router::Hub, tls, tunnel};
use anyhow::{Context, Result, ensure};
use boring::ssl::SslContextBuilder;
use bytes::{Bytes, BytesMut};
use datagram_socket::DgramBuffer;
use futures::{SinkExt, StreamExt};
use quiche::h3::{Header, NameValue};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::UdpSocket, task::JoinSet};
use tokio_quiche::{
    ConnectionParams, InitialQuicConnection, ServerH3Driver,
    http3::{
        driver::{InboundFrame, IncomingH3Headers, OutboundFrame, ServerH3Event},
        settings::Http3Settings,
    },
    metrics::DefaultMetrics,
    quic::ConnectionHook,
    settings::{CertificateKind, Hooks, QuicSettings, TlsCertificatePaths},
};

// tokio-quiche requests one context per listening socket. Build it up front so
// certificate/key errors fail startup rather than falling back to another context.
struct Tls(Mutex<Option<SslContextBuilder>>);
impl ConnectionHook for Tls {
    fn create_custom_ssl_context_builder(
        &self,
        _: TlsCertificatePaths<'_>,
    ) -> Option<SslContextBuilder> {
        Some(self.0.lock().unwrap().take().expect("only one listener"))
    }
}
pub async fn serve(hub: Arc<Hub>) -> Result<()> {
    let paths = TlsCertificatePaths {
        cert: &hub.cfg.certificate,
        private_key: &hub.cfg.private_key,
        kind: CertificateKind::X509,
    };
    let tls = tls::context(&hub)?;
    let hooks = Hooks {
        connection_hook: Some(Arc::new(Tls(Mutex::new(Some(tls))))),
    };
    let mut q = QuicSettings::default();
    q.alpn = vec![b"h3".to_vec()];
    q.enable_early_data = false;
    q.enable_dgram = true;
    q.verify_peer = false;
    q.max_send_udp_payload_size = 1400;
    q.max_recv_udp_payload_size = 65527;
    q.initial_max_streams_bidi = 8;
    q.handshake_timeout = Some(Duration::from_secs(10));
    q.max_idle_timeout = Some(Duration::from_secs(90));
    let socket = UdpSocket::bind(hub.cfg.listen).await?;
    let mut listeners = tokio_quiche::listen(
        [socket],
        ConnectionParams::new_server(q, paths, hooks),
        DefaultMetrics,
    )?;
    eprintln!("MASQUE HTTP/3 listening on {}", hub.cfg.listen);
    while let Some(incoming) = listeners[0].next().await {
        let conn = match incoming {
            Ok(c) => c,
            Err(e) => {
                eprintln!("accept: {e}");
                continue;
            }
        };
        let hub = hub.clone();
        tokio::spawn(async move {
            let mut settings = Http3Settings::default();
            settings.enable_extended_connect = true;
            settings.max_header_list_size = Some(16384);
            let (driver, mut ctrl) = ServerH3Driver::new(settings);
            let Ok((_conn, mut running)) = conn.handshake(driver).await else {
                return;
            };
            let cert_id = tls::peer_id(running.ssl(), &hub);
            InitialQuicConnection::resume(running);
            let mut sessions = JoinSet::new();
            while let Some(event) = ctrl.event_receiver_mut().recv().await {
                while sessions.try_join_next().is_some() {}
                if let ServerH3Event::Headers {
                    incoming_headers, ..
                } = event
                {
                    let hub = hub.clone();
                    sessions.spawn(async move {
                        if let Err(e) = session(incoming_headers, hub, cert_id).await {
                            eprintln!("tunnel closed: {e}");
                        }
                    });
                }
            }
        });
    }
    anyhow::bail!("QUIC listener stopped")
}
pub(crate) fn header<'a>(req: &'a [Header], key: &[u8]) -> Option<&'a [u8]> {
    let mut matches = req.iter().filter(|h| h.name() == key);
    let val = matches.next()?.value();
    matches.next().is_none().then_some(val)
}
fn authorize(
    h: &[Header],
    hub: &Hub,
    cert: Option<usize>,
) -> std::result::Result<usize, &'static str> {
    if header(h, b":method") != Some(b"CONNECT") {
        return Err("405");
    }
    if header(h, b"capsule-protocol") != Some(b"?1") {
        return Err("400");
    }
    let path = header(h, b":path").ok_or("400")?;
    match header(h, b":protocol") {
        Some(b"connect-ip") => tunnel::standard_peer(hub, path, header(h, b"authorization")),
        Some(b"cf-connect-ip") if path == b"/" => cert.ok_or("403"),
        _ => Err("404"),
    }
}
async fn session(req: IncomingH3Headers, hub: Arc<Hub>, cert: Option<usize>) -> Result<()> {
    if header(&req.headers, b":method") == Some(b"CONNECT")
        && !req.headers.iter().any(|h| h.name() == b":protocol")
    {
        return l4::serve(req, &hub, cert).await;
    }
    let authorized = authorize(&req.headers, &hub, cert).and_then(|id| {
        hub.register(id, crate::router::Transport::H3)
            .map(|(lease, rx)| (id, lease, rx))
            .ok_or("409")
    });
    let (id, lease, packets) = match authorized {
        Ok(s) => s,
        Err(status) => return reject(req, status).await,
    };
    tokio::select! {
        biased;
        _ = lease.revoked() => Ok(()),
        r = run_ip(req,hub,id,packets) => r,
    }
}
async fn run_ip(
    mut req: IncomingH3Headers,
    hub: Arc<Hub>,
    id: usize,
    mut packets: tokio::sync::mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let mut flow = req.dgram_flow.take().context("no datagram flow")?;
    req.send
        .send(OutboundFrame::Headers(
            vec![
                Header::new(b":status", b"200"),
                Header::new(b"capsule-protocol", b"?1"),
            ],
            None,
        ))
        .await?;
    for body in tunnel::settings(&hub, id)? {
        req.send.send(OutboundFrame::Body(body, false)).await?;
    }
    eprintln!("H3 CONNECT-IP: peer {id}");
    let mut buf = BytesMut::new();
    loop {
        tokio::select! {
            frame = flow.recv.recv() => {
                let Some(InboundFrame::Datagram(b)) = frame else { break };
                tunnel::datagram(&hub, id, b.as_slice()).await?;
            }
            frame = req.recv.recv() => {
                let Some(InboundFrame::Body(chunk, fin)) = frame else { break };
                buf.extend_from_slice(&chunk);
                while let Some((ty, data)) = capsule::next(&mut buf)? {
                    if let Some(reply)=tunnel::on_capsule(&hub,id,ty,&data).await? {
                        req.send.send(OutboundFrame::Body(reply,false)).await?;
                    }
                }
                if fin {
                    ensure!(buf.is_empty(), "truncated capsule");
                    break;
                }
            }
            packet = packets.recv() => {
                let Some(packet) = packet else { break };
                let mut data = Vec::with_capacity(packet.len() + 1);
                data.push(0); // Context ID 0; tokio-quiche supplies the Quarter Stream ID.
                data.extend(packet);
                flow.send.send(OutboundFrame::Datagram(DgramBuffer::from_slice(&data), flow.flow_id)).await?;
            }
        }
    }
    Ok(())
}
pub(crate) async fn reject(mut req: IncomingH3Headers, status: &str) -> Result<()> {
    let mut headers = vec![Header::new(b":status", status.as_bytes())];
    if status == "401" {
        headers.push(Header::new(
            b"www-authenticate",
            b"Basic realm=\"meshscale\"",
        ));
    }
    req.send.send(OutboundFrame::Headers(headers, None)).await?;
    req.send
        .send(OutboundFrame::Body(Bytes::new(), true))
        .await?;
    Ok(())
}
