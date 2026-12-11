//! SPKI-authenticated H3 extended CONNECT. IP data uses QUIC DATAGRAM, not a reliable byte stream.
use crate::{Peer, client_tls};
use anyhow::{Context, Result, anyhow, bail, ensure};
use boring::ssl::SslContextBuilder;
use bytes::BytesMut;
use futures::SinkExt;
use meshscale::{
    capsule,
    h3::{ip_datagram, transport_settings},
    packet::MTU,
};
use quiche::h3::{Header, NameValue};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{UdpSocket, lookup_host},
    sync::oneshot,
};
use tokio_quiche::{
    ClientH3Controller, ClientH3Driver, ConnectionParams,
    http3::{
        driver::{
            ClientH3Event, DatagramFlowInfo, H3Event, InboundFrame, IncomingH3Headers,
            NewClientRequest, OutboundFrame,
        },
        settings::Http3Settings,
    },
    quic::{ConnectionHook, QuicCommand, connect_with_config},
    settings::{CertificateKind, Hooks, TlsCertificatePaths},
};
use tun_rs::AsyncDevice;

const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x8;
const SETTINGS_H3_DATAGRAM: u64 = 0x33;

struct PinnedTls(Mutex<Option<SslContextBuilder>>);
impl ConnectionHook for PinnedTls {
    fn create_custom_ssl_context_builder(
        &self,
        _: TlsCertificatePaths<'_>,
    ) -> Option<SslContextBuilder> {
        Some(
            self.0
                .lock()
                .unwrap()
                .take()
                .expect("one TLS context per client connection"),
        )
    }
}

pub(super) struct Session {
    ctrl: ClientH3Controller,
    stream: IncomingH3Headers,
    flow: DatagramFlowInfo,
}

async fn next_event(ctrl: &mut ClientH3Controller) -> Result<ClientH3Event> {
    match ctrl
        .event_receiver_mut()
        .recv()
        .await
        .context("H3 connection closed")?
    {
        ClientH3Event::Core(
            e @ (H3Event::ConnectionShutdown(_)
            | H3Event::ConnectionError(_)
            | H3Event::ResetStream { .. }
            | H3Event::StreamClosed { .. }),
        ) => bail!("H3 tunnel closed: {e:?}"),
        event => Ok(event),
    }
}

pub(super) async fn connect(p: &Peer) -> Result<Session> {
    let addr = lookup_host((p.server.as_str(), p.port))
        .await?
        .next()
        .context("no address for H3 server")?;
    let udp = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    udp.connect(addr).await?;
    let q = transport_settings();
    // tokio-quiche 0.23 invokes the TLS hook only when tls_cert is Some. The hook
    // supplies the entire context from memory; these paths are never opened.
    let paths = TlsCertificatePaths {
        cert: "",
        private_key: "",
        kind: CertificateKind::X509,
    };
    let params = ConnectionParams::new_client(
        q,
        Some(paths),
        Hooks {
            connection_hook: Some(Arc::new(PinnedTls(Mutex::new(Some(
                client_tls::pinned_context(p)?,
            ))))),
        },
    );
    let mut h3 = Http3Settings::default();
    h3.enable_extended_connect = true;
    h3.max_header_list_size = Some(16384);
    let (driver, mut ctrl) = ClientH3Driver::new(h3);
    let mut socket = tokio_quiche::socket::Socket::try_from(udp)?;
    // Match the server listener: probe Linux UDP offloads / SO_TXTIME rather
    // than passing the all-disabled capabilities of a freshly wrapped socket.
    #[cfg(target_os = "linux")]
    socket.apply_max_capabilities();
    let _conn = connect_with_config(socket, Some(&p.sni), &params, driver)
        .await
        .map_err(anyhow::Error::from_boxed)
        .context("pinned TLS handshake (QUIC)")?;
    let (body_writer, _body) = oneshot::channel(); // Keep CONNECT open (no FIN on HEADERS).
    ctrl.request_sender()
        .send(NewClientRequest {
            request_id: 0,
            headers: vec![
                Header::new(b":method", b"CONNECT"),
                Header::new(b":scheme", b"https"),
                Header::new(b":authority", p.authority().as_bytes()),
                Header::new(b":path", b"/"),
                Header::new(b":protocol", b"cf-connect-ip"),
                Header::new(b"capsule-protocol", b"?1"),
            ],
            body_writer: Some(body_writer),
        })
        .map_err(|_| anyhow!("H3 request channel closed"))?;
    // tokio-quiche 0.23 forwards SETTINGS on the first H3 event. Waiting for
    // them before submitting CONNECT deadlocks; check them before accepting IP.
    let mut negotiated = false;
    loop {
        let event = next_event(&mut ctrl).await?;
        if let ClientH3Event::Core(H3Event::IncomingSettings { settings }) = &event {
            negotiated = settings.contains(&(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1))
                && settings.contains(&(SETTINGS_H3_DATAGRAM, 1));
        }
        if let ClientH3Event::Core(H3Event::IncomingHeaders(mut stream)) = event {
            let status = stream
                .headers
                .iter()
                .find(|h| h.name() == b":status")
                .context("missing CONNECT status")?
                .value();
            ensure!(
                status == b"200",
                "H3 CONNECT returned {}",
                String::from_utf8_lossy(status)
            );
            ensure!(
                negotiated,
                "server did not negotiate H3 extended CONNECT and DATAGRAM"
            );
            ensure!(!stream.read_fin, "server closed CONNECT stream");
            let flow = stream.dgram_flow.take().context("no H3 DATAGRAM flow")?;
            return Ok(Session { ctrl, stream, flow });
        }
    }
}

async fn inject(
    tun: &AsyncDevice,
    mut data: &[u8],
    allowed: &impl Fn(&[u8]) -> bool,
) -> Result<()> {
    if capsule::varint(&mut data) == Some(0) && allowed(data) {
        tun.send(data).await?;
    }
    Ok(())
}

impl Session {
    pub(super) async fn run(
        mut self,
        tun: &AsyncDevice,
        outbound: impl Fn(&[u8]) -> bool,
        inbound: impl Fn(&[u8]) -> bool,
    ) -> Result<()> {
        let mut packet = [0; MTU + 1];
        let mut capsules = BytesMut::new();
        let mut ping = tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                n = tun.recv(&mut packet) => {
                    let data = &packet[..n?];
                    if outbound(data) {
                        let frame = OutboundFrame::Datagram(ip_datagram(data), self.flow.flow_id);
                        self.flow.send.send(frame).await?;
                    }
                }
                frame = self.flow.recv.recv() => {
                    let Some(InboundFrame::Datagram(d)) = frame else { bail!("H3 DATAGRAM flow closed") };
                    inject(tun, d.as_slice(), &inbound).await?;
                }
                frame = self.stream.recv.recv() => {
                    let Some(InboundFrame::Body(b, fin)) = frame else { bail!("H3 CONNECT stream closed") };
                    capsules.extend_from_slice(&b);
                    while let Some((ty, data)) = capsule::next(&mut capsules)? {
                        // Configured addresses/routes are authoritative, not peer-supplied settings.
                        if ty == 0 { inject(tun, &data, &inbound).await?; }
                    }
                    ensure!(!fin, "server closed H3 tunnel");
                }
                event = next_event(&mut self.ctrl) => { event?; }
                _ = ping.tick() => {
                    let ping = QuicCommand::Custom(Box::new(|conn| { let _ = conn.send_ack_eliciting(); }));
                    self.ctrl.cmd_sender().send(ping).map_err(|_| anyhow!("H3 command channel closed"))?;
                }
            }
        }
    }
}
