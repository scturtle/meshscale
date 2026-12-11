use bytes::BufMut;
use datagram_socket::DgramBuffer;
use std::time::Duration;
use tokio_quiche::settings::QuicSettings;

/// Common QUIC transport parameters for the native endpoints. BBRv2 gives
/// tokio-quiche release times for splitting GSO batches; a single large burst
/// can overflow a CONNECT-IP peer's DATAGRAM queue even on a lossless path.
/// Pair these settings with the endpoint's verifying TLS context (not a default context).
pub fn transport_settings() -> QuicSettings {
    let mut q = QuicSettings::default();
    q.alpn = vec![b"h3".to_vec()];
    q.enable_dgram = true;
    q.enable_early_data = false;
    // Both endpoints install their own BoringSSL context and peer verifier.
    q.verify_peer = false;
    q.cc_algorithm = "bbr2".into();
    q.enable_pacing = true;
    q.max_send_udp_payload_size = 1400;
    q.max_recv_udp_payload_size = 65527;
    q.handshake_timeout = Some(Duration::from_secs(10));
    q.max_idle_timeout = Some(Duration::from_secs(90));
    q
}

pub fn ip_datagram(packet: &[u8]) -> DgramBuffer {
    // Leave room for tokio-quiche to prepend any Quarter Stream ID varint in place.
    const HEADROOM: usize = 8;
    let mut data = DgramBuffer::with_capacity_and_headroom(HEADROOM + 1 + packet.len(), HEADROOM);
    data.put_u8(0); // CONNECT-IP Context ID
    data.put_slice(packet);
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_has_context_and_driver_headroom() {
        for n in [64, 128, crate::packet::MTU] {
            let packet = vec![0xab; n];
            let mut data = ip_datagram(&packet);
            assert_eq!(data.as_slice()[0], 0);
            assert_eq!(&data.as_slice()[1..], &packet);
            let prefix = [0xff; 8];
            data.try_add_prefix(&prefix).unwrap();
            assert_eq!(&data.as_slice()[..8], &prefix);
            assert_eq!(&data.as_slice()[9..], &packet);
        }
    }
}
