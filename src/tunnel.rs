//! The standard CONNECT-IP resource and capsule semantics are shared by H2 and H3.
use crate::{capsule, router::Hub};
use anyhow::Result;
use bytes::Bytes;

pub fn standard_peer(hub: &Hub, path: &[u8], auth: Option<&[u8]>) -> Result<usize, &'static str> {
    if !matches!(
        path,
        b"/.well-known/masque/ip/*/*/" | b"/.well-known/masque/ip/%2A/%2A/"
    ) {
        return Err("404");
    }
    auth.and_then(|h| hub.access.basic_peer(h)).ok_or("401")
}
pub fn settings(hub: &Hub, id: usize) -> Result<[Bytes; 2]> {
    Ok([
        capsule::assign(&hub.cfg.peers[id].addresses, None)?,
        capsule::routes(&hub.access.routes),
    ])
}
pub async fn datagram(hub: &Hub, id: usize, mut data: &[u8]) -> Result<()> {
    if capsule::varint(&mut data) == Some(0) {
        hub.route_peer_packet(id, data).await?;
    }
    Ok(())
}
pub async fn on_capsule(hub: &Hub, id: usize, ty: u64, data: &[u8]) -> Result<Option<Bytes>> {
    match ty {
        0 => datagram(hub, id, data).await?,
        2 => {
            return Ok(Some(capsule::assign(
                &hub.cfg.peers[id].addresses,
                Some(data),
            )?));
        }
        _ => {} // Never install client-supplied routes (mihomo advertises 0/0).
    }
    Ok(None)
}
