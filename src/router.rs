use crate::config::{Access, Config};
use anyhow::Result;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{Notify, mpsc};
use tun_rs::{AsyncDevice, DeviceBuilder};

pub use meshscale::packet::MTU;
use meshscale::packet::endpoints;
pub struct Hub {
    pub cfg: Config,
    pub access: Access,
    tun: Option<AsyncDevice>,
    slots: Mutex<Vec<Option<Arc<Slot>>>>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    H2,
    H3,
}
struct Slot {
    transport: Transport,
    tx: mpsc::Sender<Vec<u8>>,
    full_drops: AtomicU64,
    revoked: Notify,
}
pub struct Lease {
    slot: Arc<Slot>,
    hub: Arc<Hub>,
    id: usize,
}
impl Lease {
    pub async fn revoked(&self) {
        self.slot.revoked.notified().await;
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let mut slots = self.hub.slots.lock().unwrap();
        if slots[self.id]
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(s, &self.slot))
        {
            slots[self.id] = None;
        }
        drop(slots);
        let dropped = self.slot.full_drops.load(Ordering::Relaxed);
        if dropped != 0 {
            eprintln!("peer {}: queue full, dropped {dropped} packets", self.id);
        }
    }
}
impl Hub {
    pub fn new(cfg: Config, access: Access) -> Result<Arc<Self>> {
        let tun = if let Some(t) = &cfg.tun {
            let mut b = DeviceBuilder::new().name(&t.name).mtu(MTU as u16);
            for net in &t.addresses {
                b = match net.addr() {
                    IpAddr::V4(ip) => b.ipv4(ip, net.prefix_len(), None),
                    IpAddr::V6(ip) => b.ipv6(ip, net.prefix_len()),
                };
            }
            Some(b.build_async()?)
        } else {
            None
        };
        Ok(Arc::new(Self {
            slots: Mutex::new(vec![None; cfg.peers.len()]),
            cfg,
            access,
            tun,
        }))
    }
    pub fn register(
        self: &Arc<Self>,
        id: usize,
        transport: Transport,
    ) -> Option<(Lease, mpsc::Receiver<Vec<u8>>)> {
        let mut slots = self.slots.lock().unwrap();
        if let Some(old) = &slots[id] {
            // A lost UDP path can't deliver CONNECTION_CLOSE. Allow an authenticated
            // fallback to replace that lease without waiting for QUIC's idle timeout.
            if (old.transport, transport) != (Transport::H3, Transport::H2) {
                return None;
            }
            old.revoked.notify_one();
        }
        let capacity = match transport {
            // H2 write backpressure can stall the drain during bursts. Keep the
            // larger per-peer queue limited to H2; H3 datagrams keep their old limit.
            Transport::H2 => 1024,
            Transport::H3 => 128,
        };
        let (tx, rx) = mpsc::channel(capacity);
        let slot = Arc::new(Slot {
            transport,
            tx,
            full_drops: AtomicU64::new(0),
            revoked: Notify::new(),
        });
        slots[id] = Some(slot.clone());
        Some((
            Lease {
                hub: self.clone(),
                slot,
                id,
            },
            rx,
        ))
    }
    fn deliver(&self, id: usize, packet: Vec<u8>) {
        if let Some(slot) = &self.slots.lock().unwrap()[id]
            && let Err(mpsc::error::TrySendError::Full(_)) = slot.tx.try_send(packet)
        {
            slot.full_drops.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub async fn route_peer_packet(&self, id: usize, data: &[u8]) -> Result<()> {
        let Some((src, dst)) = endpoints(data) else {
            return Ok(());
        };
        if self.access.owners.get(&src) != Some(&id) {
            return Ok(());
        }
        if let Some(&target) = self.access.owners.get(&dst) {
            let mut packet = data.to_vec();
            if forward(&mut packet) {
                self.deliver(target, packet);
            }
        } else if let Some(tun) = &self.tun
            && self.access.routes.iter().any(|n| n.contains(&dst))
        {
            // The kernel handles hop limit / TTL when forwarding off the TUN.
            tun.send(data).await?;
        }
        Ok(())
    }
    pub async fn read_tun(&self) -> Result<()> {
        let Some(tun) = &self.tun else {
            return std::future::pending().await;
        };
        let mut b = [0; MTU + 1];
        loop {
            let n = tun.recv(&mut b).await?;
            if let Some((_, dst)) = endpoints(&b[..n])
                && let Some(&id) = self.access.owners.get(&dst)
            {
                self.deliver(id, b[..n].to_vec());
            }
        }
    }
}
// One routed hop between authenticated peers. IPv4 header checksum uses RFC 1624.
fn forward(p: &mut [u8]) -> bool {
    let ttl = if p[0] >> 4 == 4 { 8 } else { 7 };
    if p[ttl] <= 1 {
        return false;
    }
    p[ttl] -= 1;
    if ttl == 8 {
        let sum = u16::from_be_bytes([p[10], p[11]]) as u32 + 0x100;
        let ck = (sum & 65535) + (sum >> 16);
        p[10..12].copy_from_slice(&(if ck == 65535 { 0 } else { ck as u16 }).to_be_bytes());
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn peer_source_binding_and_lease_lifetime() {
        let cfg: Config = serde_json::from_str(r#"{
            "listen":"127.0.0.1:4443", "certificate":"unused", "private_key":"unused",
            "peers":[{"addresses":["10.0.0.2"],"auth":{"type":"basic","username":"a","password":"one"}},
                     {"addresses":["10.0.0.3"],"auth":{"type":"basic","username":"b","password":"two"}}] }"#).unwrap();
        let access = Access::new(&cfg).unwrap();
        assert_eq!(access.basic_peer(b"Basic YTpvbmU="), Some(0));
        assert!(access.basic_peer(b"Basic YTp0d28=").is_none());
        let hub = Hub::new(cfg, access).unwrap();
        let (lease, mut rx) = hub.register(1, Transport::H3).unwrap();
        assert_eq!(rx.max_capacity(), 128);
        assert!(hub.register(1, Transport::H3).is_none());
        let mut packet = [0u8; 20];
        packet[0] = 0x45;
        packet[3] = 20;
        packet[8] = 64;
        packet[12..].copy_from_slice(&[10, 0, 0, 2, 10, 0, 0, 3]);
        hub.route_peer_packet(1, &packet).await.unwrap();
        assert!(rx.try_recv().is_err(), "source belonging to another peer");
        hub.route_peer_packet(0, &packet).await.unwrap();
        assert_eq!(rx.try_recv().unwrap()[8], 63);
        let (new_lease, mut new_rx) = hub.register(1, Transport::H2).unwrap();
        assert_eq!(new_rx.max_capacity(), 1024);
        lease.revoked().await;
        drop(lease);
        assert!(hub.register(1, Transport::H3).is_none());
        hub.route_peer_packet(0, &packet).await.unwrap();
        assert!(new_rx.try_recv().is_ok());
        for _ in 0..=new_rx.max_capacity() {
            hub.deliver(1, Vec::new());
        }
        assert_eq!(new_lease.slot.full_drops.load(Ordering::Relaxed), 1);
        new_rx.close();
        hub.deliver(1, Vec::new()); // Closed is not a congestion drop.
        assert_eq!(new_lease.slot.full_drops.load(Ordering::Relaxed), 1);
        drop(new_lease);
        assert!(hub.register(1, Transport::H3).is_some());
    }
    #[test]
    fn ipv4_length_and_ttl() {
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[3] = 20;
        ip[8] = 2;
        ip[10] = 0xfe;
        ip[11] = 0xff;
        assert!(endpoints(&ip).is_some());
        assert!(forward(&mut ip));
        assert_eq!(&ip[10..12], &[0, 0]);
        assert!(!forward(&mut ip));
        ip[3] = 21;
        assert!(endpoints(&ip).is_none());
    }
}
