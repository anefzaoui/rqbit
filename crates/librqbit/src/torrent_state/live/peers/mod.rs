use std::{collections::HashSet, net::SocketAddr, sync::Arc};

use dashmap::DashMap;
use librqbit_core::lengths::ValidPieceIndex;
use parking_lot::RwLock;

use crate::{
    Error,
    torrent_state::utils::{TimedExistence, atomic_inc},
    type_aliases::{BF, PeerHandle},
};

use self::stats::{AggregatePeerStats, AggregatePeerStatsAtomic};

use super::peer::{LivePeerState, Peer, PeerRx, PeerState, PeerTx};

/// The most addresses `seeders_seen` counts.
pub(crate) const MAX_SEEDERS_SEEN: usize = 1024;

/// What `seeders_seen` counts a seeder by: its IPv4 address (an IPv4-mapped IPv6 one as that),
/// or its IPv6 /64, the block one host (one home, one server) is usually given, so a host
/// can't count many times over by using many of its addresses.
fn seeder_key(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip.to_canonical() {
        std::net::IpAddr::V6(a) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(
            a.to_bits() & !u128::from(u64::MAX),
        )),
        v4 => v4,
    }
}

pub mod stats;

pub(crate) struct PeerStates {
    pub session_stats: Arc<AggregatePeerStatsAtomic>,

    // This keeps track of live addresses we connected to, for PEX.
    pub live_outgoing_peers: RwLock<HashSet<PeerHandle>>,
    pub stats: AggregatePeerStatsAtomic,
    pub states: DashMap<PeerHandle, Peer>,
    // How many live peers have each piece (rarest-first). Kept in sync with live peers'
    // bitfields: update_bitfield, count_have, and a live peer leaving (Peer::set_state,
    // drop_peer).
    pub availability: crate::piece_order::PieceAvailability,
    // The addresses seen with the whole torrent in this run (`seeders_seen`), at most
    // `MAX_SEEDERS_SEEN`: a finished torrent lets seeders go, and this still counts them. By
    // address (`seeder_key`), not peer id: a peer reconnecting under new ids counts once.
    pub known_seeders: parking_lot::Mutex<HashSet<std::net::IpAddr>>,
}

impl Drop for PeerStates {
    fn drop(&mut self) {
        for (_, p) in std::mem::take(&mut self.states).into_iter() {
            p.destroy(self);
        }
    }
}

impl PeerStates {
    pub fn stats(&self) -> AggregatePeerStats {
        self.stats.snapshot()
    }

    pub fn add_if_not_seen(&self, addr: SocketAddr) -> Option<PeerHandle> {
        use dashmap::mapref::entry::Entry;
        match self.states.entry(addr) {
            Entry::Occupied(_) => None,
            Entry::Vacant(vac) => {
                vac.insert(Peer::new_with_outgoing_address(addr));
                atomic_inc(&self.stats.queued);
                atomic_inc(&self.session_stats.queued);

                atomic_inc(&self.stats.seen);
                atomic_inc(&self.session_stats.seen);
                Some(addr)
            }
        }
    }
    pub fn with_peer<R>(&self, addr: PeerHandle, f: impl FnOnce(&Peer) -> R) -> Option<R> {
        self.states.get(&addr).map(|e| f(e.value()))
    }

    pub fn with_peer_mut<R>(
        &self,
        addr: PeerHandle,
        reason: &'static str,
        f: impl FnOnce(&mut Peer) -> R,
    ) -> Option<R> {
        use crate::torrent_state::utils::timeit;
        timeit(reason, || self.states.get_mut(&addr))
            .map(|e| f(TimedExistence::new(e, reason).value_mut()))
    }

    pub fn with_live<R>(&self, addr: PeerHandle, f: impl FnOnce(&LivePeerState) -> R) -> Option<R> {
        self.with_peer(addr, |peer| peer.get_live().map(f))
            .flatten()
    }

    pub fn with_live_mut<R>(
        &self,
        addr: PeerHandle,
        reason: &'static str,
        f: impl FnOnce(&mut LivePeerState) -> R,
    ) -> Option<R> {
        self.with_peer_mut(addr, reason, |peer| peer.get_live_mut().map(f))
            .flatten()
    }

    pub fn drop_peer(&self, handle: PeerHandle) -> Option<Peer> {
        let p = self.states.remove(&handle).map(|r| r.1)?;
        let s = p.get_state();
        self.stats.dec(s);
        self.session_stats.dec(s);
        if let Some(live) = p.get_live() {
            self.availability.sub(&live.bitfield);
        }

        Some(p)
    }

    pub fn is_peer_not_interested_and_has_full_torrent(
        &self,
        handle: PeerHandle,
        total_pieces: usize,
    ) -> bool {
        self.with_live(handle, |live| {
            !live.peer_interested && live.has_full_torrent(total_pieces)
        })
        .unwrap_or(false)
    }

    /// Whether the peer cancelled this chunk (forgotten once asked).
    pub fn take_cancelled_upload(
        &self,
        handle: PeerHandle,
        ci: &librqbit_core::lengths::ChunkInfo,
    ) -> bool {
        self.with_live_mut(handle, "take_cancelled_upload", |live| {
            !live.cancelled_uploads.is_empty()
                && live.cancelled_uploads.remove(&super::chunk_key(ci))
        })
        .unwrap_or(false)
    }

    pub fn mark_peer_interested(&self, handle: PeerHandle, is_interested: bool) -> Option<bool> {
        self.with_live_mut(handle, "mark_peer_interested", |live| {
            let prev = live.peer_interested;
            live.peer_interested = is_interested;
            prev
        })
    }

    pub fn update_bitfield(
        &self,
        handle: PeerHandle,
        bitfield: BF,
        total_pieces: usize,
    ) -> Option<()> {
        self.with_live_mut(handle, "update_bitfield", |live| {
            self.availability.sub(&live.bitfield);
            self.availability.add(&bitfield);
            live.bitfield = bitfield;
            self.update_seeder_flag(handle, live, total_pieces);
        })
    }

    // Recompute the cached "this peer has the full torrent" flag after its bitfield
    // changed, keeping the aggregate seeder counters in sync. Must be called on every
    // bitfield change of a live peer.
    pub fn update_seeder_flag(
        &self,
        handle: PeerHandle,
        live: &mut LivePeerState,
        total_pieces: usize,
    ) {
        let seeder = live.has_full_torrent(total_pieces);
        if seeder == live.seeder {
            return;
        }
        live.seeder = seeder;
        self.stats.seeder_flag_changed(seeder);
        self.session_stats.seeder_flag_changed(seeder);
        if seeder {
            let mut known = self.known_seeders.lock();
            if known.len() < MAX_SEEDERS_SEEN && known.insert(seeder_key(handle.ip())) {
                crate::torrent_state::utils::atomic_inc(&self.stats.seeders_seen);
            }
        }
    }

    pub fn mark_peer_connecting(&self, h: PeerHandle) -> crate::Result<(PeerRx, PeerTx)> {
        let rx = self
            .with_peer_mut(h, "mark_peer_connecting", |peer| {
                peer.idle_to_connecting(self)
                    .ok_or(Error::BugInvalidPeerState)
            })
            .ok_or(Error::BugPeerNotFound)??;
        Ok(rx)
    }

    pub fn reset_peer_backoff(&self, handle: PeerHandle) {
        self.with_peer_mut(handle, "reset_peer_backoff", |p| {
            p.stats.reset_backoff();
        });
    }

    pub fn mark_peer_not_needed(&self, handle: PeerHandle) -> Option<PeerState> {
        let prev = self.with_peer_mut(handle, "mark_peer_not_needed", |peer| {
            peer.set_not_needed(self)
        })?;
        Some(prev)
    }

    pub(crate) fn on_steal(
        &self,
        from_peer: SocketAddr,
        to_peer: SocketAddr,
        stolen_idx: ValidPieceIndex,
    ) {
        self.with_peer(to_peer, |p| {
            atomic_inc(&p.stats.counters.times_i_stole);
        });
        self.with_peer(from_peer, |p| {
            atomic_inc(&p.stats.counters.times_stolen_from_me);
        });
        self.stats.inc_steals();
        self.session_stats.inc_steals();

        self.with_live_mut(from_peer, "send_cancellations", |live| {
            live.cancel_inflight_requests_for_piece(stolen_idx);
        });
    }
}

#[cfg(test)]
mod tests {
    use librqbit_core::hash_id::Id20;

    use super::*;
    use crate::stream_connect::ConnectionKind;

    const TOTAL_PIECES: usize = 8;

    fn full_bitfield() -> BF {
        BF::from_boxed_slice(vec![0xffu8; 1].into_boxed_slice())
    }

    fn empty_bitfield() -> BF {
        BF::from_boxed_slice(vec![0u8; 1].into_boxed_slice())
    }

    fn make_peer_states() -> PeerStates {
        PeerStates {
            session_stats: Default::default(),
            live_outgoing_peers: Default::default(),
            stats: Default::default(),
            states: Default::default(),
            availability: crate::piece_order::PieceAvailability::new(TOTAL_PIECES),
            known_seeders: Default::default(),
        }
    }

    // Returns the peer handle, keeping the receiving end of the peer channel alive.
    fn add_live_peer(peers: &PeerStates, addr: &str) -> (PeerHandle, PeerRx) {
        let addr: SocketAddr = addr.parse().unwrap();
        peers.add_if_not_seen(addr).unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        peers
            .with_peer_mut(addr, "test", |peer| {
                let mut id = [0u8; 20];
                id[..2].copy_from_slice(&addr.port().to_be_bytes());
                peer.incoming_connection(Id20::new(id), tx, peers, ConnectionKind::Tcp)
            })
            .unwrap()
            .unwrap();
        (addr, rx)
    }

    fn live_seeders(peers: &PeerStates) -> (u32, u32) {
        (
            peers.stats().live_seeders,
            peers.session_stats.snapshot().live_seeders,
        )
    }

    #[test]
    fn full_bitfield_counts_as_seeder_and_is_uncounted_on_disconnect() {
        let peers = make_peer_states();
        let (addr, _rx) = add_live_peer(&peers, "127.0.0.1:1234");
        assert_eq!(live_seeders(&peers), (0, 0));

        peers
            .update_bitfield(addr, empty_bitfield(), TOTAL_PIECES)
            .unwrap();
        assert_eq!(live_seeders(&peers), (0, 0));

        peers
            .update_bitfield(addr, full_bitfield(), TOTAL_PIECES)
            .unwrap();
        assert_eq!(live_seeders(&peers), (1, 1));

        // Repeated updates must not double-count.
        peers
            .update_bitfield(addr, full_bitfield(), TOTAL_PIECES)
            .unwrap();
        assert_eq!(live_seeders(&peers), (1, 1));

        peers.drop_peer(addr).unwrap();
        assert_eq!(live_seeders(&peers), (0, 0));
    }

    #[test]
    fn bitfield_completed_piece_by_piece_counts_as_seeder() {
        let peers = make_peer_states();
        let (addr, _rx) = add_live_peer(&peers, "127.0.0.1:1234");
        peers
            .update_bitfield(addr, empty_bitfield(), TOTAL_PIECES)
            .unwrap();

        for piece in 0..TOTAL_PIECES {
            peers
                .with_live_mut(addr, "test", |live| {
                    *live.bitfield.get_mut(piece).unwrap() = true;
                    peers.update_seeder_flag(addr, live, TOTAL_PIECES);
                })
                .unwrap();
            let expected = u32::from(piece == TOTAL_PIECES - 1);
            assert_eq!(live_seeders(&peers), (expected, expected));
        }
    }

    #[test]
    fn seeder_is_uncounted_when_peer_leaves_live_state() {
        let peers = make_peer_states();
        let (addr, _rx) = add_live_peer(&peers, "127.0.0.1:1234");
        peers
            .update_bitfield(addr, full_bitfield(), TOTAL_PIECES)
            .unwrap();
        assert_eq!(live_seeders(&peers), (1, 1));

        peers.mark_peer_not_needed(addr).unwrap();
        assert_eq!(live_seeders(&peers), (0, 0));
    }

    #[test]
    fn seeders_are_counted_per_peer() {
        let peers = make_peer_states();
        let (a, _rx_a) = add_live_peer(&peers, "127.0.0.1:1234");
        let (b, _rx_b) = add_live_peer(&peers, "127.0.0.1:1235");

        peers
            .update_bitfield(a, full_bitfield(), TOTAL_PIECES)
            .unwrap();
        peers
            .update_bitfield(b, empty_bitfield(), TOTAL_PIECES)
            .unwrap();
        assert_eq!(live_seeders(&peers), (1, 1));

        peers
            .update_bitfield(b, full_bitfield(), TOTAL_PIECES)
            .unwrap();
        assert_eq!(live_seeders(&peers), (2, 2));

        peers.drop_peer(a).unwrap();
        assert_eq!(live_seeders(&peers), (1, 1));
    }

    #[test]
    fn seeders_seen_counts_each_address_once_and_keeps_those_gone() {
        let peers = make_peer_states();
        let (a, _rx_a) = add_live_peer(&peers, "127.0.0.1:1234");
        let (b, _rx_b) = add_live_peer(&peers, "127.0.0.2:1235");
        // Another peer id at a's address (a reconnection, or a second client behind it).
        let (c, _rx_c) = add_live_peer(&peers, "127.0.0.1:1236");
        peers
            .update_bitfield(a, full_bitfield(), TOTAL_PIECES)
            .unwrap();
        peers
            .update_bitfield(a, empty_bitfield(), TOTAL_PIECES)
            .unwrap();
        peers
            .update_bitfield(a, full_bitfield(), TOTAL_PIECES)
            .unwrap();
        assert_eq!(peers.stats().seeders_seen, 1);
        peers.mark_peer_not_needed(a).unwrap();
        assert_eq!(peers.stats().seeders_seen, 1);
        peers
            .update_bitfield(b, full_bitfield(), TOTAL_PIECES)
            .unwrap();
        assert_eq!(peers.stats().seeders_seen, 2);
        peers
            .update_bitfield(c, full_bitfield(), TOTAL_PIECES)
            .unwrap();
        assert_eq!(peers.stats().seeders_seen, 2);
    }

    #[test]
    fn seeders_seen_counts_an_ipv6_host_by_its_64_and_a_mapped_address_as_ipv4() {
        let peers = make_peer_states();
        let full = |addr: &str| {
            let (h, rx) = add_live_peer(&peers, addr);
            peers
                .update_bitfield(h, full_bitfield(), TOTAL_PIECES)
                .unwrap();
            rx
        };
        let _a = full("[2001:db8:1:2::1]:1000");
        let _b = full("[2001:db8:1:2:ffff::9]:1001");
        assert_eq!(peers.stats().seeders_seen, 1, "one /64");
        let _c = full("[2001:db8:1:3::1]:1002");
        assert_eq!(peers.stats().seeders_seen, 2, "another /64");
        let _d = full("192.0.2.7:1003");
        let _e = full("[::ffff:192.0.2.7]:1004");
        assert_eq!(
            peers.stats().seeders_seen,
            3,
            "the mapped address is the IPv4 one"
        );
        let _f = full("192.0.2.8:1005");
        assert_eq!(peers.stats().seeders_seen, 4, "IPv4 by address");
    }

    #[test]
    fn seeders_seen_stops_at_its_bound() {
        let peers = make_peer_states();
        peers
            .known_seeders
            .lock()
            .extend((0..MAX_SEEDERS_SEEN).map(|i| {
                std::net::IpAddr::from(std::net::Ipv4Addr::from(
                    0x0a00_0000 + u32::try_from(i).unwrap(),
                ))
            }));
        let (a, _rx_a) = add_live_peer(&peers, "127.0.0.1:1234");
        peers
            .update_bitfield(a, full_bitfield(), TOTAL_PIECES)
            .unwrap();
        assert_eq!(peers.stats().seeders_seen, 0);
        assert_eq!(peers.known_seeders.lock().len(), MAX_SEEDERS_SEEN);
    }
}
