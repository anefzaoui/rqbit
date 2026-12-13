//! Protocol encryption (MSE/PE) between two real sessions on 127.0.0.1: what each policy
//! accepts and refuses, and whether the connection ends up RC4-encrypted.

use std::{net::Ipv4Addr, path::Path, sync::Arc, time::Duration};

use anyhow::Context;
use bytes::Bytes;
use tempfile::TempDir;
use tokio::time::timeout;

use crate::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, CreateTorrentOptions, EncryptionPolicy,
    ListenerMode, ListenerOptions, Session, SessionOptions,
    spawn_utils::BlockingSpawner,
    torrent_state::{
        ManagedTorrentHandle,
        peer::stats::snapshot::{PeerStatsFilter, PeerStatsFilterState},
    },
};

/// `listen`: the listener's mode (a uTP connection goes out through the listener's socket).
fn options(policy: EncryptionPolicy, listen: Option<ListenerMode>) -> SessionOptions {
    SessionOptions {
        dht: None,
        listen: listen.map(|mode| ListenerOptions {
            mode,
            listen_addr: (Ipv4Addr::LOCALHOST, 0).into(),
            ipv4_only: true,
            ..Default::default()
        }),
        connect: Some(ConnectionOptions::default()),
        ipv4_only: true,
        disable_local_service_discovery: true,
        encryption: policy,
        ..Default::default()
    }
}

struct Swarm {
    _dir: TempDir,
    _seeder: Arc<Session>,
    _client: Arc<Session>,
    handle: ManagedTorrentHandle,
}

/// A seeder with `seeder_policy` and a client with `client_policy` that knows only it, over TCP.
async fn swarm(
    seeder_policy: EncryptionPolicy,
    client_policy: EncryptionPolicy,
) -> anyhow::Result<Swarm> {
    swarm_over(seeder_policy, client_policy, false).await
}

/// [`swarm`], over uTP only when `utp`.
async fn swarm_over(
    seeder_policy: EncryptionPolicy,
    client_policy: EncryptionPolicy,
    utp: bool,
) -> anyhow::Result<Swarm> {
    let dir = TempDir::with_prefix("mse_e2e")?;
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src)?;
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(src.join("file.bin"), &data)?;
    let made = crate::create_torrent(
        &src.join("file.bin"),
        CreateTorrentOptions {
            piece_length: Some(16384),
            ..Default::default()
        },
        &BlockingSpawner::new(2),
    )
    .await?;
    let torrent: Bytes = made.as_bytes()?;

    let (seeder_mode, client_mode) = if utp {
        (ListenerMode::UtpOnly, Some(ListenerMode::UtpOnly))
    } else {
        (ListenerMode::TcpOnly, None)
    };
    let seeder =
        Session::new_with_opts(dir.path().into(), options(seeder_policy, Some(seeder_mode)))
            .await?;
    let seeded = add(&seeder, &torrent, &src, None).await?;
    timeout(Duration::from_secs(30), seeded.wait_until_completed())
        .await
        .context("the seeder never checked its file")??;
    let addr = seeder.listen_addr().context("seeder not listening")?;

    let client =
        Session::new_with_opts(dir.path().into(), options(client_policy, client_mode)).await?;
    let out = dir.path().join("out");
    let handle = add(&client, &torrent, &out, Some(addr)).await?;
    Ok(Swarm {
        _dir: dir,
        _seeder: seeder,
        _client: client,
        handle,
    })
}

async fn add(
    session: &Arc<Session>,
    torrent: &Bytes,
    out: &Path,
    peer: Option<std::net::SocketAddr>,
) -> anyhow::Result<ManagedTorrentHandle> {
    session
        .add_torrent(
            AddTorrent::TorrentFileBytes(torrent.clone()),
            Some(AddTorrentOptions {
                initial_peers: peer.map(|p| vec![p]),
                output_folder: Some(out.to_str().unwrap().to_owned()),
                overwrite: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("into_handle")
}

/// Waits for the download to finish; then whether its connection to the seeder was encrypted
/// (counted per peer, as a finished client lets seeders go).
async fn completes(s: &Swarm) -> anyhow::Result<bool> {
    timeout(Duration::from_secs(30), s.handle.wait_until_completed())
        .await
        .context("the download never finished")??;
    let live = s.handle.live().context("not live")?;
    let snap = live.per_peer_stats_snapshot(PeerStatsFilter {
        state: PeerStatsFilterState::All,
    });
    let peer = snap.peers.values().next().context("no peer")?;
    Ok(peer.counters.encrypted_connections > 0)
}

/// Waits until the client's attempts at its one peer have failed, then checks nothing came.
async fn refused(s: &Swarm) -> anyhow::Result<()> {
    let live = loop {
        if let Some(live) = s.handle.live() {
            break live;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    timeout(Duration::from_secs(30), async {
        loop {
            let snap = live.per_peer_stats_snapshot(PeerStatsFilter {
                state: PeerStatsFilterState::All,
            });
            if snap.peers.values().any(|p| p.counters.errors > 0) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("the connection was never refused")?;
    anyhow::ensure!(live.get_downloaded_bytes() == 0, "bytes came through");
    anyhow::ensure!(!live.is_finished(), "the download finished");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_required_on_the_seeder_and_preferred_by_the_client_is_encrypted() {
    let s = swarm(EncryptionPolicy::Require, EncryptionPolicy::Prefer)
        .await
        .unwrap();
    assert!(completes(&s).await.unwrap(), "the connection was plain");
}

#[tokio::test(flavor = "multi_thread")]
async fn test_required_on_both_sides_is_encrypted() {
    let s = swarm(EncryptionPolicy::Require, EncryptionPolicy::Require)
        .await
        .unwrap();
    assert!(completes(&s).await.unwrap(), "the connection was plain");
}

#[tokio::test(flavor = "multi_thread")]
async fn test_a_plain_only_client_is_refused_by_a_seeder_that_requires_encryption() {
    let s = swarm(EncryptionPolicy::Require, EncryptionPolicy::Disabled)
        .await
        .unwrap();
    refused(&s).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_a_client_that_requires_encryption_refuses_a_plain_only_seeder() {
    let s = swarm(EncryptionPolicy::Disabled, EncryptionPolicy::Require)
        .await
        .unwrap();
    refused(&s).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_a_client_that_prefers_encryption_falls_back_to_plain_with_a_plain_only_seeder() {
    let s = swarm(EncryptionPolicy::Disabled, EncryptionPolicy::Prefer)
        .await
        .unwrap();
    assert!(
        !completes(&s).await.unwrap(),
        "the connection was encrypted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_a_seeder_that_prefers_encryption_accepts_a_plain_client() {
    let s = swarm(EncryptionPolicy::Prefer, EncryptionPolicy::Disabled)
        .await
        .unwrap();
    assert!(
        !completes(&s).await.unwrap(),
        "the connection was encrypted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_required_on_both_sides_is_encrypted_over_utp() {
    let s = swarm_over(EncryptionPolicy::Require, EncryptionPolicy::Require, true)
        .await
        .unwrap();
    assert!(completes(&s).await.unwrap(), "the connection was plain");
}

#[tokio::test(flavor = "multi_thread")]
async fn test_a_plain_only_client_is_refused_over_utp_by_a_seeder_that_requires_encryption() {
    let s = swarm_over(EncryptionPolicy::Require, EncryptionPolicy::Disabled, true)
        .await
        .unwrap();
    refused(&s).await.unwrap();
}
