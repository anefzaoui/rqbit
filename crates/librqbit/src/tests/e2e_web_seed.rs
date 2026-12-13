//! Web seeds (BEP 19): a torrent with no peers at all downloads from an HTTP server on
//! 127.0.0.1 that answers range requests; a server sending wrong bytes is caught by the
//! pieces' hashes and dropped.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::Context;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

use crate::{
    AddTorrent, AddTorrentOptions, CreateTorrentOptions, Session, SessionOptions,
    spawn_utils::BlockingSpawner, torrent_state::ManagedTorrentHandle,
};

/// A server on 127.0.0.1 holding `files` (path after `/`, bytes): it answers `Range: bytes=a-b`
/// with 206, flipping every byte when `corrupt`. Counts the requests.
async fn serve(files: Vec<(String, Vec<u8>)>, corrupt: bool) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    let files = Arc::new(files);
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = requests.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let files = files.clone();
            let counted = counted.clone();
            tokio::spawn(async move {
                loop {
                    let mut req = Vec::new();
                    let mut b = [0u8; 1];
                    while !req.ends_with(b"\r\n\r\n") {
                        if s.read(&mut b).await.unwrap_or(0) == 0 {
                            return;
                        }
                        req.push(b[0]);
                    }
                    counted.fetch_add(1, Ordering::Relaxed);
                    let req = String::from_utf8_lossy(&req).into_owned();
                    let path = req.split(' ').nth(1).unwrap_or("").to_owned();
                    let range = req.lines().find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("range: bytes=")
                            .map(str::to_owned)
                    });
                    let file = files.iter().find(|(p, _)| format!("/{p}") == path);
                    let (status, body) = match (file, range) {
                        (Some((_, data)), Some(r)) => {
                            let (a, b) = r.trim().split_once('-').unwrap();
                            let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
                            let mut body = data[a..=b].to_vec();
                            if corrupt {
                                body.iter_mut().for_each(|x| *x = !*x);
                            }
                            ("206 Partial Content", body)
                        }
                        (Some((_, data)), None) => ("200 OK", data.clone()),
                        (None, _) => ("404 Not Found", Vec::new()),
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    if s.write_all(head.as_bytes()).await.is_err()
                        || s.write_all(&body).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (addr, requests)
}

fn options() -> SessionOptions {
    SessionOptions {
        dht: None,
        listen: None,
        disable_trackers: true,
        ipv4_only: true,
        disable_local_service_discovery: true,
        ..Default::default()
    }
}

fn bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len as u64)
        .map(|i| i.wrapping_mul(2654435761).to_le_bytes()[1] ^ seed)
        .collect()
}

/// A torrent of `src` (a file or a folder) naming `web_seed` in its url-list, added to a
/// session with no peers: the handle, and the session kept alive.
async fn add_with_web_seed(
    src: &Path,
    web_seed: String,
    out: &Path,
) -> anyhow::Result<(Arc<Session>, ManagedTorrentHandle)> {
    let mut made = crate::create_torrent(
        src,
        CreateTorrentOptions {
            piece_length: Some(16384),
            ..Default::default()
        },
        &BlockingSpawner::new(2),
    )
    .await?;
    made.meta.url_list = vec![web_seed];
    let torrent = made.as_bytes()?;
    let session = Session::new_with_opts(out.to_owned(), options()).await?;
    let handle = session
        .add_torrent(
            AddTorrent::TorrentFileBytes(torrent),
            Some(AddTorrentOptions {
                output_folder: Some(out.to_str().unwrap().to_owned()),
                overwrite: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("into_handle")?;
    Ok((session, handle))
}

#[tokio::test(flavor = "multi_thread")]
async fn test_a_single_file_torrent_downloads_from_its_web_seed_alone() {
    let dir = TempDir::with_prefix("web_seed_one").unwrap();
    let data = bytes(200_000, 7);
    let src = dir.path().join("one file.bin");
    std::fs::write(&src, &data).unwrap();
    let (addr, requests) = serve(vec![("files/one%20file.bin".into(), data.clone())], false).await;

    // Ends with `/`: the torrent's name is added.
    let out = dir.path().join("out");
    let (_session, handle) = add_with_web_seed(&src, format!("http://{addr}/files/"), &out)
        .await
        .unwrap();
    timeout(Duration::from_secs(60), handle.wait_until_completed())
        .await
        .expect("the download never finished")
        .unwrap();
    assert_eq!(std::fs::read(out.join("one file.bin")).unwrap(), data);
    assert!(requests.load(Ordering::Relaxed) > 0);
    let stats = handle.live().unwrap().web_seed_stats();
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].fetched_bytes, data.len() as u64);
    assert!(stats[0].error.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn test_a_folder_torrent_downloads_from_its_web_seed_across_files() {
    let dir = TempDir::with_prefix("web_seed_many").unwrap();
    let src = dir.path().join("pack");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    // Sizes that put piece edges inside files: pieces span several files.
    let a = bytes(20_000, 1);
    let b = bytes(5_000, 2);
    let c = bytes(41_000, 3);
    std::fs::write(src.join("a.bin"), &a).unwrap();
    std::fs::write(src.join("b.txt"), &b).unwrap();
    std::fs::write(src.join("sub").join("c.bin"), &c).unwrap();
    let (addr, _) = serve(
        vec![
            ("pack/a.bin".into(), a.clone()),
            ("pack/b.txt".into(), b.clone()),
            ("pack/sub/c.bin".into(), c.clone()),
        ],
        false,
    )
    .await;

    // No `/` at the end: one is added before the torrent's name.
    let out = dir.path().join("out");
    let (_session, handle) = add_with_web_seed(&src, format!("http://{addr}"), &out)
        .await
        .unwrap();
    timeout(Duration::from_secs(60), handle.wait_until_completed())
        .await
        .expect("the download never finished")
        .unwrap();
    assert_eq!(std::fs::read(out.join("a.bin")).unwrap(), a);
    assert_eq!(std::fs::read(out.join("b.txt")).unwrap(), b);
    assert_eq!(std::fs::read(out.join("sub").join("c.bin")).unwrap(), c);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_a_web_seed_sending_wrong_bytes_is_dropped_and_nothing_is_kept() {
    let dir = TempDir::with_prefix("web_seed_bad").unwrap();
    let data = bytes(100_000, 9);
    let src = dir.path().join("f.bin");
    std::fs::write(&src, &data).unwrap();
    let (addr, requests) = serve(vec![("f.bin".into(), data.clone())], true).await;

    let out = dir.path().join("out");
    let (_session, handle) = add_with_web_seed(&src, format!("http://{addr}/f.bin"), &out)
        .await
        .unwrap();
    let live = loop {
        if let Some(live) = handle.live() {
            break live;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let stats = timeout(Duration::from_secs(30), async {
        loop {
            let s = live.web_seed_stats();
            if s[0].error.is_some() {
                break s;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the web seed was never dropped");
    assert_eq!(stats[0].fetched_bytes, 0);
    assert_eq!(live.get_hns().unwrap().have_bytes, 0);
    // Dropped after its first piece: one request, and no more after.
    let asked = requests.load(Ordering::Relaxed);
    assert_eq!(asked, 1);
}
