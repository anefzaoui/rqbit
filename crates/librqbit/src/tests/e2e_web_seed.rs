//! Web seeds (BEP 19): a torrent with no peers at all downloads from an HTTP server on
//! 127.0.0.1 that answers range requests; a server sending wrong bytes is caught by the
//! pieces' hashes and dropped; one that never answers or crawls gives its piece back; a
//! download limit below an HTTP chunk's size still lets bytes in; a redirect goes only where
//! the session's filter allows. Servers on loopback only (127.0.0.x).

use std::{
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU32,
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
    limits::LimitsConfig, spawn_utils::BlockingSpawner, torrent_state::ManagedTorrentHandle,
};

/// How a test server answers.
#[derive(Clone)]
enum Answer {
    /// The bytes asked.
    Good,
    /// The bytes asked, each one flipped.
    Corrupt,
    /// Nothing: it reads the request and keeps the connection open.
    Silent,
    /// The status and headers, then one byte every 200 ms.
    Crawl,
    /// A redirect to this address, with the same path.
    Redirect(String),
}

/// A server on 127.0.0.1 holding `files` (path after `/`, bytes): it answers `Range: bytes=a-b`
/// with 206 as `answer` says. Counts the requests.
async fn serve(files: Vec<(String, Vec<u8>)>, corrupt: bool) -> (SocketAddr, Arc<AtomicUsize>) {
    let answer = if corrupt {
        Answer::Corrupt
    } else {
        Answer::Good
    };
    serve_at(Ipv4Addr::LOCALHOST, files, answer).await
}

/// As [`serve`], at `ip` (one of loopback's, 127.0.0.x: a web seed per host is used).
async fn serve_at(
    ip: Ipv4Addr,
    files: Vec<(String, Vec<u8>)>,
    answer: Answer,
) -> (SocketAddr, Arc<AtomicUsize>) {
    assert!(ip.is_loopback());
    let l = TcpListener::bind((ip, 0)).await.unwrap();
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
            let answer = answer.clone();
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
                    match &answer {
                        Answer::Silent => {
                            // Held open, unanswered, until the client gives up on it.
                            let _ = s.read(&mut b).await;
                            return;
                        }
                        Answer::Redirect(to) => {
                            let head = format!(
                                "HTTP/1.1 302 Found\r\nLocation: http://{to}{path}\r\nContent-Length: 0\r\n\r\n"
                            );
                            if s.write_all(head.as_bytes()).await.is_err() {
                                return;
                            }
                            continue;
                        }
                        _ => {}
                    }
                    let file = files.iter().find(|(p, _)| format!("/{p}") == path);
                    let (status, body) = match (file, range) {
                        (Some((_, data)), Some(r)) => {
                            let (a, b) = r.trim().split_once('-').unwrap();
                            let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
                            let mut body = data[a..=b].to_vec();
                            if matches!(answer, Answer::Corrupt) {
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
                    if s.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    if matches!(answer, Answer::Crawl) {
                        for x in body {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            if s.write_all(&[x]).await.is_err() {
                                return;
                            }
                        }
                        continue;
                    }
                    if s.write_all(&body).await.is_err() {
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
    add_with_web_seeds(src, vec![web_seed], out, options()).await
}

/// As [`add_with_web_seed`], with several web seeds and the session's options.
async fn add_with_web_seeds(
    src: &Path,
    web_seeds: Vec<String>,
    out: &Path,
    opts: SessionOptions,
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
    made.meta.url_list = web_seeds;
    let torrent = made.as_bytes()?;
    let session = Session::new_with_opts(out.to_owned(), opts).await?;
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
    // The last piece's bytes are counted once its write (which completes the torrent)
    // returns: a moment after the completion is seen.
    let live = handle.live().unwrap();
    let stats = timeout(Duration::from_secs(10), async {
        loop {
            let s = live.web_seed_stats();
            if s[0].fetched_bytes >= data.len() as u64 {
                break s;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the web seed's bytes were never all counted");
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

/// The torrent's live state, once it has one.
async fn live_of(handle: &ManagedTorrentHandle) -> Arc<crate::torrent_state::TorrentStateLive> {
    timeout(Duration::from_secs(30), async {
        loop {
            if let Some(live) = handle.live() {
                break live;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the torrent never went live")
}

#[tokio::test(flavor = "multi_thread")]
async fn test_web_seeds_that_never_answer_or_crawl_give_their_pieces_back() {
    let dir = TempDir::with_prefix("web_seed_slow").unwrap();
    let data = bytes(160_000, 5);
    let src = dir.path().join("f.bin");
    std::fs::write(&src, &data).unwrap();
    let files = vec![("f.bin".to_owned(), data.clone())];
    let (silent, silent_asked) =
        serve_at(Ipv4Addr::new(127, 0, 0, 2), files.clone(), Answer::Silent).await;
    let (crawl, crawl_asked) =
        serve_at(Ipv4Addr::new(127, 0, 0, 3), files.clone(), Answer::Crawl).await;
    let (good, _) = serve_at(Ipv4Addr::LOCALHOST, files, Answer::Good).await;

    let out = dir.path().join("out");
    let seeds = [silent, crawl, good].map(|a| format!("http://{a}/f.bin"));
    let (_session, handle) = add_with_web_seeds(&src, seeds.to_vec(), &out, options())
        .await
        .unwrap();
    // Without a deadline, the pieces the silent and crawling servers hold would never come.
    timeout(Duration::from_secs(60), handle.wait_until_completed())
        .await
        .expect("the download never finished")
        .unwrap();
    assert_eq!(std::fs::read(out.join("f.bin")).unwrap(), data);
    assert!(silent_asked.load(Ordering::Relaxed) > 0);
    assert!(crawl_asked.load(Ordering::Relaxed) > 0);
    let stats = handle.live().unwrap().web_seed_stats();
    assert_eq!(stats[0].fetched_bytes, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_a_download_limit_below_a_chunks_size_still_lets_web_seed_bytes_in() {
    let dir = TempDir::with_prefix("web_seed_limit").unwrap();
    let data = bytes(40_000, 6);
    let src = dir.path().join("f.bin");
    std::fs::write(&src, &data).unwrap();
    let (addr, _) = serve(vec![("f.bin".into(), data.clone())], false).await;

    let out = dir.path().join("out");
    let opts = SessionOptions {
        // 4 KiB a second: less than an HTTP chunk may hold (and than one 16 KiB piece).
        ratelimits: LimitsConfig {
            download_bps: NonZeroU32::new(4 * 1024),
            upload_bps: None,
        },
        ..options()
    };
    let (_session, handle) =
        add_with_web_seeds(&src, vec![format!("http://{addr}/f.bin")], &out, opts)
            .await
            .unwrap();
    timeout(Duration::from_secs(60), handle.wait_until_completed())
        .await
        .expect("the download never finished")
        .unwrap();
    assert_eq!(std::fs::read(out.join("f.bin")).unwrap(), data);
    let stats = handle.live().unwrap().web_seed_stats();
    assert!(stats[0].error.is_none(), "{:?}", stats[0].error);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_a_web_seeds_redirect_is_followed_only_where_the_filter_allows() {
    let dir = TempDir::with_prefix("web_seed_redirect").unwrap();
    let data = bytes(40_000, 8);
    let src = dir.path().join("f.bin");
    std::fs::write(&src, &data).unwrap();
    let files = vec![("f.bin".to_owned(), data.clone())];
    let (target, target_asked) = serve(files.clone(), false).await;
    let (first, _) = serve_at(
        Ipv4Addr::new(127, 0, 0, 2),
        files,
        Answer::Redirect(target.to_string()),
    )
    .await;

    // Only the web seed's own address: its redirect isn't followed.
    let first_port = first.port();
    let opts = SessionOptions {
        web_seed_filter: Some(Arc::new(move |u: &url::Url| u.port() == Some(first_port))),
        ..options()
    };
    let out = dir.path().join("out");
    let (_session, handle) =
        add_with_web_seeds(&src, vec![format!("http://{first}/f.bin")], &out, opts)
            .await
            .unwrap();
    let live = live_of(&handle).await;
    let error = timeout(Duration::from_secs(30), async {
        loop {
            if let Some(e) = live.web_seed_stats()[0].error.clone() {
                break e;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the web seed was never dropped");
    assert!(error.contains("redirect"), "{error}");
    assert_eq!(target_asked.load(Ordering::Relaxed), 0);
    drop((handle, _session));

    // Both allowed: followed.
    let out = dir.path().join("out2");
    let (_session, handle) =
        add_with_web_seeds(&src, vec![format!("http://{first}/f.bin")], &out, options())
            .await
            .unwrap();
    timeout(Duration::from_secs(60), handle.wait_until_completed())
        .await
        .expect("the download never finished")
        .unwrap();
    assert_eq!(std::fs::read(out.join("f.bin")).unwrap(), data);
    assert!(target_asked.load(Ordering::Relaxed) > 0);
}
