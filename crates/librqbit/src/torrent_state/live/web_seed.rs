//! Web seeds (BEP 19, "GetRight style"): HTTP(S) servers holding the torrent's files, named by
//! its `url-list` or a magnet's `ws=`. Each one is fetched from like a peer that has every
//! piece: it reserves a piece, fetches its bytes with HTTP range requests (one per file the
//! piece spans), and hands them to the same write and hash check as a peer's chunks. A piece
//! that fails its check drops the web seed; one that can't be fetched (an error, no answer,
//! too slow) is queued again, and after a few failures in a row the web seed is dropped too.

use std::{
    net::{Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::time::Instant;

use anyhow::{Context, bail};
use librqbit_core::lengths::ValidPieceIndex;
use peer_binary_protocol::Piece;
use serde::Serialize;
use tracing::{debug, warn};

use super::{TorrentStateLive, write_to_disk};
use crate::{
    piece_tracker::AcquireResult, torrent_state::live::peer::stats::atomic::PeerCountersAtomic,
    type_aliases::PeerHandle,
};

/// Failures in a row (a piece that couldn't be fetched) after which a web seed is dropped.
const MAX_FAILURES: u32 = 5;
/// The longest a web seed may take to answer a request (its status and headers). The tests'
/// times are short, so that they don't wait for long.
const ANSWER_TIMEOUT: Duration = secs(30);
/// The longest a response may go without a byte.
const READ_TIMEOUT: Duration = secs(30);
/// A range's whole time: this, plus its length at [`SLOWEST`] bytes a second, plus the time
/// spent waiting for the download limits. A web seed slower than that is given up on (a
/// failure), so the piece it holds goes back to the others.
const RANGE_TIME: Duration = secs(60);
const SLOWEST: u64 = 4 * 1024;
/// The most bytes asked of a download limit at once: a limit lets through at most a second
/// of it at a time, and an HTTP chunk can be larger.
const LIMIT_STEP: u32 = 16 * 1024;
/// The most a piece's buffer reserves before its bytes come.
const FIRST_RESERVE: usize = 64 * 1024;
const fn secs(n: u64) -> Duration {
    if cfg!(test) {
        Duration::from_millis(n * 50)
    } else {
        Duration::from_secs(n)
    }
}

/// How often a web seed with nothing to fetch looks again.
const IDLE_RECHECK: Duration = Duration::from_secs(5);

/// A web seed of a running torrent, as [`TorrentStateLive::web_seed_stats`] gives it.
#[derive(Debug, Clone, Serialize)]
pub struct WebSeedStats {
    pub url: String,
    /// Bytes fetched from it whose pieces passed their check.
    pub fetched_bytes: u64,
    /// A piece is being fetched from it now.
    pub busy: bool,
    /// Why it was dropped, when it was.
    pub error: Option<String>,
}

#[derive(Default)]
pub(crate) struct WebSeedStatus {
    pub(crate) url: String,
    fetched_bytes: AtomicU64,
    busy: AtomicBool,
    error: parking_lot::Mutex<Option<String>>,
}

impl WebSeedStatus {
    pub(crate) fn new(url: &url::Url) -> Self {
        WebSeedStatus {
            url: url.to_string(),
            ..Default::default()
        }
    }

    pub(crate) fn stats(&self) -> WebSeedStats {
        WebSeedStats {
            url: self.url.clone(),
            fetched_bytes: self.fetched_bytes.load(Ordering::Relaxed),
            busy: self.busy.load(Ordering::Relaxed),
            error: self.error.lock().clone(),
        }
    }
}

/// The handle a web seed's pieces are reserved under: an address in the discard-only prefix
/// (RFC 6666), port 0, which no peer can have.
pub(crate) fn web_seed_handle(index: usize) -> PeerHandle {
    SocketAddr::new(
        Ipv6Addr::new(
            0x100,
            0,
            0,
            0,
            0,
            0,
            0,
            u16::try_from(index).unwrap_or(u16::MAX),
        )
        .into(),
        0,
    )
}

/// Each file's address on the web seed `base` (None for a file that can't be named there:
/// a padding file, or a name with `.` or `..`). One file: `base` itself, or `base` and the
/// torrent's name when it ends with `/`. Several: `base`, `/`, the torrent's name, and each
/// part of the file's path, every part percent-encoded.
pub(crate) fn file_urls(state: &TorrentStateLive, base: &url::Url) -> Vec<Option<url::Url>> {
    let info = &state.metadata.info;
    let multi = info.info().files.is_some();
    let name = info.info().raw_name().map(|n| n.as_ref().to_vec());
    let encode = |part: &[u8]| -> Option<String> {
        if part.is_empty() || part == b"." || part == b".." {
            return None;
        }
        Some(urlencoding::encode_binary(part).into_owned())
    };
    info.iter_file_details()
        .zip(state.metadata.file_infos.iter())
        .map(|(details, fi)| {
            if fi.attrs.padding {
                return None;
            }
            let mut s = base.as_str().to_owned();
            if !multi {
                if s.ends_with('/') {
                    s.push_str(&encode(name.as_deref()?)?);
                }
                return url::Url::parse(&s).ok();
            }
            if !s.ends_with('/') {
                s.push('/');
            }
            s.push_str(&encode(name.as_deref()?)?);
            for part in details.filename.iter_components_bytes() {
                s.push('/');
                s.push_str(&encode(part)?);
            }
            url::Url::parse(&s).ok()
        })
        .collect()
}

impl TorrentStateLive {
    /// The torrent's web seeds and how each one is doing.
    pub fn web_seed_stats(&self) -> Vec<WebSeedStats> {
        self.web_seeds.iter().map(|w| w.stats()).collect()
    }

    /// One web seed's loop, while the torrent runs.
    pub(crate) async fn task_web_seed(
        self: Arc<Self>,
        index: usize,
        client: reqwest::Client,
    ) -> crate::Result<()> {
        let status = self.web_seeds[index].clone();
        let base = match url::Url::parse(&status.url) {
            Ok(u) => u,
            Err(e) => {
                *status.error.lock() = Some(e.to_string());
                return Ok(());
            }
        };
        let urls = file_urls(&self, &base);
        let handle = web_seed_handle(index);
        let counters = PeerCountersAtomic::default();
        let mut failures = 0u32;
        loop {
            let piece = match self.reserve_piece(handle, None, |_| true, false, 0)? {
                AcquireResult::Reserved(p) | AcquireResult::Stolen { piece: p, .. } => p,
                AcquireResult::NoneAvailable => {
                    // Nothing needed now: look again when pieces are queued (a failed check,
                    // a peer gone, more files chosen) or after a while.
                    let _ =
                        tokio::time::timeout(IDLE_RECHECK, self.new_pieces_notify.notified()).await;
                    continue;
                }
            };
            status.busy.store(true, Ordering::Relaxed);
            let fetched = self.fetch_piece(&client, &urls, piece).await;
            status.busy.store(false, Ordering::Relaxed);
            let bytes = match fetched {
                Ok(b) => {
                    failures = 0;
                    b
                }
                Err(e) => {
                    self.release_web_seed_piece(handle);
                    failures += 1;
                    debug!(
                        url = status.url,
                        failures, "web seed: piece {piece} not fetched: {e:#}"
                    );
                    if failures >= MAX_FAILURES {
                        warn!(url = status.url, "web seed dropped: {e:#}");
                        *status.error.lock() = Some(format!("{e:#}"));
                        return Ok(());
                    }
                    tokio::time::sleep(secs(1 << failures.min(5))).await;
                    continue;
                }
            };
            match self.store_piece(handle, &counters, piece, &bytes).await {
                Ok(()) => {
                    status
                        .fetched_bytes
                        .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                }
                Err(e) => {
                    // A piece that failed its check (or couldn't be written): this web seed
                    // isn't used again.
                    self.release_web_seed_piece(handle);
                    warn!(url = status.url, "web seed dropped: {e:#}");
                    *status.error.lock() = Some(format!("{e:#}"));
                    return Ok(());
                }
            }
        }
    }

    fn release_web_seed_piece(&self, handle: PeerHandle) {
        if let Some(pieces) = self.lock_write("web_seed_release").pieces.as_mut() {
            pieces.release_pieces_owned_by(handle);
        }
        self.new_pieces_notify.notify_waiters();
    }

    /// The piece's bytes from the web seed, in order across the files it spans.
    async fn fetch_piece(
        &self,
        client: &reqwest::Client,
        urls: &[Option<url::Url>],
        piece: ValidPieceIndex,
    ) -> anyhow::Result<Vec<u8>> {
        let start = self.lengths.piece_offset(piece);
        let piece_len = self.lengths.piece_length(piece);
        let len = u64::from(piece_len);
        let end = start + len;
        // Grown as bytes come: a web seed that never sends costs no piece-sized buffer.
        let mut buf = Vec::with_capacity((piece_len as usize).min(FIRST_RESERVE));
        for (fi, url) in self.metadata.file_infos.iter().zip(urls) {
            let (fstart, fend) = (fi.offset_in_torrent, fi.offset_in_torrent + fi.len);
            let (a, b) = (start.max(fstart), end.min(fend));
            if a >= b {
                continue;
            }
            if fi.attrs.padding {
                buf.resize(buf.len() + usize::try_from(b - a)?, 0);
                continue;
            }
            let url = url
                .as_ref()
                .with_context(|| format!("no web address for {:?}", fi.relative_filename))?;
            self.fetch_range(client, url, a - fstart, b - a, fi.len, &mut buf)
                .await?;
        }
        if buf.len() as u64 != len {
            bail!("got {} bytes of a {len}-byte piece", buf.len());
        }
        Ok(buf)
    }

    /// Bytes `from..from+len` of a file of `file_len` bytes at `url`, added to `out`, within
    /// the torrent's and the session's download limits.
    async fn fetch_range(
        &self,
        client: &reqwest::Client,
        url: &url::Url,
        from: u64,
        len: u64,
        file_len: u64,
        out: &mut Vec<u8>,
    ) -> anyhow::Result<()> {
        let request = client.get(url.clone()).header(
            reqwest::header::RANGE,
            format!("bytes={}-{}", from, from + len - 1),
        );
        let mut deadline = Instant::now() + RANGE_TIME + Duration::from_secs(len / SLOWEST);
        let mut response = tokio::time::timeout(ANSWER_TIMEOUT, request.send())
            .await
            .with_context(|| format!("{url} didn't answer"))??;
        match response.status() {
            reqwest::StatusCode::PARTIAL_CONTENT => {}
            // The whole file, from a server without ranges: only when it is what was asked.
            reqwest::StatusCode::OK if from == 0 && len == file_len => {}
            s => bail!("{url} answered {s}"),
        }
        let want = out.len() + usize::try_from(len)?;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("{url} is too slow");
            }
            let chunk = tokio::time::timeout(READ_TIMEOUT.min(left), response.chunk())
                .await
                .with_context(|| format!("{url} stopped sending or is too slow"))??;
            let Some(chunk) = chunk else { break };
            if out.len() + chunk.len() > want {
                bail!("{url} sent more than asked");
            }
            let waiting = Instant::now();
            self.within_download_limits(chunk.len()).await?;
            deadline += waiting.elapsed();
            self.stats
                .fetched_bytes
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            self.session_stats
                .counters
                .fetched_bytes
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            out.extend_from_slice(&chunk);
        }
        if out.len() != want {
            bail!("{url} sent less than asked");
        }
        Ok(())
    }

    /// Waits until the torrent's and the session's download limits let `len` more bytes in,
    /// asking each in steps a limit can grant.
    async fn within_download_limits(&self, len: usize) -> crate::Result<()> {
        let session = self.shared.session.upgrade();
        let mut left = u32::try_from(len).unwrap_or(u32::MAX);
        while let Some(step) = NonZeroU32::new(left.min(LIMIT_STEP)) {
            let step = [
                self.ratelimits.get_download_bps(),
                session
                    .as_ref()
                    .and_then(|s| s.ratelimits.get_download_bps()),
            ]
            .into_iter()
            .flatten()
            .fold(step, |a, b| a.min(b));
            self.ratelimits.prepare_for_download(step).await?;
            if let Some(session) = &session {
                session.ratelimits.prepare_for_download(step).await?;
            }
            left -= step.get();
        }
        Ok(())
    }

    /// A fetched piece written chunk by chunk, through the peers' own path: its last chunk
    /// checks the piece's hash.
    async fn store_piece(
        &self,
        handle: PeerHandle,
        counters: &PeerCountersAtomic,
        piece: ValidPieceIndex,
        bytes: &[u8],
    ) -> anyhow::Result<()> {
        for chunk in self.lengths.iter_chunk_infos(piece) {
            let at = chunk.offset as usize;
            let data = bytes
                .get(at..at + chunk.size as usize)
                .context("piece shorter than its chunks")?;
            let p = Piece::from_data(piece.get(), chunk.offset, data);
            self.shared
                .spawner
                .block_in_place_with_semaphore(|| write_to_disk(self, handle, counters, &p, &chunk))
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::web_seed_handle;

    #[test]
    fn a_web_seeds_handle_is_no_peers_address() {
        let h = web_seed_handle(3);
        assert_eq!(h.port(), 0);
        assert_eq!(h.to_string(), "[100::3]:0");
    }
}
