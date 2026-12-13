//! Message stream encryption (MSE, also called protocol encryption or PE): the obfuscated
//! handshake most BitTorrent clients speak before the BitTorrent handshake, and the RC4 stream
//! that may follow it.
//!
//! The connecting side ("A") and the accepting side ("B") agree on a Diffie-Hellman secret `S`
//! over a 768-bit prime, prove they know the torrent's info hash (`SKEY`) without sending it,
//! and then either keep encrypting with RC4 or continue in plain text (`crypto_select`).
//!
//! ```text
//! A -> B: Ya, PadA
//! B -> A: Yb, PadB
//! A -> B: HASH('req1', S), HASH('req2', SKEY) xor HASH('req3', S),
//!         ENCRYPT(VC, crypto_provide, len(PadC), PadC, len(IA)), ENCRYPT(IA)
//! B -> A: ENCRYPT(VC, crypto_select, len(PadD), PadD), ENCRYPT2(payload)
//! ```

use std::{
    io::IoSliceMut,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Context as _, bail};
use librqbit_core::hash_id::Id20;
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use sha1w::ISha1;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    type_aliases::{BoxAsyncReadVectored, BoxAsyncWrite},
    vectored_traits::AsyncReadVectored,
};

/// Whether peer connections are encrypted (MSE/PE).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionPolicy {
    /// Plain BitTorrent only: encrypted incoming connections are refused, outgoing ones are
    /// plain.
    #[default]
    Disabled,
    /// Outgoing connections are encrypted (RC4) when the peer can, plain otherwise (the
    /// connection is made again without encryption when the encrypted handshake fails).
    /// Incoming connections are accepted both ways, encrypted when the peer offers it.
    Prefer,
    /// Only RC4-encrypted connections, both ways: plain peers are refused.
    Require,
}

impl EncryptionPolicy {
    pub(crate) fn to_u8(self) -> u8 {
        match self {
            EncryptionPolicy::Disabled => 0,
            EncryptionPolicy::Prefer => 1,
            EncryptionPolicy::Require => 2,
        }
    }

    pub(crate) fn from_u8(v: u8) -> Self {
        match v {
            1 => EncryptionPolicy::Prefer,
            2 => EncryptionPolicy::Require,
            _ => EncryptionPolicy::Disabled,
        }
    }
}

/// The start of a plain BitTorrent handshake: its protocol name's length and the name.
pub(crate) const PLAIN_HANDSHAKE_START: &[u8; 20] = b"\x13BitTorrent protocol";

/// MSE's own 768-bit prime, as the specification gives it. It shares its first 704 bits with
/// RFC 2409's first Oakley group but ends differently (`...A63A3621 00000000 00090563`, not
/// `...A63A3620 FFFFFFFF FFFFFFFF`): with the Oakley prime the shared secrets differ, and every
/// other client (libtorrent, anacrolix/torrent, ...) waits for a sync hash that never comes.
const PRIME_HEX: &[u8] = b"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\
020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B5766\
25E7EC6F44C42E9A63A36210000000000090563";
const DH_LEN: usize = 96;
const MAX_PAD: usize = 512;
const VC: [u8; 8] = [0; 8];
const CRYPTO_PLAIN: u32 = 0x01;
const CRYPTO_RC4: u32 = 0x02;
/// The most bytes of an initial payload (IA) accepted: a BitTorrent handshake is 68.
const MAX_IA: usize = 1024;

fn prime() -> BigUint {
    BigUint::parse_bytes(PRIME_HEX, 16).expect("the MSE prime is valid hex")
}

fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    let mut h = sha1w::Sha1::new();
    for p in parts {
        h.update(p);
    }
    h.finish()
}

/// RC4, as MSE uses it (the first 1024 bytes of its key stream discarded).
pub(crate) struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub(crate) fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (v, i) in s.iter_mut().zip(0..=u8::MAX) {
            *v = i;
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Rc4 { s, i: 0, j: 0 }
    }

    pub(crate) fn apply(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let k =
                self.s[(self.s[self.i as usize].wrapping_add(self.s[self.j as usize])) as usize];
            *b ^= k;
        }
    }

    /// MSE's key: `HASH(label, S, SKEY)`, its first 1024 bytes of key stream thrown away.
    fn for_mse(label: &[u8], secret: &[u8], skey: &Id20) -> Self {
        let mut c = Rc4::new(&sha1(&[label, secret, &skey.0]));
        let mut discard = [0u8; 1024];
        c.apply(&mut discard);
        c
    }
}

struct DhKey {
    private: BigUint,
    public: [u8; DH_LEN],
}

fn to_dh_bytes(v: &BigUint) -> [u8; DH_LEN] {
    let bytes = v.to_bytes_be();
    let mut out = [0u8; DH_LEN];
    out[DH_LEN - bytes.len()..].copy_from_slice(&bytes);
    out
}

impl DhKey {
    fn new() -> Self {
        // 160 bits, as the specification asks.
        Self::from_private(&rand::random::<[u8; 20]>())
    }

    fn from_private(private: &[u8; 20]) -> Self {
        let private = BigUint::from_bytes_be(private);
        let public = BigUint::from(2u32).modpow(&private, &prime());
        DhKey {
            private,
            public: to_dh_bytes(&public),
        }
    }

    fn secret(&self, theirs: &[u8; DH_LEN]) -> anyhow::Result<[u8; DH_LEN]> {
        let p = prime();
        let y = BigUint::from_bytes_be(theirs);
        // 0, 1 and p-1 would make the secret known to anyone watching.
        if y <= BigUint::from(1u32) || y >= &p - 1u32 {
            bail!("MSE: the peer's public key is not usable");
        }
        Ok(to_dh_bytes(&y.modpow(&self.private, &p)))
    }
}

fn random_pad() -> Vec<u8> {
    let len = rand::random_range(0..=MAX_PAD);
    let mut pad = vec![0u8; len];
    for b in pad.iter_mut() {
        *b = rand::random();
    }
    pad
}

/// The most a vectored read of an [`EncryptedReader`] takes at once.
const READ_CHUNK: usize = 64 * 1024;

/// A reader that decrypts what it reads with RC4.
struct EncryptedReader {
    inner: BoxAsyncReadVectored,
    cipher: Rc4,
    /// A vectored read's bytes, decrypted here before they are copied out.
    scratch: Vec<u8>,
}

impl AsyncRead for EncryptedReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        this.cipher.apply(&mut buf.filled_mut()[before..]);
        Poll::Ready(Ok(()))
    }
}

impl AsyncReadVectored for EncryptedReader {
    fn poll_read_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        vec: &mut [IoSliceMut<'_>],
    ) -> Poll<std::io::Result<usize>> {
        // Read into a buffer of our own: a reader may move the slices it is given on past what
        // it wrote (uTP's does, with `IoSliceMut::advance`), so they can't be decrypted after.
        let this = self.get_mut();
        let want = vec.iter().map(|s| s.len()).sum::<usize>().min(READ_CHUNK);
        if want == 0 {
            return Poll::Ready(Ok(0));
        }
        this.scratch.resize(want, 0);
        let n = std::task::ready!(
            Pin::new(&mut this.inner)
                .poll_read_vectored(cx, &mut [IoSliceMut::new(&mut this.scratch[..want])])
        )?;
        let data = &mut this.scratch[..n];
        this.cipher.apply(data);
        let mut copied = 0;
        for slice in vec.iter_mut() {
            if copied == n {
                break;
            }
            let take = (n - copied).min(slice.len());
            slice[..take].copy_from_slice(&data[copied..copied + take]);
            copied += take;
        }
        Poll::Ready(Ok(n))
    }
}

/// A writer that encrypts what it writes with RC4. The bytes of a write are encrypted once
/// (the key stream moves on); until they are all sent, a repeated call (as `write_all` makes
/// after `Pending`) sends the rest of them. That call must bring the same bytes again: other
/// ones are refused (they can't be sent in their place, the key stream has moved on).
struct EncryptedWriter {
    inner: BoxAsyncWrite,
    cipher: Rc4,
    pending: Vec<u8>,
    sent: usize,
    /// The bytes being sent, as they were given, kept only after a `Pending`.
    plain: Vec<u8>,
}

impl EncryptedWriter {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.sent < self.pending.len() {
            let n = std::task::ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.sent..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.pending.clear();
        self.plain.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for EncryptedWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let fresh = this.pending.is_empty();
        if fresh {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            this.pending.extend_from_slice(buf);
            this.cipher.apply(&mut this.pending);
        } else if !buf.starts_with(&this.plain) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "MSE: a write after Pending brought other bytes",
            )));
        }
        let accepted = this.pending.len();
        match this.poll_drain(cx) {
            Poll::Ready(r) => Poll::Ready(r.map(|()| accepted)),
            Poll::Pending => {
                if fresh {
                    this.plain.extend_from_slice(buf);
                }
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// A reader that gives `prefix` first, then reads on from `inner`.
pub(crate) struct PrefixedReader {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxAsyncReadVectored,
}

impl PrefixedReader {
    pub(crate) fn new(prefix: Vec<u8>, inner: BoxAsyncReadVectored) -> Self {
        PrefixedReader {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl AsyncRead for PrefixedReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let n = buf.remaining().min(this.prefix.len() - this.pos);
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncReadVectored for PrefixedReader {
    fn poll_read_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        vec: &mut [IoSliceMut<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let mut n = 0;
            for slice in vec.iter_mut() {
                let left = &this.prefix[this.pos..];
                if left.is_empty() {
                    break;
                }
                let take = left.len().min(slice.len());
                slice[..take].copy_from_slice(&left[..take]);
                this.pos += take;
                n += take;
            }
            return Poll::Ready(Ok(n));
        }
        Pin::new(&mut this.inner).poll_read_vectored(cx, vec)
    }
}

/// A connection after the MSE handshake.
pub(crate) struct Negotiated {
    pub reader: BoxAsyncReadVectored,
    pub writer: BoxAsyncWrite,
    /// RC4 was chosen (false: the handshake was obfuscated, the rest is plain).
    pub encrypted: bool,
}

/// Reads byte by byte until the last bytes read are `pattern`, reading at most `max` bytes
/// (the other side's padding comes first; byte by byte, nothing after the pattern is taken).
async fn sync_on(
    reader: &mut BoxAsyncReadVectored,
    pattern: &[u8],
    max: usize,
) -> anyhow::Result<()> {
    let mut window: Vec<u8> = Vec::with_capacity(max);
    loop {
        if window.len() >= max {
            bail!("MSE: no synchronisation within {max} bytes");
        }
        let b = reader.read_u8().await.context("MSE: reading")?;
        window.push(b);
        if window.ends_with(pattern) {
            return Ok(());
        }
    }
}

/// The connecting side's handshake on a fresh connection, for the torrent `info_hash`.
/// `allow_plain`: offer plain text after the handshake as well as RC4 (the other side chooses).
pub(crate) async fn initiate(
    reader: BoxAsyncReadVectored,
    writer: BoxAsyncWrite,
    info_hash: Id20,
    allow_plain: bool,
    timeout: Duration,
) -> anyhow::Result<Negotiated> {
    initiate_with(
        DhKey::new(),
        random_pad(),
        reader,
        writer,
        info_hash,
        allow_plain,
        timeout,
    )
    .await
}

/// [`initiate`] with a given key and padding (a test replays a recorded handshake with them).
async fn initiate_with(
    dh: DhKey,
    pad: Vec<u8>,
    mut reader: BoxAsyncReadVectored,
    mut writer: BoxAsyncWrite,
    info_hash: Id20,
    allow_plain: bool,
    timeout: Duration,
) -> anyhow::Result<Negotiated> {
    let fut = async move {
        let mut first = dh.public.to_vec();
        first.extend_from_slice(&pad);
        writer.write_all(&first).await.context("MSE: writing")?;

        let mut yb = [0u8; DH_LEN];
        reader.read_exact(&mut yb).await.context("MSE: reading")?;
        let secret = dh.secret(&yb)?;

        let mut enc = Rc4::for_mse(b"keyA", &secret, &info_hash);
        let mut dec = Rc4::for_mse(b"keyB", &secret, &info_hash);

        let req2 = sha1(&[b"req2", &info_hash.0]);
        let req3 = sha1(&[b"req3", &secret]);
        let mut msg = Vec::with_capacity(40 + 16);
        msg.extend_from_slice(&sha1(&[b"req1", &secret]));
        msg.extend(req2.iter().zip(req3.iter()).map(|(a, b)| a ^ b));
        let provide = if allow_plain {
            CRYPTO_RC4 | CRYPTO_PLAIN
        } else {
            CRYPTO_RC4
        };
        let mut tail = Vec::with_capacity(16);
        tail.extend_from_slice(&VC);
        tail.extend_from_slice(&provide.to_be_bytes());
        tail.extend_from_slice(&0u16.to_be_bytes()); // len(PadC)
        tail.extend_from_slice(&0u16.to_be_bytes()); // len(IA)
        enc.apply(&mut tail);
        msg.extend_from_slice(&tail);
        writer.write_all(&msg).await.context("MSE: writing")?;

        // The other side's VC, encrypted, after its padding.
        let mut vc = VC;
        dec.apply(&mut vc);
        sync_on(&mut reader, &vc, MAX_PAD + VC.len()).await?;

        let mut head = [0u8; 6];
        reader.read_exact(&mut head).await.context("MSE: reading")?;
        dec.apply(&mut head);
        let select = u32::from_be_bytes(head[..4].try_into().unwrap());
        let pad_len = u16::from_be_bytes(head[4..6].try_into().unwrap()) as usize;
        if pad_len > MAX_PAD {
            bail!("MSE: padding too long ({pad_len})");
        }
        let mut pad = vec![0u8; pad_len];
        reader.read_exact(&mut pad).await.context("MSE: reading")?;
        dec.apply(&mut pad);

        let encrypted = match select {
            CRYPTO_RC4 => true,
            CRYPTO_PLAIN if allow_plain => false,
            other => bail!("MSE: the peer chose a method not offered ({other:#x})"),
        };
        Ok(finish(reader, writer, enc, dec, encrypted, Vec::new()))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow::anyhow!("MSE: handshake timed out"))?
}

fn finish(
    reader: BoxAsyncReadVectored,
    writer: BoxAsyncWrite,
    enc: Rc4,
    dec: Rc4,
    encrypted: bool,
    initial_payload: Vec<u8>,
) -> Negotiated {
    let (reader, writer): (BoxAsyncReadVectored, BoxAsyncWrite) = if encrypted {
        (
            Box::new(EncryptedReader {
                inner: reader,
                cipher: dec,
                scratch: Vec::new(),
            }),
            Box::new(EncryptedWriter {
                inner: writer,
                cipher: enc,
                pending: Vec::new(),
                sent: 0,
                plain: Vec::new(),
            }),
        )
    } else {
        (reader, writer)
    };
    let reader: BoxAsyncReadVectored = if initial_payload.is_empty() {
        reader
    } else {
        Box::new(PrefixedReader::new(initial_payload, reader))
    };
    Negotiated {
        reader,
        writer,
        encrypted,
    }
}

/// The accepting side's handshake. `first` holds the 20 bytes already read (not a plain
/// handshake's start). `find_info_hash` names the torrent whose `HASH('req2', info_hash)` is
/// the one given, among those this side has. `require_rc4`: plain text after the handshake is
/// refused. Returns the torrent's info hash too.
pub(crate) async fn respond(
    first: [u8; 20],
    reader: BoxAsyncReadVectored,
    writer: BoxAsyncWrite,
    find_info_hash: impl Fn(&[u8; 20]) -> Option<Id20>,
    require_rc4: bool,
    timeout: Duration,
) -> anyhow::Result<(Negotiated, Id20)> {
    respond_with(
        DhKey::new,
        random_pad(),
        first,
        reader,
        writer,
        find_info_hash,
        require_rc4,
        timeout,
    )
    .await
}

/// [`respond`] with a given key and padding (a test replays a recorded handshake with them).
#[allow(clippy::too_many_arguments)]
async fn respond_with(
    make_key: impl FnOnce() -> DhKey + Send + 'static,
    pad: Vec<u8>,
    first: [u8; 20],
    mut reader: BoxAsyncReadVectored,
    mut writer: BoxAsyncWrite,
    find_info_hash: impl Fn(&[u8; 20]) -> Option<Id20>,
    require_rc4: bool,
    timeout: Duration,
) -> anyhow::Result<(Negotiated, Id20)> {
    let fut = async move {
        let mut ya = [0u8; DH_LEN];
        ya[..20].copy_from_slice(&first);
        reader
            .read_exact(&mut ya[20..])
            .await
            .context("MSE: reading")?;
        // The arithmetic on a blocking thread: the task that runs this also answers every
        // other connection coming in.
        let (public, secret) = tokio::task::spawn_blocking(move || {
            let dh = make_key();
            dh.secret(&ya).map(|s| (dh.public, s))
        })
        .await
        .context("MSE: computing the keys")??;
        let mut out = public.to_vec();
        out.extend_from_slice(&pad);
        writer.write_all(&out).await.context("MSE: writing")?;

        sync_on(&mut reader, &sha1(&[b"req1", &secret]), MAX_PAD + 20).await?;

        let mut xored = [0u8; 20];
        reader
            .read_exact(&mut xored)
            .await
            .context("MSE: reading")?;
        let req3 = sha1(&[b"req3", &secret]);
        let mut req2 = [0u8; 20];
        for i in 0..20 {
            req2[i] = xored[i] ^ req3[i];
        }
        let info_hash = find_info_hash(&req2).context("MSE: no torrent matches")?;

        let mut dec = Rc4::for_mse(b"keyA", &secret, &info_hash);
        let mut enc = Rc4::for_mse(b"keyB", &secret, &info_hash);

        let mut head = [0u8; 14];
        reader.read_exact(&mut head).await.context("MSE: reading")?;
        dec.apply(&mut head);
        if head[..8] != VC {
            bail!("MSE: wrong verification constant");
        }
        let provide = u32::from_be_bytes(head[8..12].try_into().unwrap());
        let pad_len = u16::from_be_bytes(head[12..14].try_into().unwrap()) as usize;
        if pad_len > MAX_PAD {
            bail!("MSE: padding too long ({pad_len})");
        }
        let mut pad = vec![0u8; pad_len + 2];
        reader.read_exact(&mut pad).await.context("MSE: reading")?;
        dec.apply(&mut pad);
        let ia_len = u16::from_be_bytes(pad[pad_len..].try_into().unwrap()) as usize;
        if ia_len > MAX_IA {
            bail!("MSE: initial payload too long ({ia_len})");
        }
        let mut ia = vec![0u8; ia_len];
        reader.read_exact(&mut ia).await.context("MSE: reading")?;
        dec.apply(&mut ia);

        let select = if provide & CRYPTO_RC4 != 0 {
            CRYPTO_RC4
        } else if provide & CRYPTO_PLAIN != 0 && !require_rc4 {
            CRYPTO_PLAIN
        } else {
            bail!("MSE: no method both sides accept (offered {provide:#x})");
        };

        let mut answer = Vec::with_capacity(14);
        answer.extend_from_slice(&VC);
        answer.extend_from_slice(&select.to_be_bytes());
        answer.extend_from_slice(&0u16.to_be_bytes()); // len(PadD)
        enc.apply(&mut answer);
        writer.write_all(&answer).await.context("MSE: writing")?;

        Ok((
            finish(reader, writer, enc, dec, select == CRYPTO_RC4, ia),
            info_hash,
        ))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow::anyhow!("MSE: handshake timed out"))?
}

/// `HASH('req2', info_hash)`, which the connecting side sends (masked) to name its torrent.
pub(crate) fn req2_of(info_hash: &Id20) -> [u8; 20] {
    sha1(&[b"req2", &info_hash.0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectored_traits::AsyncReadVectoredIntoCompat;

    fn pipe() -> (
        (BoxAsyncReadVectored, BoxAsyncWrite),
        (BoxAsyncReadVectored, BoxAsyncWrite),
    ) {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        (
            (Box::new(ar.into_vectored_compat()), Box::new(aw)),
            (Box::new(br.into_vectored_compat()), Box::new(bw)),
        )
    }

    const T: Duration = Duration::from_secs(10);

    /// A reader that, as uTP's does, moves the slices it is given on past what it wrote.
    struct Advancing(Vec<u8>);

    impl AsyncRead for Advancing {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            let n = buf.remaining().min(this.0.len());
            buf.put_slice(&this.0[..n]);
            this.0.drain(..n);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncReadVectored for Advancing {
        fn poll_read_vectored(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            mut vec: &mut [IoSliceMut<'_>],
        ) -> Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            let mut n = 0;
            while let Some(slice) = vec.first_mut() {
                if this.0.is_empty() {
                    break;
                }
                if slice.is_empty() {
                    vec = &mut vec[1..];
                    continue;
                }
                let take = slice.len().min(this.0.len());
                slice[..take].copy_from_slice(&this.0[..take]);
                slice.advance(take);
                this.0.drain(..take);
                n += take;
            }
            Poll::Ready(Ok(n))
        }
    }

    #[tokio::test]
    async fn a_reader_that_moves_its_slices_on_is_still_decrypted() {
        use crate::vectored_traits::AsyncReadVectoredExt;
        let plain: Vec<u8> = (0..100u8).collect();
        let mut sent = plain.clone();
        Rc4::new(b"k").apply(&mut sent);
        let mut reader = EncryptedReader {
            inner: Box::new(Advancing(sent)),
            cipher: Rc4::new(b"k"),
            scratch: Vec::new(),
        };
        let (mut a, mut b) = ([0u8; 30], [0u8; 70]);
        let n = reader
            .read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)])
            .await
            .unwrap();
        assert_eq!(n, 100);
        assert_eq!(&a[..], &plain[..30]);
        assert_eq!(&b[..], &plain[30..]);
    }

    /// A writer that answers its first write with `Pending`, then takes everything.
    struct StallsOnce {
        stalled: bool,
        got: std::sync::Arc<parking_lot::Mutex<Vec<u8>>>,
    }

    impl AsyncWrite for StallsOnce {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            if !this.stalled {
                this.stalled = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            this.got.lock().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn a_write_after_pending_must_bring_the_same_bytes() {
        let got = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let mut writer = EncryptedWriter {
            inner: Box::new(StallsOnce {
                stalled: false,
                got: got.clone(),
            }),
            cipher: Rc4::new(b"k"),
            pending: Vec::new(),
            sent: 0,
            plain: Vec::new(),
        };
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        let mut w = Pin::new(&mut writer);
        assert!(w.as_mut().poll_write(&mut cx, b"first bytes").is_pending());
        match w.as_mut().poll_write(&mut cx, b"other bytes") {
            Poll::Ready(Err(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput),
            other => panic!("{other:?}"),
        }
        match w.as_mut().poll_write(&mut cx, b"first bytes") {
            Poll::Ready(Ok(n)) => assert_eq!(n, 11),
            other => panic!("{other:?}"),
        }
        let mut sent = got.lock().clone();
        Rc4::new(b"k").apply(&mut sent);
        assert_eq!(&sent[..], b"first bytes");
        // The next write starts afresh.
        match w.as_mut().poll_write(&mut cx, b"next") {
            Poll::Ready(Ok(n)) => assert_eq!(n, 4),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rc4_matches_the_published_test_vector() {
        // RFC 6229 is for longer keys; this is the classic "Key"/"Plaintext" vector.
        let mut buf = *b"Plaintext";
        Rc4::new(b"Key").apply(&mut buf);
        assert_eq!(hex::encode(buf), "bbf316e8d940af0ad3");
    }

    async fn run(
        allow_plain: bool,
        require_rc4: bool,
        known: Id20,
        asked: Id20,
    ) -> (
        anyhow::Result<Negotiated>,
        anyhow::Result<(Negotiated, Id20)>,
    ) {
        let ((ar, aw), (mut br, bw)) = pipe();
        let a = initiate(ar, aw, asked, allow_plain, T);
        let b = async move {
            let mut first = [0u8; 20];
            br.read_exact(&mut first).await?;
            respond(
                first,
                br,
                bw,
                |r| (*r == req2_of(&known)).then_some(known),
                require_rc4,
                T,
            )
            .await
        };
        tokio::join!(a, b)
    }

    #[tokio::test]
    async fn both_sides_agree_on_rc4_and_the_payload_goes_through_both_ways() {
        let ih = Id20::new([7; 20]);
        let (a, b) = run(false, true, ih, ih).await;
        let mut a = a.unwrap();
        let (mut b, found) = b.unwrap();
        assert_eq!(found, ih);
        assert!(a.encrypted && b.encrypted);

        let msg = vec![42u8; 40_000];
        let (w, r) = tokio::join!(a.writer.write_all(&msg), async {
            let mut got = vec![0u8; msg.len()];
            b.reader.read_exact(&mut got).await.map(|_| got)
        });
        w.unwrap();
        assert_eq!(r.unwrap(), msg);

        b.writer.write_all(b"back").await.unwrap();
        let mut got = [0u8; 4];
        a.reader.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"back");
    }

    #[tokio::test]
    async fn an_unknown_torrent_is_refused() {
        let (a, b) = run(false, true, Id20::new([1; 20]), Id20::new([2; 20])).await;
        assert!(b.is_err());
        assert!(a.is_err());
    }

    #[tokio::test]
    async fn rc4_is_chosen_when_both_are_offered() {
        let ih = Id20::new([3; 20]);
        let (a, b) = run(true, false, ih, ih).await;
        assert!(a.unwrap().encrypted);
        assert!(b.unwrap().0.encrypted);
    }

    /// Two handshakes with a real libtorrent (the library qBittorrent and Deluge use), recorded
    /// on 127.0.0.1 by a peer that used the fixed private keys below and no padding of its own,
    /// so the same keys here must give the same bytes. libtorrent's own padding and keys are in
    /// its bytes. libtorrent went on to valid encrypted BitTorrent messages after each, so the
    /// recorded peer's bytes are ones libtorrent accepts. Recorder: a Python script against
    /// libtorrent's Python bindings (libtorrent 2.0.10.0), torrent 5c61b5b5387c82d0b732e4b97bfc61cab596868b.
    mod libtorrent_recorded {
        pub const INFO_HASH: &str = "5c61b5b5387c82d0b732e4b97bfc61cab596868b";
        /// Libtorrent answers: the recorded peer connected with this key.
        pub mod accepts {
            pub const PRIVATE_KEY: &str = "0102030405060708090a0b0c0d0e0f1011121314";
            /// Ya, the step-3 message and the encrypted BitTorrent handshake.
            pub const TO_LIBTORRENT: &str = "96e112dab29e8c5272accb9b17b26887ce54a144a4e3b697c7d159b7a817e556b0918db2b4c658e02a87f7e5fb14b18a553e084cbf3dad2d30f16596ccb982d406258c61b30c5c1dae2ddc60bdbd48d79896312aad63238c39e1a633821eb693c1fdaca3ead3741b9601acf19e3e402ac9f404c56e74f3ede50abfe576a23dec1cded680cc292fc68db08516727d37092816a6e192962f4de9b7c0f33e24e3a898d6135ba0409ead9b459a87eb7cb6430fda1779a68c102596973efd23e7dd2508c09f27a48f5590e3733a778ca855ea7707e7b9e8859b6f6ccab889";
            /// Yb with libtorrent's padding, its step-4 message and its encrypted handshake.
            pub const FROM_LIBTORRENT: &str = "82a4ed6dd1ab75d745bb43c9631d38a19f0ca5ce1ec8ab2203711c4817eac4d86e03f980e556fd4544fd4152ec28d80ce5c1da1b5cc0f7893202aca75516fde9a959b525cd8847c3431360bb0dc938dfa2d516c340b05cf7eefdc58ddcf52e62bbab4b2ae083c50894ab23bd83fd13ff524db2b481a2d7f444ea2e68d41e8c7ac4cd10b4c6c7920d94776ed5f789818608e659658d9ff0f8d665990ed229137918c50cc2c91c3583dbb50a4c377c61a4731c534b3b06f6c649fc70d37e5749868b4bc8ac244d62cbbd1722e6cf2a2144fddc1e3a63afd36f07f83577f0d7f2aaa2dba60c9998d103ca89d918de4a5ee9955a289a97fa95d7390a6bcf6648cb273258bae1ba6bc7f7aa75ca31c634ff342741426022ba68555d9170f6944c1013b8e782bb21fe7c0ab49afd252ea8008b836b24173615c3a9516a24eb9a9d8a0f7e233ff076d1ff0eed0abf91304535d3c020470eafd8e7470efecad86a3aa3dddc0ecd8d5a93af806de09fc89aef8ac39356d23d83fd5fa18b1920c9217682f0064083da7ce80a395f071780484044a8516219bc0d56a6108a753c7464a4590bb7f7c93b5662a1fe9f87ab7c801b4b5a1a92f1cba5138d2502eab9eef17bff3ed82473e1646f235c704622af9b8376cf4baea71c9aa5ca6a9f66471a875f17b749cee063b447767c6d9b0f71ed99b3c9848f6633ef990198fd0e8b84443311e3a2e454ec7b1c783c62759a5a9c70bfc37980843eb62fb068a62310ef563615549547200a79d0aac89c529f5cb183191cc60ffde12ad78ebe4eecd6548fa3304e07ee0a07b199b8f97728d082a977314f31a78e4e7ce65d1937340109312ea1413bc04610cf405eb494cae7cc19c88dcaebdcb3ccac03773516ac31fae7d312ba44859b31365e75b813776d6284d832480993c62df67a6a5b272c9b7f9f72a2f36ed5177741bcc3643c2b00b0269b9425ff389adfc4ca100d5ae69cbc0c0c9629cdfd34bfa8dbfb77257bab22a9c89717178ce64c5102715039b05c47678a075fd11c8d37873ae5bb78a7f445fb0db022aa587e0fb9b9d0f319ce56097faef86da22e70c92881c3a36024c8ef628ec419e8ecb477b44b745659750667cf0b647d11ed15bcfddf66e097503016e47f8f49eeb84138ca8193cf475145097732b26c8d229f680a2aa306e5d3";
            pub const OUR_HANDSHAKE: &str = "13426974546f7272656e742070726f746f636f6c00000000000000005c61b5b5387c82d0b732e4b97bfc61cab596868b2d5243303030312d7265636f7264657230303031";
            pub const LIBTORRENT_HANDSHAKE: &str = "13426974546f7272656e742070726f746f636f6c00000000001000055c61b5b5387c82d0b732e4b97bfc61cab596868b2d4c54323041302d3272507562465779297e6541";
        }
        /// Libtorrent connects: the recorded peer answered with this key.
        pub mod connects {
            pub const PRIVATE_KEY: &str = "65666768696a6b6c6d6e6f707172737475767778";
            /// Ya with libtorrent's padding, the step-3 message and its handshake as IA.
            pub const FROM_LIBTORRENT: &str = "e4023b0d18f32671d3da35a78d4e36589ce48973b6a88a3c84c36005cc22acdd68ba0ae9d0d92cec0df7411b8c9721654b47c406c4e45f6360052ad12b0455f4a18d3c868a34782806dd6c0719edcc4de19c78db67780da0cc913b6693d8794d2185f4260d787e5b564a5b3d8838085e5a79f511425133914f2baac198549984e7e85ef83ab700cbde7b3d455554bd9c9927f3efc9bad9b03e4315f2f8d17f30e0d267cb77511a4ad86f3eeea9956fe2fdfaeebe2e36bbc787a9fa8e3f5512faffec6cf7cc2b6405810bf8de5a2b2e3aa598ab24eeaa37efc378853f7ee1f472d8ca81715b2b5c6bcf6914e1f4b3745114e934fa57278f5c21c01feecc0a85d7003969eb7f7bc9cd7d2513ada439b2741cbb66a9fafdf5725f7c983a022333ac185d09b72f78458b3f31976e94630123f1f4986752fa4742b5c2ed6b64f176f0ea843b689b51da1bd267c4cabeca58733ebc999c02dc93413e54bf5923e7d2ebeaa08865382def4427fae786aa543552c6f533c0f39bdbebf9d42ded1d2fff32c5017b50ff3e7854d74dc47ce574e66080839212538a75c24d15b32fa16c4ad75d8656422d9e5fd7f1d9b3b28a4862abe0d8a0fbc91dbe8b481f9005bd79d9a859a1e4713ac9be81943bf37458814bc0fa09a7c2eff40030fb92f6b2116e6d302308f9ef4b27eeb06297d6078e4c0252cd966536c809d6de3b3c6693144faf2a7af2052d19134845d00081abcc4d3dcdc240521c73b13eac353c4a543e6bf983ccf84e4a9d9ab750b8dc831e8107ede65e7ef671cf213b87b58b21f0870fb2630e1c93fca72dd41998bd9b32d8900937fd400cd7f7c6c2533c498131c497f6ae23152c";
            /// Yb, the step-4 message and the encrypted BitTorrent handshake.
            pub const TO_LIBTORRENT: &str = "d32ae8cedd0de9ca4fe67e35626bb8c7cdb0966727d899f6a62fdb2b68817f9ddc4b684e3eb34030b8dba4e028b7cff3264020340cb4eab61923cdc4e4216ba873368d83f0a38e497f1f6b4e3d2012eb91a3ee6056f966f9eae732089b6fa46efd317876dc55d848ee85781f496c098863eeee98c9e4216ae202da3bb013e8cf5f68dd778b8a0f325c47eabbd5729543f9348bbeaea4109965a7eec7d9ae373b68719b6d3b50ed464bfeb6eb77b7b6d00ca6";
            pub const OUR_HANDSHAKE: &str = "13426974546f7272656e742070726f746f636f6c00000000000000005c61b5b5387c82d0b732e4b97bfc61cab596868b2d5243303030312d7265636f7264657230303031";
            pub const LIBTORRENT_HANDSHAKE: &str = "13426974546f7272656e742070726f746f636f6c00000000001000055c61b5b5387c82d0b732e4b97bfc61cab596868b2d4c54323041302d5f6f2e737163785770214e52";
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn key_of(s: &str) -> [u8; 20] {
        unhex(s).try_into().unwrap()
    }

    /// Reads `want.len()` bytes and says where they first differ from `want`.
    async fn expect_bytes(reader: &mut BoxAsyncReadVectored, what: &str, want: &[u8]) {
        let mut got = vec![0u8; want.len()];
        reader
            .read_exact(&mut got)
            .await
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        if let Some(i) = got.iter().zip(want).position(|(a, b)| a != b) {
            panic!(
                "{what}: byte {i} of {} differs: sent {}, libtorrent's transcript has {}",
                want.len(),
                hex::encode(&got[i..(i + 16).min(got.len())]),
                hex::encode(&want[i..(i + 16).min(want.len())]),
            );
        }
    }

    #[tokio::test]
    async fn connecting_to_libtorrent_sends_what_it_accepted() {
        use libtorrent_recorded::{INFO_HASH, accepts as t};
        let info_hash: Id20 = INFO_HASH.parse().unwrap();
        let to_lt = unhex(t::TO_LIBTORRENT);
        let from_lt = unhex(t::FROM_LIBTORRENT);
        let ((ar, aw), (mut br, mut bw)) = pipe();

        let peer = async move {
            expect_bytes(&mut br, "Ya", &to_lt[..DH_LEN]).await;
            bw.write_all(&from_lt).await.unwrap();
            expect_bytes(&mut br, "the rest", &to_lt[DH_LEN..]).await;
            (br, bw)
        };
        let ours = async move {
            let mut n = initiate_with(
                DhKey::from_private(&key_of(t::PRIVATE_KEY)),
                Vec::new(),
                ar,
                aw,
                info_hash,
                false,
                T,
            )
            .await
            .expect("handshake with libtorrent's recorded answer");
            assert!(n.encrypted);
            n.writer.write_all(&unhex(t::OUR_HANDSHAKE)).await.unwrap();
            let mut theirs = vec![0u8; 68];
            n.reader.read_exact(&mut theirs).await.unwrap();
            assert_eq!(hex::encode(&theirs), t::LIBTORRENT_HANDSHAKE);
            n
        };
        let (_n, _peer) = tokio::join!(ours, peer);
    }

    #[tokio::test]
    async fn libtorrent_connecting_is_answered_as_it_accepted() {
        use libtorrent_recorded::{INFO_HASH, connects as t};
        let info_hash: Id20 = INFO_HASH.parse().unwrap();
        let to_lt = unhex(t::TO_LIBTORRENT);
        let from_lt = unhex(t::FROM_LIBTORRENT);
        let ((mut ar, mut aw), (br, bw)) = pipe();

        let peer = async move {
            aw.write_all(&from_lt[20..]).await.unwrap();
            expect_bytes(&mut ar, "Yb and the answer", &to_lt).await;
            (ar, aw)
        };
        let key = key_of(t::PRIVATE_KEY);
        let ours = async move {
            let first: [u8; 20] = unhex(t::FROM_LIBTORRENT)[..20].try_into().unwrap();
            let (mut n, found) = respond_with(
                move || DhKey::from_private(&key),
                Vec::new(),
                first,
                br,
                bw,
                |r| (*r == req2_of(&info_hash)).then_some(info_hash),
                true,
                T,
            )
            .await
            .expect("answering libtorrent's recorded handshake");
            assert_eq!(found, info_hash);
            assert!(n.encrypted);
            let mut theirs = vec![0u8; 68];
            n.reader.read_exact(&mut theirs).await.unwrap();
            assert_eq!(hex::encode(&theirs), t::LIBTORRENT_HANDSHAKE);
            n.writer.write_all(&unhex(t::OUR_HANDSHAKE)).await.unwrap();
            n
        };
        let (_n, _peer) = tokio::join!(ours, peer);
    }

    #[test]
    fn a_degenerate_public_key_is_refused() {
        let dh = DhKey::new();
        assert!(dh.secret(&[0u8; DH_LEN]).is_err());
        let mut one = [0u8; DH_LEN];
        one[DH_LEN - 1] = 1;
        assert!(dh.secret(&one).is_err());
        assert!(dh.secret(&to_dh_bytes(&(prime() - 1u32))).is_err());
    }
}
