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

const PRIME_HEX: &[u8] = b"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\
020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B5766\
25E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF";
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
        let private = BigUint::from_bytes_be(&rand::random::<[u8; 20]>());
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
    mut reader: BoxAsyncReadVectored,
    mut writer: BoxAsyncWrite,
    info_hash: Id20,
    allow_plain: bool,
    timeout: Duration,
) -> anyhow::Result<Negotiated> {
    let fut = async move {
        let dh = DhKey::new();
        let mut first = dh.public.to_vec();
        first.extend_from_slice(&random_pad());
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
            let dh = DhKey::new();
            dh.secret(&ya).map(|s| (dh.public, s))
        })
        .await
        .context("MSE: computing the keys")??;
        let mut out = public.to_vec();
        out.extend_from_slice(&random_pad());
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
