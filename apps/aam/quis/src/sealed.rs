//! The sealed channel between the quis plugin's mod and `quis sidecar
//! --listen`: every request and response is encrypted and authenticated with
//! ChaCha20-Poly1305 (RFC 8439) under a 32-byte key the mod makes for each
//! sidecar it starts and hands over once, on the sidecar's standard input. A
//! process that takes the socket's place learns nothing (it sees only
//! ciphertext) and cannot answer (it cannot seal).
//!
//! - **Nonces:** 12 bytes, a direction byte ([`REQUEST`] or [`RESPONSE`]),
//!   three zero bytes and a 64-bit big-endian counter. Each side counts its
//!   own direction up from 1, so a nonce is never used twice under a key.
//! - **Associated data:** the protocol and the message kind, and for a
//!   response the counter of the request it answers, so an old valid response
//!   cannot stand in for a new request's.
//! - **Replay:** the sidecar opens each request counter once, within a window
//!   below the highest seen (parallel hooks make arrival order vary).
//!
//! The envelope on the wire is `{"v":2,"n":<counter>,"c":"<base64 of
//! ciphertext and tag>"}`. Holds the key: no `Debug`.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};

/// The key's length in bytes.
pub const KEY_LEN: usize = 32;
/// The tag's length in bytes.
pub const TAG_LEN: usize = 16;
/// The direction byte of a request's nonce.
pub const REQUEST: u8 = 1;
/// The direction byte of a response's nonce.
pub const RESPONSE: u8 = 2;
/// The envelope's version, which is the sidecar protocol's.
pub const ENVELOPE: u64 = 2;
/// How far below the highest request counter a late one is still accepted.
pub const WINDOW: u64 = 4096;

/// The nonce for counter `n` in `direction`.
pub fn nonce(direction: u8, n: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = direction;
    out[4..].copy_from_slice(&n.to_be_bytes());
    out
}

/// The associated data of a request.
pub fn request_ad() -> Vec<u8> {
    format!("quis-sidecar/{ENVELOPE} request").into_bytes()
}

/// The associated data of the response to request `request_n`.
pub fn response_ad(request_n: u64) -> Vec<u8> {
    format!("quis-sidecar/{ENVELOPE} response {request_n}").into_bytes()
}

fn key(raw: &[u8; KEY_LEN]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, raw).expect("a 32-byte ChaCha20-Poly1305 key"))
}

/// Seal `plain` under `raw` with `nonce` and `ad`: ciphertext then tag.
pub fn seal(raw: &[u8; KEY_LEN], nonce_bytes: [u8; 12], ad: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut buf = plain.to_vec();
    key(raw)
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(ad), &mut buf)
        .expect("sealing never fails for a message under 256 GiB");
    buf
}

/// Open `sealed` (ciphertext then tag); `None` when it does not authenticate.
/// The tag is compared in constant time (ring).
pub fn open(raw: &[u8; KEY_LEN], nonce_bytes: [u8; 12], ad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < TAG_LEN {
        return None;
    }
    let mut buf = sealed.to_vec();
    let plain = key(raw)
        .open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(ad), &mut buf)
        .ok()?;
    Some(plain.to_vec())
}

/// Which request counters were opened: the highest, and those within
/// [`WINDOW`] below it.
#[derive(Default)]
struct Window {
    highest: u64,
    seen: BTreeSet<u64>,
}

/// The sidecar's end of the channel.
pub struct Channel {
    key: [u8; KEY_LEN],
    window: Mutex<Window>,
    /// The last response counter used.
    responses: AtomicU64,
}

/// Why a request was not opened. Carries nothing of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// It does not authenticate: another key, or tampered with.
    Unauthentic,
    /// Its counter was opened before, or is too far below the highest.
    Replayed,
}

impl Channel {
    pub fn new(key: [u8; KEY_LEN]) -> Self {
        Channel {
            key,
            window: Mutex::new(Window::default()),
            responses: AtomicU64::new(0),
        }
    }

    /// Open request `n`: authenticate it, then accept its counter once.
    pub fn open_request(&self, n: u64, sealed: &[u8]) -> Result<Vec<u8>, Refused> {
        if n == 0 {
            return Err(Refused::Unauthentic);
        }
        let plain = open(&self.key, nonce(REQUEST, n), &request_ad(), sealed).ok_or(Refused::Unauthentic)?;
        // Only an authentic request moves the window, so a forged counter cannot burn one.
        let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
        if n <= window.highest.saturating_sub(WINDOW) || !window.seen.insert(n) {
            return Err(Refused::Replayed);
        }
        if n > window.highest {
            window.highest = n;
            let floor = n.saturating_sub(WINDOW);
            window.seen = window.seen.split_off(&floor);
        }
        Ok(plain)
    }

    /// Seal the response to request `request_n`: its own counter, and the box.
    pub fn seal_response(&self, request_n: u64, plain: &[u8]) -> (u64, Vec<u8>) {
        let n = self.responses.fetch_add(1, Ordering::SeqCst) + 1;
        (n, seal(&self.key, nonce(RESPONSE, n), &response_ad(request_n), plain))
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        wipe(&mut self.key);
    }
}

/// Overwrite `bytes` with zeros, in writes the compiler may not remove as dead stores.
pub fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: a valid, aligned, exclusive reference to one byte.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// The key from one line of 64 hex characters (a trailing newline allowed); `raw` is wiped,
/// whether or not it held a key.
pub fn key_from_line(raw: &mut [u8]) -> Option<[u8; KEY_LEN]> {
    let mut line: &[u8] = raw;
    line = line.strip_suffix(b"\n").unwrap_or(line);
    line = line.strip_suffix(b"\r").unwrap_or(line);
    let key = std::str::from_utf8(line).ok().and_then(unhex::<KEY_LEN>);
    wipe(raw);
    key
}

/// The client's side, for tests and other hosts: seal request `n`.
pub fn seal_request(raw: &[u8; KEY_LEN], n: u64, plain: &[u8]) -> Vec<u8> {
    seal(raw, nonce(REQUEST, n), &request_ad(), plain)
}

/// The client's side: open response `n` to request `request_n`.
pub fn open_response(raw: &[u8; KEY_LEN], request_n: u64, n: u64, sealed: &[u8]) -> Option<Vec<u8>> {
    open(raw, nonce(RESPONSE, n), &response_ad(request_n), sealed)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding.
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(B64[((n >> shift) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Standard base64 with padding; `None` for anything else.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let value = |c: u8| B64.iter().position(|&b| b == c).map(|p| p as u32);
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last = index == bytes.len() / 4 - 1;
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for &c in &chunk[..4 - pad] {
            n = (n << 6) | value(c)?;
        }
        n <<= 6 * pad as u32;
        let decoded = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&decoded[..3 - pad]);
    }
    Some(out)
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Lowercase or uppercase hex of exactly `N` bytes.
pub fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(text: &str) -> Vec<u8> {
        let clean: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..clean.len()).step_by(2).map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 8439 §2.8.2: the AEAD construction's test vector.
    #[test]
    fn rfc8439_section_2_8_2() {
        let key: [u8; 32] = h("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").try_into().unwrap();
        let nonce_bytes: [u8; 12] = h("070000004041424344454647").try_into().unwrap();
        let ad = h("50515253c0c1c2c3c4c5c6c7");
        let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected = h(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b\
             1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116\
             1ae10b594f09e26a7e902ecbd0600691",
        );
        assert_eq!(seal(&key, nonce_bytes, &ad, plain), expected);
        assert_eq!(open(&key, nonce_bytes, &ad, &expected).unwrap(), plain);
    }

    #[test]
    fn a_flipped_bit_anywhere_does_not_open() {
        let key = [7u8; 32];
        let sealed = seal(&key, nonce(REQUEST, 1), b"ad", b"hello world");
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(open(&key, nonce(REQUEST, 1), b"ad", &bad).is_none(), "byte {i}");
        }
        assert!(open(&key, nonce(REQUEST, 2), b"ad", &sealed).is_none(), "another nonce");
        assert!(open(&key, nonce(RESPONSE, 1), b"ad", &sealed).is_none(), "another direction");
        assert!(open(&key, nonce(REQUEST, 1), b"ae", &sealed).is_none(), "other associated data");
        assert!(open(&[8u8; 32], nonce(REQUEST, 1), b"ad", &sealed).is_none(), "another key");
        assert!(open(&key, nonce(REQUEST, 1), b"ad", &sealed[..15]).is_none(), "shorter than a tag");
    }

    #[test]
    fn wipe_zeroes_every_byte() {
        let mut bytes = *b"0123456789abcdef";
        wipe(&mut bytes);
        assert_eq!(bytes, [0u8; 16]);
    }

    /// A channel overwrites its key when it is dropped.
    #[test]
    fn a_dropped_channel_leaves_no_key_behind() {
        let mut channel = std::mem::ManuallyDrop::new(Channel::new([7u8; KEY_LEN]));
        let raw: *mut Channel = &mut *channel;
        // SAFETY: ManuallyDrop keeps the storage after the drop; only the key's bytes, which have
        // no drop glue, are read back through the same raw pointer.
        let after = unsafe {
            let key = std::ptr::addr_of!((*raw).key);
            std::ptr::drop_in_place(raw);
            key.read_volatile()
        };
        assert_eq!(after, [0u8; KEY_LEN]);
    }

    /// The key line is read into a buffer that is overwritten once the key is taken from it,
    /// whether or not it held one.
    #[test]
    fn a_key_line_is_wiped_after_reading() {
        let hex_key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        for line in [format!("{hex_key}\n"), format!("{hex_key}\r\n"), hex_key.to_string()] {
            let mut raw = line.into_bytes();
            let key = key_from_line(&mut raw).unwrap();
            assert_eq!(key[31], 0x1f);
            assert!(raw.iter().all(|&b| b == 0), "{raw:?}");
        }
        let mut bad = b"not a key\n".to_vec();
        assert!(key_from_line(&mut bad).is_none());
        assert!(bad.iter().all(|&b| b == 0));
    }

    #[test]
    fn requests_open_once_within_the_window() {
        let key = [9u8; 32];
        let channel = Channel::new(key);
        assert_eq!(channel.open_request(0, &seal_request(&key, 0, b"x")), Err(Refused::Unauthentic));
        assert_eq!(channel.open_request(2, &seal_request(&key, 2, b"two")).unwrap(), b"two");
        // Out of order is fine; a repeat is not.
        assert_eq!(channel.open_request(1, &seal_request(&key, 1, b"one")).unwrap(), b"one");
        assert_eq!(channel.open_request(2, &seal_request(&key, 2, b"two")), Err(Refused::Replayed));
        // A forged request moves nothing: counter 3 still opens afterwards.
        assert_eq!(channel.open_request(3, b"0123456789abcdef0123"), Err(Refused::Unauthentic));
        assert!(channel.open_request(3, &seal_request(&key, 3, b"3")).is_ok());
        // Far ahead: what fell out of the window is refused even if never seen.
        let far = 3 + WINDOW + 10;
        assert!(channel.open_request(far, &seal_request(&key, far, b"far")).is_ok());
        assert_eq!(channel.open_request(5, &seal_request(&key, 5, b"5")), Err(Refused::Replayed));
        assert!(channel.open_request(far - 1, &seal_request(&key, far - 1, b"late")).is_ok());
    }

    #[test]
    fn responses_count_up_and_are_bound_to_their_request() {
        let key = [3u8; 32];
        let channel = Channel::new(key);
        let (n1, r1) = channel.seal_response(10, b"answer ten");
        let (n2, _) = channel.seal_response(11, b"answer eleven");
        assert_eq!((n1, n2), (1, 2));
        assert_eq!(open_response(&key, 10, n1, &r1).unwrap(), b"answer ten");
        assert!(open_response(&key, 11, n1, &r1).is_none(), "not as the answer to another request");
    }

    #[test]
    fn base64_and_hex_round_trip() {
        for len in 0..70 {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let text = base64_encode(&bytes);
            assert_eq!(base64_decode(&text).unwrap(), bytes, "{len}");
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        for bad in ["Zm9", "Zm=v", "Z===", "Zm9v!A==", "=m9v"] {
            assert!(base64_decode(bad).is_none(), "{bad}");
        }
        assert_eq!(unhex::<2>("0aFf"), Some([0x0a, 0xff]));
        assert_eq!(unhex::<2>("0aF"), None);
        assert_eq!(hex(&[0, 255]), "00ff");
    }
}
