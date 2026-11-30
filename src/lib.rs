#![forbid(unsafe_code)]

use sing::{AsyncStream, Socksaddr};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const RECORD_HEADER_LEN: usize = 5;
pub const MAX_PLAINTEXT_LEN: usize = 1 << 14;
const HANDSHAKE_HELLO: u8 = 0x01;
const RECORD_HANDSHAKE: u8 = 0x16;
const EXT_SERVER_NAME: u16 = 0x0000;

/// Historical default keeping the 4-byte handshake header + 1 byte in the first TLS record.
pub const DEFAULT_OFFSET: usize = 5;

/// August 2026 observed safe first-record sizes.
pub const MEASURED_SAFE_SIZES: [usize; 4] = [1, 2, 4, 5];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MirageError {
    #[error("mirage: not a splittable ClientHello")]
    NotClientHello,
    #[error("mirage: offset must be from 0 to 16383")]
    InvalidOffset,
    #[error("mirage: layout must be \"separate\" or \"single\"")]
    InvalidLayout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MirageLayout {
    #[default]
    Separate,
    Single,
}

impl MirageLayout {
    pub fn parse(raw: &str) -> Result<Self, MirageError> {
        match raw.trim() {
            "" | "separate" => Ok(Self::Separate),
            "single" => Ok(Self::Single),
            _ => Err(MirageError::InvalidLayout),
        }
    }
}

/// Splits one complete TLS ClientHello record and returns the two records concatenated.
pub fn split(record: &[u8], offset: usize) -> Result<Vec<u8>, MirageError> {
    let (mut first, second) = split_records(record, offset)?;
    first.extend_from_slice(&second);
    Ok(first)
}

/// Validates and splits one complete TLS ClientHello record into two TLS records, ensuring the
/// split happens strictly before the `server_name` hostname so the SNI stays intact in the second record.
pub fn split_records(record: &[u8], mut offset: usize) -> Result<(Vec<u8>, Vec<u8>), MirageError> {
    if offset == 0 {
        offset = DEFAULT_OFFSET;
    }
    if record.len() <= RECORD_HEADER_LEN
        || record[0] != RECORD_HANDSHAKE
        || record[1] != 3
        || record[2] > 3
    {
        return Err(MirageError::NotClientHello);
    }
    let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
    if length > MAX_PLAINTEXT_LEN || length != record.len() - RECORD_HEADER_LEN {
        return Err(MirageError::NotClientHello);
    }
    let handshake = &record[RECORD_HEADER_LEN..];
    let sni = index_sni(handshake).ok_or(MirageError::NotClientHello)?;
    if offset >= sni {
        offset = sni / 2;
    }
    if offset == 0 || offset >= handshake.len() {
        return Err(MirageError::NotClientHello);
    }
    let first = build_record(&record[..3], &handshake[..offset]);
    let second = build_record(&record[..3], &handshake[offset..]);
    Ok((first, second))
}

fn build_record(header_prefix: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RECORD_HEADER_LEN + payload.len());
    out.extend_from_slice(header_prefix);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Returns the byte offset of the `host_name` SNI inside one complete TLS ClientHello handshake
/// message, or `None` if any enclosing length or extension is malformed or lacks a single `host_name`.
pub fn index_sni(hs: &[u8]) -> Option<usize> {
    if hs.len() < 4 || hs[0] != HANDSHAKE_HELLO {
        return None;
    }
    let hs_body_len = (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
    if hs_body_len != hs.len() - 4 {
        return None;
    }
    let mut r = SliceReader::new(hs, 4);
    if !r.skip(2 + 32) {
        return None;
    }
    let session = r.vector(1)?;
    if session.len() > 32 {
        return None;
    }
    let ciphers = r.vector(2)?;
    if ciphers.is_empty() || !ciphers.len().is_multiple_of(2) {
        return None;
    }
    let compression = r.vector(1)?;
    if compression.is_empty() {
        return None;
    }
    let extensions = r.vector(2)?;
    if r.remaining() != 0 {
        return None;
    }
    let base = r.pos - extensions.len();
    let mut ext = SliceReader::new(extensions, 0);
    let mut name_at: Option<usize> = None;

    while ext.remaining() > 0 {
        let kind = ext.read_u16()?;
        let body = ext.vector(2)?;
        if kind != EXT_SERVER_NAME {
            continue;
        }
        if name_at.is_some() {
            return None; // duplicate server_name extension
        }
        let mut sni = SliceReader::new(body, 0);
        let names = sni.vector(2)?;
        if names.is_empty() || sni.remaining() != 0 {
            return None;
        }
        let mut list = SliceReader::new(names, 0);
        while list.remaining() > 0 {
            let name_type = list.read_u8()?;
            if name_type != 0 || name_at.is_some() {
                return None; // only host_name (0) is supported, at most once
            }
            let name = list.vector(2)?;
            if name.is_empty() {
                return None;
            }
            name_at = Some(base + ext.pos - body.len() + 2 + list.pos - name.len());
        }
    }
    name_at
}

struct SliceReader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(b: &'a [u8], pos: usize) -> Self {
        Self { b, pos }
    }

    fn remaining(&self) -> usize {
        self.b.len().saturating_sub(self.pos)
    }

    fn skip(&mut self, n: usize) -> bool {
        if self.remaining() < n {
            return false;
        }
        self.pos += n;
        true
    }

    fn read_u8(&mut self) -> Option<u8> {
        if self.remaining() < 1 {
            return None;
        }
        let v = self.b[self.pos];
        self.pos += 1;
        Some(v)
    }

    fn read_u16(&mut self) -> Option<u16> {
        if self.remaining() < 2 {
            return None;
        }
        let v = u16::from_be_bytes([self.b[self.pos], self.b[self.pos + 1]]);
        self.pos += 2;
        Some(v)
    }

    fn vector(&mut self, width: usize) -> Option<&'a [u8]> {
        let n = match width {
            1 => usize::from(self.read_u8()?),
            2 => usize::from(self.read_u16()?),
            _ => return None,
        };
        let start = self.pos;
        if !self.skip(n) {
            return None;
        }
        Some(&self.b[start..self.pos])
    }
}

enum FirstWriteState {
    AwaitingFirstNonEmpty,
    InFlight {
        chunks: Vec<Vec<u8>>,
        chunk_idx: usize,
        chunk_pos: usize,
        caller_len: usize,
        first_payload_len: usize,
    },
    Passthrough,
    TerminalFailed(io::ErrorKind, String),
}

/// Tokio async stream wrapper implementing Mirage ClientHello record splitting (`Separate` or `Single`).
pub struct MirageStream<S> {
    inner: S,
    offset: usize,
    layout: MirageLayout,
    state: FirstWriteState,
    replaceable: AtomicBool,
    applied_size: AtomicUsize,
}

impl<S> MirageStream<S> {
    pub fn new(inner: S, offset: usize) -> Self {
        Self::with_layout(inner, offset, MirageLayout::Separate)
    }

    pub fn with_layout(inner: S, offset: usize, layout: MirageLayout) -> Self {
        let effective_offset = if offset == 0 { DEFAULT_OFFSET } else { offset };
        Self {
            inner,
            offset: effective_offset,
            layout,
            state: FirstWriteState::AwaitingFirstNonEmpty,
            replaceable: AtomicBool::new(false),
            applied_size: AtomicUsize::new(0),
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn reader_replaceable(&self) -> bool {
        true
    }

    pub fn writer_replaceable(&self) -> bool {
        self.replaceable.load(Ordering::Acquire)
    }

    pub fn fragmentation(&self) -> (usize, bool) {
        let sz = self.applied_size.load(Ordering::Acquire);
        (sz, sz != 0)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MirageStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MirageStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let this = &mut *self;
        if matches!(this.state, FirstWriteState::AwaitingFirstNonEmpty) {
            let end = if buf.len() >= RECORD_HEADER_LEN {
                RECORD_HEADER_LEN + usize::from(u16::from_be_bytes([buf[3], buf[4]]))
            } else {
                0
            };

            if end > RECORD_HEADER_LEN
                && end <= buf.len()
                && let Ok((first, second)) = split_records(&buf[..end], this.offset)
            {
                let first_payload_len = first.len() - RECORD_HEADER_LEN;
                let chunks = match this.layout {
                    MirageLayout::Separate => {
                        let mut v = vec![first, second];
                        if end < buf.len() {
                            v.push(buf[end..].to_vec());
                        }
                        v
                    }
                    MirageLayout::Single => {
                        let mut combined =
                            Vec::with_capacity(first.len() + second.len() + (buf.len() - end));
                        combined.extend_from_slice(&first);
                        combined.extend_from_slice(&second);
                        if end < buf.len() {
                            combined.extend_from_slice(&buf[end..]);
                        }
                        vec![combined]
                    }
                };
                this.state = FirstWriteState::InFlight {
                    chunks,
                    chunk_idx: 0,
                    chunk_pos: 0,
                    caller_len: buf.len(),
                    first_payload_len,
                };
            } else {
                this.state = FirstWriteState::Passthrough;
                this.replaceable.store(true, Ordering::Release);
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
        }

        match &mut this.state {
            FirstWriteState::Passthrough => Pin::new(&mut this.inner).poll_write(cx, buf),
            FirstWriteState::TerminalFailed(kind, msg) => {
                Poll::Ready(Err(io::Error::new(*kind, msg.clone())))
            }
            FirstWriteState::InFlight {
                chunks,
                chunk_idx,
                chunk_pos,
                caller_len,
                first_payload_len,
            } => {
                while *chunk_idx < chunks.len() {
                    let cur = &chunks[*chunk_idx][*chunk_pos..];
                    match Pin::new(&mut this.inner).poll_write(cx, cur) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(0)) => {
                            let err_msg = "mirage: write zero on split ClientHello".to_string();
                            this.state = FirstWriteState::TerminalFailed(
                                io::ErrorKind::WriteZero,
                                err_msg.clone(),
                            );
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                err_msg,
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            *chunk_pos += n;
                            if *chunk_pos == chunks[*chunk_idx].len() {
                                *chunk_idx += 1;
                                *chunk_pos = 0;
                            }
                        }
                        Poll::Ready(Err(err)) => {
                            let kind = err.kind();
                            let msg = err.to_string();
                            this.state = FirstWriteState::TerminalFailed(kind, msg);
                            return Poll::Ready(Err(err));
                        }
                    }
                }
                let reported = *caller_len;
                let frag_sz = *first_payload_len;
                this.applied_size.store(frag_sz, Ordering::Release);
                this.replaceable.store(true, Ordering::Release);
                this.state = FirstWriteState::Passthrough;
                Poll::Ready(Ok(reported))
            }
            FirstWriteState::AwaitingFirstNonEmpty => unreachable!(),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncStream> AsyncStream for MirageStream<S> {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot_free_capture::CaptureStream;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    mod parking_lot_free_capture {
        use std::io;
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        #[derive(Default)]
        pub struct CaptureStream {
            pub writes: Vec<Vec<u8>>,
            pub fail_on_call: Option<(usize, io::ErrorKind)>,
            pub calls: usize,
        }

        impl AsyncRead for CaptureStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for CaptureStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.calls += 1;
                if let Some((fail_call, kind)) = self.fail_on_call
                    && self.calls == fail_call
                {
                    return Poll::Ready(Err(io::Error::new(kind, "injected write failure")));
                }
                self.writes.push(buf.to_vec());
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
    }

    fn build_client_hello(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let mut ext = Vec::new();
        ext.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
        ext.extend_from_slice(&((name.len() + 5) as u16).to_be_bytes());
        ext.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(name);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x41u8; 32]);
        body.push(0x00);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![
            HANDSHAKE_HELLO,
            (body.len() >> 16) as u8,
            (body.len() >> 8) as u8,
            body.len() as u8,
        ];
        hs.extend_from_slice(&body);

        let mut rec = vec![RECORD_HANDSHAKE, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn padded_hello(size: usize) -> Vec<u8> {
        let mut hello = build_client_hello("example.com");
        let padding = size - (hello.len() - 5) - 4;
        hello.extend_from_slice(&[0, 21, (padding >> 8) as u8, padding as u8]);
        hello.resize(hello.len() + padding, 0);
        let ext_len = (hello.len() - 52) as u16;
        hello[50..52].copy_from_slice(&ext_len.to_be_bytes());
        let hs_len = hello.len() - 9;
        hello[6] = (hs_len >> 16) as u8;
        hello[7] = (hs_len >> 8) as u8;
        hello[8] = hs_len as u8;
        let rec_len = (hello.len() - 5) as u16;
        hello[3..5].copy_from_slice(&rec_len.to_be_bytes());
        hello
    }

    #[tokio::test]
    async fn test_shape_separate_and_single_layouts() {
        let hello = build_client_hello("www.example.com");

        // 1. Separate layout: 2 separate writes
        let mut conn = MirageStream::new(CaptureStream::default(), 0);
        conn.write_all(&hello).await.unwrap();
        assert_eq!(conn.fragmentation(), (DEFAULT_OFFSET, true));
        assert!(conn.writer_replaceable());
        let cap = conn.into_inner();
        assert_eq!(cap.writes.len(), 2);
        assert_eq!(cap.writes[0].len(), RECORD_HEADER_LEN + DEFAULT_OFFSET);
        assert!(!String::from_utf8_lossy(&cap.writes[0]).contains("www.example.com"));
        assert!(String::from_utf8_lossy(&cap.writes[1]).contains("www.example.com"));

        let mut reassembled = cap.writes[0][5..].to_vec();
        reassembled.extend_from_slice(&cap.writes[1][5..]);
        assert_eq!(reassembled, &hello[5..]);

        // 2. Single layout (`hiddify/finalmask/h_mirage.go` `single`): 1 combined write
        let mut single_conn =
            MirageStream::with_layout(CaptureStream::default(), 0, MirageLayout::Single);
        single_conn.write_all(&hello).await.unwrap();
        let single_cap = single_conn.into_inner();
        assert_eq!(single_cap.writes.len(), 1);
        assert_eq!(single_cap.writes[0], split(&hello, 0).unwrap());
    }

    #[tokio::test]
    async fn test_coalesced_record_empty_write_and_terminal_failure() {
        let hello = build_client_hello("www.example.com");
        let tail = [0x14u8, 0x03, 0x03, 0x00, 0x01, 0x01];
        let mut with_tail = hello.clone();
        with_tail.extend_from_slice(&tail);

        let mut conn = MirageStream::new(CaptureStream::default(), 0);
        // Empty write must NOT disable fragmentation
        assert_eq!(conn.write(&[]).await.unwrap(), 0);
        conn.write_all(&with_tail).await.unwrap();
        let cap = conn.into_inner();
        assert_eq!(cap.writes.len(), 3);
        assert_eq!(cap.writes[2], tail);

        // Terminal failure on 2nd record write prevents retries and keeps replaceable == false
        let failing = CaptureStream {
            writes: Vec::new(),
            fail_on_call: Some((2, io::ErrorKind::BrokenPipe)),
            calls: 0,
        };
        let mut fail_conn = MirageStream::new(failing, 0);
        let err = fail_conn.write(&hello).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert!(!fail_conn.writer_replaceable());
        let calls_after = fail_conn.get_ref().calls;
        let retry_err = fail_conn.write(b"retry").await.unwrap_err();
        assert_eq!(retry_err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(fail_conn.get_ref().calls, calls_after);
    }

    #[test]
    fn test_index_sni_truncations_and_malformed_lengths() {
        let hello = build_client_hello("host.example");
        let hs = &hello[5..];
        let at = index_sni(hs).expect("SNI offset");
        assert_eq!(&hs[at..at + "host.example".len()], b"host.example");

        for i in 0..hs.len() {
            assert!(index_sni(&hs[..i]).is_none());
        }

        for size in [4096usize, MAX_PLAINTEXT_LEN] {
            let big = padded_hello(size);
            let (f, s) = split_records(&big, 0).unwrap();
            let mut joined = f[5..].to_vec();
            joined.extend_from_slice(&s[5..]);
            assert_eq!(joined, &big[5..]);
        }
        let oversized = padded_hello(MAX_PLAINTEXT_LEN + 1);
        assert_eq!(split_records(&oversized, 0), Err(MirageError::NotClientHello));
    }

    #[tokio::test]
    async fn test_real_tls12_and_tls13_loopback_handshake() {
        let cert_key = rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert_key.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            cert_key.key_pair.serialize_der(),
        ));

        for proto in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let server_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[proto])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
                .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert_der.clone()).unwrap();
            let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[proto])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let srv = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut buf = [0u8; 4];
                tls.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping");
                tls.write_all(b"pong").await.unwrap();
            });

            let raw_tcp = TcpStream::connect(addr).await.unwrap();
            let mirage_tcp = MirageStream::new(raw_tcp, 0);
            let mut tls_client = connector
                .connect(ServerName::try_from("example.com").unwrap(), mirage_tcp)
                .await
                .unwrap();
            assert_eq!(tls_client.get_ref().0.fragmentation(), (DEFAULT_OFFSET, true));
            tls_client.write_all(b"ping").await.unwrap();
            let mut reply = [0u8; 4];
            tls_client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
            srv.await.unwrap();
        }
    }
}
