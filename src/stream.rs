use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes, BytesMut};
use sing::{AsyncStream, Socksaddr};
use sing_quic::codec::append_varint;
use sing_quic::h3_lite::H3_FRAME_DATA;
use sing_quic::{H3_ERR_NO_ERROR, wrap_quic_io_error, wrap_quic_read_poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone)]
pub struct CloseHook(Arc<CloseHookInner>);

struct CloseHookInner {
    fired: AtomicBool,
    cb: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send + Sync + 'static>>>,
}

impl CloseHook {
    pub fn new<F: FnOnce() + Send + Sync + 'static>(f: F) -> Self {
        Self(Arc::new(CloseHookInner {
            fired: AtomicBool::new(false),
            cb: parking_lot::Mutex::new(Some(Box::new(f))),
        }))
    }

    pub fn fire(&self) {
        if !self.0.fired.swap(true, Ordering::SeqCst)
            && let Some(cb) = self.0.cb.lock().take()
        {
            cb();
        }
    }
}

impl Drop for CloseHook {
    fn drop(&mut self) {
        if Arc::strong_count(&self.0) == 1 {
            self.fire();
        }
    }
}

/// Adapts an HTTP/2 `(SendStream<Bytes>, RecvStream)` pair into `AsyncRead + AsyncWrite + AsyncStream`.
pub struct H2BiStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    pending_read: Bytes,
    local: Socksaddr,
    remote: Socksaddr,
    close_hook: Option<CloseHook>,
}

impl H2BiStream {
    pub fn new(
        send: h2::SendStream<Bytes>,
        recv: h2::RecvStream,
        local: Socksaddr,
        remote: Socksaddr,
        close_hook: Option<CloseHook>,
    ) -> Self {
        Self {
            send,
            recv,
            pending_read: Bytes::new(),
            local,
            remote,
            close_hook,
        }
    }
}

impl AsyncRead for H2BiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.pending_read.is_empty() {
                let n = buf.remaining().min(self.pending_read.len());
                buf.put_slice(&self.pending_read[..n]);
                self.pending_read.advance(n);
                return Poll::Ready(Ok(()));
            }

            match ready!(self.recv.poll_data(cx)) {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    self.pending_read = chunk;
                }
                Some(Err(e)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )));
                }
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for H2BiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(buf.len());
        match ready!(self.send.poll_capacity(cx)) {
            Some(Ok(cap)) => {
                let to_send = buf.len().min(cap);
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..to_send]), false)
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                Poll::Ready(Ok(to_send))
            }
            Some(Err(e)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))),
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 stream closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        if let Some(ref hook) = self.close_hook {
            hook.fire();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for H2BiStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local.clone())
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.remote.clone())
    }
}

impl Drop for H2BiStream {
    fn drop(&mut self) {
        if let Some(ref hook) = self.close_hook {
            hook.fire();
        }
    }
}

/// Adapts an HTTP/3 `CONNECT` bidirectional QUIC stream (`H3_FRAME_DATA = 0x00` framing)
/// into `AsyncRead + AsyncWrite + AsyncStream`.
pub struct H3BiStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    hdr_buf: [u8; 16],
    hdr_len: usize,
    rem_data: usize,
    rem_skip: usize,
    write_pending: BytesMut,
    orig_write_len: usize,
    local: Socksaddr,
    remote: Socksaddr,
    close_hook: Option<CloseHook>,
}

impl H3BiStream {
    pub fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        local: Socksaddr,
        remote: Socksaddr,
        close_hook: Option<CloseHook>,
    ) -> Self {
        Self {
            send,
            recv,
            hdr_buf: [0u8; 16],
            hdr_len: 0,
            rem_data: 0,
            rem_skip: 0,
            write_pending: BytesMut::new(),
            orig_write_len: 0,
            local,
            remote,
            close_hook,
        }
    }
}

#[inline]
fn decode_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let len = 1usize << (first >> 6);
    if b.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &byte in &b[1..len] {
        val = (val << 8) | u64::from(byte);
    }
    Some((val, len))
}

impl AsyncRead for H3BiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if self.rem_skip > 0 {
                let mut skip = [0u8; 512];
                let want = self.rem_skip.min(skip.len());
                let mut rbuf = ReadBuf::new(&mut skip[..want]);
                ready!(wrap_quic_read_poll(Pin::new(&mut self.recv).poll_read(
                    cx, &mut rbuf
                )))?;
                let got = rbuf.filled().len();
                if got == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated HTTP/3 frame",
                    )));
                }
                self.rem_skip -= got;
                continue;
            }

            if self.rem_data > 0 {
                let mut scratch = [0u8; 8192];
                let want = buf.remaining().min(self.rem_data).min(scratch.len());
                let mut rbuf = ReadBuf::new(&mut scratch[..want]);
                ready!(wrap_quic_read_poll(Pin::new(&mut self.recv).poll_read(
                    cx, &mut rbuf
                )))?;
                let got = rbuf.filled().len();
                if got == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated HTTP/3 DATA frame",
                    )));
                }
                buf.put_slice(&scratch[..got]);
                self.rem_data -= got;
                return Poll::Ready(Ok(()));
            }

            // Read `(frame_type, frame_len)` varint header byte-by-byte until complete.
            loop {
                if let Some((ft, ft_len)) = decode_varint(&self.hdr_buf[..self.hdr_len])
                    && let Some((flen, _)) = decode_varint(&self.hdr_buf[ft_len..self.hdr_len])
                {
                    self.hdr_len = 0;
                    let flen_usize = flen as usize;
                    if flen_usize == 0 {
                        break;
                    }
                    if ft == H3_FRAME_DATA {
                        self.rem_data = flen_usize;
                    } else {
                        self.rem_skip = flen_usize;
                    }
                    break;
                }

                let mut one = [0u8; 1];
                let mut rbuf = ReadBuf::new(&mut one);
                ready!(wrap_quic_read_poll(Pin::new(&mut self.recv).poll_read(
                    cx, &mut rbuf
                )))?;
                if rbuf.filled().is_empty() {
                    if self.hdr_len == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated HTTP/3 frame header",
                    )));
                }
                let idx = self.hdr_len;
                self.hdr_buf[idx] = one[0];
                self.hdr_len = idx + 1;
            }
        }
    }
}

impl AsyncWrite for H3BiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if self.write_pending.is_empty() {
            let mut hdr = Vec::with_capacity(16);
            append_varint(&mut hdr, H3_FRAME_DATA)?;
            append_varint(&mut hdr, buf.len() as u64)?;
            self.write_pending.reserve(hdr.len() + buf.len());
            self.write_pending.extend_from_slice(&hdr);
            self.write_pending.extend_from_slice(buf);
            self.orig_write_len = buf.len();
        }

        while !self.write_pending.is_empty() {
            let pending_copy = self.write_pending.clone();
            let written = ready!(
                AsyncWrite::poll_write(Pin::new(&mut self.send), cx, &pending_copy)
                    .map_err(wrap_quic_io_error)
            )?;
            if written == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "HTTP/3 stream write zero",
                )));
            }
            self.write_pending.advance(written);
        }

        Poll::Ready(Ok(self.orig_write_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx).map_err(wrap_quic_io_error)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let res =
            AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx).map_err(wrap_quic_io_error);
        if res.is_ready()
            && let Some(ref hook) = self.close_hook
        {
            hook.fire();
        }
        res
    }
}

impl AsyncStream for H3BiStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local.clone())
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.remote.clone())
    }
}

impl Drop for H3BiStream {
    fn drop(&mut self) {
        let _ = self.send.finish();
        let _ = self
            .recv
            .stop(quinn::VarInt::from_u64(H3_ERR_NO_ERROR).unwrap());
        if let Some(ref hook) = self.close_hook {
            hook.fire();
        }
    }
}
