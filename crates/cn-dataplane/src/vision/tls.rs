use crate::protocols::BoxStream;
use std::{
    io::{self, Read},
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Let rustls read through the current record, but not into the next one.
/// A Vision frame can end outer TLS in one direction while leaving the
/// reverse direction on the same TLS connection.
pub(crate) struct RecordIo {
    inner: BoxStream,
    header: [u8; 5],
    header_len: usize,
    remaining: usize,
}

impl RecordIo {
    pub(crate) fn new(inner: BoxStream) -> Self {
        Self {
            inner,
            header: [0; 5],
            header_len: 0,
            remaining: 0,
        }
    }

    #[cfg(test)]
    pub(super) fn raw_mut(&mut self) -> &mut BoxStream {
        &mut self.inner
    }

    fn poll_raw_read(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
        mut decrypted: impl Read,
    ) -> Poll<io::Result<()>> {
        match decrypted.read(output.initialize_unfilled()) {
            Ok(count) if count != 0 => {
                output.advance(count);
                return Poll::Ready(Ok(()));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Poll::Ready(Err(error)),
        }
        if self.header_len != 0 || self.remaining != 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Vision changed modes inside an outer TLS record",
            )));
        }
        Pin::new(&mut self.inner).poll_read(cx, output)
    }
}

impl AsyncRead for RecordIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        if this.remaining == 0 {
            let start = this.header_len;
            let end = (start + output.remaining()).min(this.header.len());
            let mut header = ReadBuf::new(&mut this.header[start..end]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut header))?;
            let received = header.filled();
            output.put_slice(received);
            this.header_len += received.len();
            if this.header_len == this.header.len() {
                this.remaining = u16::from_be_bytes([this.header[3], this.header[4]]).into();
                this.header_len = 0;
            }
        } else {
            let limit = this.remaining.min(output.remaining());
            let mut record = ReadBuf::new(output.initialize_unfilled_to(limit));
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut record))?;
            let received = record.filled().len();
            output.advance(received);
            this.remaining -= received;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RecordIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) enum VisionTls {
    Standard(tokio_rustls::client::TlsStream<RecordIo>),
    Reality(tokio_rustls_reality::client::TlsStream<RecordIo>),
}

impl VisionTls {
    pub(super) fn raw_writer(&mut self) -> &mut BoxStream {
        match self {
            Self::Standard(stream) => &mut stream.get_mut().0.inner,
            Self::Reality(stream) => &mut stream.get_mut().0.inner,
        }
    }

    pub(super) fn poll_raw_read(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self {
            Self::Standard(stream) => {
                let (io, conn) = stream.get_mut();
                io.poll_raw_read(cx, output, conn.reader())
            }
            Self::Reality(stream) => {
                let (io, conn) = stream.get_mut();
                io.poll_raw_read(cx, output, conn.reader())
            }
        }
    }
}

impl AsyncRead for VisionTls {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Standard(stream) => Pin::new(stream).poll_read(cx, output),
            Self::Reality(stream) => Pin::new(stream).poll_read(cx, output),
        }
    }
}

impl AsyncWrite for VisionTls {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Standard(stream) => Pin::new(stream).poll_write(cx, input),
            Self::Reality(stream) => Pin::new(stream).poll_write(cx, input),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Standard(stream) => Pin::new(stream).poll_flush(cx),
            Self::Reality(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Standard(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Reality(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}
