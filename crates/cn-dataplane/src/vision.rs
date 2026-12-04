//! VLESS XTLS Vision framing over an authenticated TLS 1.3 proxy connection.

mod probe;
mod tls;

use crate::protocols::VlessStream;
use probe::{Records, ServerTls};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    io::{self, ErrorKind},
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) use tls::{RecordIo, VisionTls};

pub(crate) const FLOW: &str = "xtls-rprx-vision";
const CONTINUE: u8 = 0;
const END: u8 = 1;
const DIRECT: u8 = 2;
const MAX_CONTENT: usize = 4096;
const MAX_PROBE: usize = 64 * 1024;

pub(crate) fn append_addon(header: &mut Vec<u8>) {
    header.push((FLOW.len() + 2) as u8);
    header.extend_from_slice(&[0x0a, FLOW.len() as u8]);
    header.extend_from_slice(FLOW.as_bytes());
}

pub(crate) fn append_initial(header: &mut Vec<u8>, uuid: &[u8; 16]) -> io::Result<()> {
    header.extend_from_slice(uuid);
    append_frame(header, CONTINUE, &[])
}

fn append_frame(frame: &mut Vec<u8>, command: u8, content: &[u8]) -> io::Result<()> {
    let mut seed = [0; 2];
    SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| io::Error::other("could not generate Vision padding"))?;
    let value = u16::from_be_bytes(seed);
    let padding = if content.len() < 900 {
        900 - content.len() as u16 + value % 500
    } else {
        value % 256
    };
    frame.push(command);
    frame.extend_from_slice(&(content.len() as u16).to_be_bytes());
    frame.extend_from_slice(&padding.to_be_bytes());
    frame.extend_from_slice(content);
    frame.resize(frame.len() + usize::from(padding), 0);
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Framed,
    Tls,
    Raw,
}

enum ReadState {
    Uuid {
        bytes: [u8; 16],
        filled: usize,
    },
    Header {
        bytes: [u8; 5],
        filled: usize,
    },
    Body {
        command: u8,
        data: usize,
        padding: usize,
    },
    Tls,
    Raw,
}

impl ReadState {
    fn header() -> Self {
        Self::Header {
            bytes: [0; 5],
            filled: 0,
        }
    }
}

pub(crate) struct VisionStream {
    tls: VlessStream<VisionTls>,
    uuid: [u8; 16],
    allow_raw: bool,
    read: ReadState,
    server_tls: ServerTls,
    mode: Mode,
    client_tls: Records,
    probed: usize,
    pending: Vec<u8>,
    sent: usize,
    switch: Option<Mode>,
}

impl VisionStream {
    pub(crate) fn new(tls: VlessStream<VisionTls>, uuid: [u8; 16], allow_raw: bool) -> Self {
        Self {
            tls,
            uuid,
            allow_raw,
            read: ReadState::Uuid {
                bytes: [0; 16],
                filled: 0,
            },
            server_tls: ServerTls::default(),
            mode: Mode::Framed,
            client_tls: Records::default(),
            probed: 0,
            pending: Vec::new(),
            sent: 0,
            switch: None,
        }
    }

    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.pending.len() {
            let written =
                ready!(Pin::new(&mut self.tls).poll_write(cx, &self.pending[self.sent..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "Vision TLS frame",
                )));
            }
            self.sent += written;
        }
        self.pending.clear();
        self.sent = 0;
        if let Some(next) = self.switch {
            if next == Mode::Raw {
                ready!(Pin::new(&mut self.tls).poll_flush(cx))?;
            }
            self.switch = None;
            self.mode = next;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for VisionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        for _ in 0..32 {
            match &mut this.read {
                ReadState::Uuid { bytes, filled } => {
                    if ready!(poll_prefix(&mut this.tls, cx, bytes, filled))? {
                        if *bytes != this.uuid {
                            return Poll::Ready(Err(invalid("invalid Vision response UUID")));
                        }
                        this.read = ReadState::header();
                    } else {
                        return Poll::Ready(Ok(()));
                    }
                }
                ReadState::Header { bytes, filled } => {
                    if !ready!(poll_prefix(&mut this.tls, cx, bytes, filled))? {
                        return Poll::Ready(Ok(()));
                    }
                    let [command, data_hi, data_lo, pad_hi, pad_lo] = *bytes;
                    if command > DIRECT {
                        return Poll::Ready(Err(invalid("unknown Vision padding command")));
                    }
                    if command == DIRECT && !this.allow_raw {
                        return Poll::Ready(Err(invalid("Vision XUDP requires outer TLS")));
                    }
                    this.read = ReadState::Body {
                        command,
                        data: u16::from_be_bytes([data_hi, data_lo]).into(),
                        padding: u16::from_be_bytes([pad_hi, pad_lo]).into(),
                    };
                }
                ReadState::Body {
                    command,
                    data,
                    padding,
                } => {
                    if *data != 0 {
                        let count = (*data).min(output.remaining());
                        let mut payload = ReadBuf::new(output.initialize_unfilled_to(count));
                        ready!(Pin::new(&mut this.tls).poll_read(cx, &mut payload))?;
                        let bytes = payload.filled();
                        if bytes.is_empty() {
                            return Poll::Ready(Err(unexpected_eof()));
                        }
                        if this.allow_raw {
                            this.server_tls.observe(bytes);
                        }
                        let received = bytes.len();
                        *data -= received;
                        output.advance(received);
                        return Poll::Ready(Ok(()));
                    }
                    if *padding != 0 {
                        let mut scratch = [0; 1024];
                        let count = (*padding).min(scratch.len());
                        let mut discarded = ReadBuf::new(&mut scratch[..count]);
                        ready!(Pin::new(&mut this.tls).poll_read(cx, &mut discarded))?;
                        let count = discarded.filled().len();
                        if count == 0 {
                            return Poll::Ready(Err(unexpected_eof()));
                        }
                        *padding -= count;
                        continue;
                    }
                    this.read = match *command {
                        CONTINUE => ReadState::header(),
                        END => ReadState::Tls,
                        DIRECT if this.server_tls.can_read_raw() => ReadState::Raw,
                        _ => {
                            return Poll::Ready(Err(invalid(
                                "Vision requires inner TLS 1.3 before direct copy",
                            )))
                        }
                    };
                }
                ReadState::Tls => return Pin::new(&mut this.tls).poll_read(cx, output),
                ReadState::Raw => return this.tls.inner_mut().poll_raw_read(cx, output),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

fn poll_prefix<const N: usize>(
    tls: &mut VlessStream<VisionTls>,
    cx: &mut Context<'_>,
    prefix: &mut [u8; N],
    filled: &mut usize,
) -> Poll<io::Result<bool>> {
    while *filled < N {
        let mut buf = ReadBuf::new(&mut prefix[*filled..]);
        ready!(Pin::new(&mut *tls).poll_read(cx, &mut buf))?;
        let count = buf.filled().len();
        if count == 0 {
            return Poll::Ready(if *filled == 0 {
                Ok(false)
            } else {
                Err(unexpected_eof())
            });
        }
        *filled += count;
    }
    Poll::Ready(Ok(true))
}

impl AsyncWrite for VisionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        match this.mode {
            Mode::Raw => return Pin::new(this.tls.inner_mut().raw_writer()).poll_write(cx, input),
            Mode::Tls => return Pin::new(&mut this.tls).poll_write(cx, input),
            Mode::Framed => {}
        }
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let data = &input[..input.len().min(MAX_CONTENT)];
        let (count, command) = if this.allow_raw {
            match this.client_tls.application_end(data) {
                Ok(Some(count)) if this.server_tls.tls13() => (count, DIRECT),
                Ok(Some(count)) => (count, END),
                Err(()) => (data.len(), END),
                Ok(None) if this.probed + data.len() >= MAX_PROBE => (data.len(), END),
                Ok(None) => (data.len(), CONTINUE),
            }
        } else {
            // XUDP carries datagrams, so end padding without dropping outer TLS.
            (data.len(), END)
        };
        append_frame(&mut this.pending, command, &data[..count])?;
        this.probed += count;
        this.switch = match command {
            END => Some(Mode::Tls),
            DIRECT => Some(Mode::Raw),
            _ => None,
        };
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        if this.mode == Mode::Raw {
            Pin::new(this.tls.inner_mut().raw_writer()).poll_flush(cx)
        } else {
            Pin::new(&mut this.tls).poll_flush(cx)
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        if this.mode == Mode::Raw {
            Pin::new(this.tls.inner_mut().raw_writer()).poll_shutdown(cx)
        } else {
            Pin::new(&mut this.tls).poll_shutdown(cx)
        }
    }
}

fn unexpected_eof() -> io::Error {
    io::Error::new(ErrorKind::UnexpectedEof, "truncated Vision padding frame")
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

#[cfg(test)]
pub(crate) mod tests;
