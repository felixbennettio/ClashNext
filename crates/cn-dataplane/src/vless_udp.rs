//! Fixed-destination UDP and XUDP over a VLESS stream.

use crate::{outbound::DialFailure, protocols::BoxStream};
use std::{io, mem};
use tokio::{
    io::{self as tokio_io, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
};

#[cfg(test)]
mod tests;

const MAX_METADATA: usize = 264;
const UDP_NETWORK: u8 = 2;
const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const KEEP_ALIVE: u8 = 4;
const DATA: u8 = 1;

pub(crate) struct VlessUdp {
    reader: Mutex<PacketReader>,
    writer: Mutex<PacketWriter>,
}

impl VlessUdp {
    pub(crate) fn new(stream: BoxStream, xudp_target: Option<Vec<u8>>) -> Self {
        let (reader, writer) = tokio_io::split(stream);
        Self {
            reader: Mutex::new(PacketReader {
                stream: reader,
                phase: Phase::initial(xudp_target.is_some()),
                filled: 0,
                target: xudp_target.clone(),
                failed: false,
            }),
            writer: Mutex::new(PacketWriter {
                stream: writer,
                target: xudp_target,
                started: false,
                usable: true,
            }),
        }
    }

    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        let length = u16::try_from(payload.len()).map_err(|_| DialFailure::protocol())?;
        let mut tx = self.writer.lock().await;
        if !tx.usable {
            return Err(DialFailure::general());
        }
        let mut frame = Vec::with_capacity(4 + MAX_METADATA + payload.len());
        if let Some(target) = &tx.target {
            let status = if tx.started { KEEP } else { NEW };
            frame.extend_from_slice(&((5 + target.len()) as u16).to_be_bytes());
            frame.extend_from_slice(&[0, 0, status, DATA, UDP_NETWORK]);
            frame.extend_from_slice(target);
        }
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(payload);
        // A cancelled write can leave a partial frame on the wire.
        tx.usable = false;
        tx.stream
            .write_all(&frame)
            .await
            .map_err(|_| DialFailure::general())?;
        tx.stream
            .flush()
            .await
            .map_err(|_| DialFailure::general())?;
        tx.started = true;
        tx.usable = true;
        Ok(())
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, DialFailure> {
        let mut rx = self.reader.lock().await;
        if rx.failed {
            return Err(DialFailure::general());
        }
        match rx.read_packet().await {
            Ok(data) => Ok(data),
            Err(error) => {
                rx.failed = true;
                if error.kind() == io::ErrorKind::InvalidData {
                    Err(DialFailure::protocol())
                } else {
                    Err(DialFailure::general())
                }
            }
        }
    }
}

struct PacketWriter {
    stream: WriteHalf<BoxStream>,
    target: Option<Vec<u8>>,
    started: bool,
    usable: bool,
}

struct PacketReader {
    stream: ReadHalf<BoxStream>,
    phase: Phase,
    filled: usize,
    target: Option<Vec<u8>>,
    failed: bool,
}

enum Phase {
    MetadataLength([u8; 2]),
    Metadata(Vec<u8>),
    PayloadLength([u8; 2], bool),
    Payload(Vec<u8>, bool),
}

impl Phase {
    fn initial(xudp: bool) -> Self {
        if xudp {
            Self::MetadataLength([0; 2])
        } else {
            Self::PayloadLength([0; 2], true)
        }
    }
}

impl PacketReader {
    async fn read_packet(&mut self) -> io::Result<Vec<u8>> {
        let xudp = self.target.is_some();
        let mut steps = 0;
        loop {
            let bytes: &mut [u8] = match &mut self.phase {
                Phase::MetadataLength(bytes) | Phase::PayloadLength(bytes, _) => bytes,
                Phase::Metadata(bytes) | Phase::Payload(bytes, _) => bytes,
            };
            while self.filled < bytes.len() {
                let count = self.stream.read(&mut bytes[self.filled..]).await?;
                if count == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                self.filled += count;
            }
            self.filled = 0;
            self.phase = match mem::replace(&mut self.phase, Phase::initial(xudp)) {
                Phase::MetadataLength(bytes) => {
                    let length = usize::from(u16::from_be_bytes(bytes));
                    if !(4..=MAX_METADATA).contains(&length) {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    Phase::Metadata(vec![0; length])
                }
                Phase::Metadata(metadata) => {
                    let target = self
                        .target
                        .as_deref()
                        .expect("XUDP metadata requires a target");
                    match reply_metadata(&metadata, target)? {
                        Some(deliver) => Phase::PayloadLength([0; 2], deliver),
                        None => Phase::initial(xudp),
                    }
                }
                Phase::PayloadLength(bytes, deliver) => {
                    Phase::Payload(vec![0; usize::from(u16::from_be_bytes(bytes))], deliver)
                }
                Phase::Payload(payload, true) => return Ok(payload),
                Phase::Payload(_, false) => Phase::initial(xudp),
            };
            steps += 1;
            if steps == 32 {
                tokio::task::yield_now().await;
                steps = 0;
            }
        }
    }
}

fn reply_metadata(metadata: &[u8], target: &[u8]) -> io::Result<Option<bool>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let [0, 0, status, options, address @ ..] = metadata else {
        return Err(invalid());
    };
    if *status == END {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    if *options & !DATA != 0 {
        return Err(invalid());
    }
    match *status {
        KEEP if address.is_empty() || address.split_first() == Some((&UDP_NETWORK, target)) => {
            Ok((*options == DATA).then_some(true))
        }
        KEEP_ALIVE if address.is_empty() => Ok((*options == DATA).then_some(false)),
        _ => Err(invalid()),
    }
}
