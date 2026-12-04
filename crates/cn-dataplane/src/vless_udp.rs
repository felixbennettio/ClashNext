//! Fixed-destination UDP, XUDP and packetaddr over a VLESS stream.

use crate::{
    outbound::{DialFailure, TargetAddr, TargetHost},
    protocols::BoxStream,
};
use std::{io, mem, net::IpAddr};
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

#[derive(Clone)]
pub(crate) enum Framing {
    Fixed,
    Xudp(Vec<u8>),
    PacketAddr(Vec<u8>),
}

pub(crate) fn packet_addr_prefix(target: TargetAddr<'_>) -> Result<Vec<u8>, DialFailure> {
    let mut prefix = Vec::with_capacity(19);
    match target.host {
        TargetHost::Ip(IpAddr::V4(ip)) => {
            prefix.push(1);
            prefix.extend_from_slice(&ip.octets());
        }
        TargetHost::Ip(IpAddr::V6(ip)) => {
            prefix.push(2);
            prefix.extend_from_slice(&ip.octets());
        }
        TargetHost::Domain(_) => return Err(DialFailure::protocol()),
    }
    if target.port == 0 {
        return Err(DialFailure::protocol());
    }
    prefix.extend_from_slice(&target.port.to_be_bytes());
    Ok(prefix)
}

pub(crate) struct VlessUdp {
    reader: Mutex<PacketReader>,
    writer: Mutex<PacketWriter>,
}

impl VlessUdp {
    pub(crate) fn new(stream: BoxStream, framing: Framing) -> Self {
        let (reader, writer) = tokio_io::split(stream);
        Self {
            reader: Mutex::new(PacketReader {
                stream: reader,
                phase: Phase::initial(matches!(framing, Framing::Xudp(_))),
                filled: 0,
                framing: framing.clone(),
                failed: false,
            }),
            writer: Mutex::new(PacketWriter {
                stream: writer,
                framing,
                started: false,
                usable: true,
            }),
        }
    }

    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        let mut tx = self.writer.lock().await;
        if !tx.usable {
            return Err(DialFailure::general());
        }
        let prefix = match &tx.framing {
            Framing::PacketAddr(address) => address.as_slice(),
            _ => &[],
        };
        let length =
            u16::try_from(prefix.len() + payload.len()).map_err(|_| DialFailure::protocol())?;
        let mut frame = Vec::with_capacity(4 + MAX_METADATA + usize::from(length));
        if let Framing::Xudp(target) = &tx.framing {
            let status = if tx.started { KEEP } else { NEW };
            frame.extend_from_slice(&((5 + target.len()) as u16).to_be_bytes());
            frame.extend_from_slice(&[0, 0, status, DATA, UDP_NETWORK]);
            frame.extend_from_slice(target);
        }
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(prefix);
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
    framing: Framing,
    started: bool,
    usable: bool,
}

struct PacketReader {
    stream: ReadHalf<BoxStream>,
    phase: Phase,
    filled: usize,
    framing: Framing,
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
        let xudp = matches!(self.framing, Framing::Xudp(_));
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
                    let Framing::Xudp(target) = &self.framing else {
                        unreachable!("XUDP metadata requires a target");
                    };
                    match reply_metadata(&metadata, target)? {
                        Some(deliver) => Phase::PayloadLength([0; 2], deliver),
                        None => Phase::initial(xudp),
                    }
                }
                Phase::PayloadLength(bytes, deliver) => {
                    Phase::Payload(vec![0; usize::from(u16::from_be_bytes(bytes))], deliver)
                }
                Phase::Payload(mut payload, true) => {
                    if let Framing::PacketAddr(prefix) = &self.framing {
                        if !payload.starts_with(prefix) {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                        drop(payload.drain(..prefix.len()));
                    }
                    return Ok(payload);
                }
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
