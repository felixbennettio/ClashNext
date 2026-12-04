//! Bounded parsing of the end-to-end TLS records carried by Vision.

const MAX_TLS_RECORD: usize = 18_432;
const MAX_SERVER_HELLO: usize = 16_384;
const TLS_HANDSHAKE: u8 = 22;
const TLS_APPLICATION: u8 = 23;
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Default)]
pub(super) struct Records {
    header: [u8; 5],
    filled: usize,
    remaining: usize,
}

struct Fragment<'a> {
    kind: u8,
    bytes: &'a [u8],
    last: bool,
}

impl Records {
    fn next<'a>(&mut self, input: &mut &'a [u8]) -> Result<Option<Fragment<'a>>, ()> {
        if self.remaining == 0 {
            let count = (self.header.len() - self.filled).min(input.len());
            self.header[self.filled..self.filled + count].copy_from_slice(&input[..count]);
            self.filled += count;
            *input = &input[count..];
            if self.filled != self.header.len() {
                return Ok(None);
            }
            let [kind, major, minor, hi, lo] = self.header;
            let length = usize::from(u16::from_be_bytes([hi, lo]));
            if !(20..=TLS_APPLICATION).contains(&kind)
                || major != 3
                || !(1..=3).contains(&minor)
                || (kind == TLS_APPLICATION && (minor != 3 || length < 17))
                || length == 0
                || length > MAX_TLS_RECORD
            {
                return Err(());
            }
            self.filled = 0;
            self.remaining = length;
        }
        let count = self.remaining.min(input.len());
        if count == 0 {
            return Ok(None);
        }
        let bytes = &input[..count];
        *input = &input[count..];
        self.remaining -= count;
        Ok(Some(Fragment {
            kind: self.header[0],
            bytes,
            last: self.remaining == 0,
        }))
    }

    /// Stop at the first complete TLS application record and report its end.
    pub(super) fn application_end(&mut self, mut input: &[u8]) -> Result<Option<usize>, ()> {
        let length = input.len();
        while let Some(fragment) = self.next(&mut input)? {
            if fragment.kind == TLS_APPLICATION && fragment.last {
                return Ok(Some(length - input.len()));
            }
        }
        Ok(None)
    }
}

#[derive(Default)]
pub(super) struct ServerTls {
    records: Records,
    hello: Vec<u8>,
    enabled: Option<bool>,
    retried: bool,
    application_seen: bool,
}

impl ServerTls {
    pub(super) fn tls13(&self) -> bool {
        self.enabled == Some(true)
    }

    pub(super) fn can_read_raw(&self) -> bool {
        self.tls13()
            && self.application_seen
            && self.records.filled == 0
            && self.records.remaining == 0
    }

    pub(super) fn observe(&mut self, mut input: &[u8]) {
        while self.enabled != Some(false) {
            let fragment = match self.records.next(&mut input) {
                Ok(Some(fragment)) => fragment,
                Ok(None) => return,
                Err(()) => {
                    self.enabled = Some(false);
                    return;
                }
            };
            if self.tls13() {
                self.application_seen = fragment.kind == TLS_APPLICATION && fragment.last;
                continue;
            }
            if self.retried && self.hello.is_empty() && fragment.kind == 20 {
                continue;
            }
            if fragment.kind != TLS_HANDSHAKE {
                self.enabled = Some(false);
                return;
            }
            match self.push_hello(fragment.bytes) {
                Some(Hello::Retry) if !self.retried => {
                    self.retried = true;
                    self.hello.clear();
                }
                Some(Hello::Tls13) => {
                    self.enabled = Some(true);
                    self.hello = Vec::new();
                }
                Some(_) => {
                    self.enabled = Some(false);
                    self.hello = Vec::new();
                }
                None => {}
            }
        }
    }

    fn push_hello(&mut self, mut bytes: &[u8]) -> Option<Hello> {
        if self.hello.len() < 4 {
            let count = (4 - self.hello.len()).min(bytes.len());
            self.hello.extend_from_slice(&bytes[..count]);
            bytes = &bytes[count..];
        }
        let &[kind, length_hi, length_mid, length_lo, ..] = self.hello.as_slice() else {
            return None;
        };
        let length = u32::from_be_bytes([0, length_hi, length_mid, length_lo]) as usize;
        if kind != 2 || !(38..=MAX_SERVER_HELLO).contains(&length) {
            return Some(Hello::Other);
        }
        let remaining = 4 + length - self.hello.len();
        self.hello
            .extend_from_slice(&bytes[..remaining.min(bytes.len())]);
        if self.hello.len() == 4 + length {
            Some(parse_server_hello(&self.hello[4..]).unwrap_or(Hello::Other))
        } else {
            None
        }
    }
}

#[derive(PartialEq, Eq)]
enum Hello {
    Tls13,
    Retry,
    Other,
}

fn parse_server_hello(message: &[u8]) -> Option<Hello> {
    if message.get(..2)? != [3, 3] {
        return None;
    }
    let session_id_len = usize::from(*message.get(34)?);
    if session_id_len > 32 {
        return None;
    }
    let mut fields = message.get(35 + session_id_len..)?;
    let cipher = read_u16(&mut fields)?;
    if !(0x1301..=0x1304).contains(&cipher) || take(&mut fields, 1)? != [0] {
        return None;
    }
    let extension_len = usize::from(read_u16(&mut fields)?);
    if extension_len != fields.len() {
        return None;
    }
    let mut tls13 = false;
    while !fields.is_empty() {
        let kind = read_u16(&mut fields)?;
        let length = usize::from(read_u16(&mut fields)?);
        let value = take(&mut fields, length)?;
        if kind == 43 {
            if tls13 || value != [3, 4] {
                return None;
            }
            tls13 = true;
        }
    }
    if !tls13 {
        return None;
    }
    if message.get(2..34)? == HELLO_RETRY_RANDOM {
        Some(Hello::Retry)
    } else {
        Some(Hello::Tls13)
    }
}

fn take<'a>(data: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let bytes = data.get(..length)?;
    *data = &data[length..];
    Some(bytes)
}

fn read_u16(data: &mut &[u8]) -> Option<u16> {
    let bytes = take(data, 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}
