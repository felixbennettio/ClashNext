use super::{
    invalid_record, key, record_length, BoxStream, Framing, RecordReader, ShadowStream, TLS_HEADER,
};
use ring::hmac;
use rustls::{
    client::Resumption, pki_types::ServerName, ClientConfig, ClientConnection, RootCertStore,
};
use std::{io, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone)]
pub(super) struct Legacy {
    config: Arc<ClientConfig>,
    // Only v2 authenticates the first data record. V1 never uses its password.
    key: Option<hmac::Key>,
}

impl Legacy {
    pub(super) fn new(
        version: u8,
        password: &str,
        alpn: &[String],
        roots: &RootCertStore,
    ) -> Result<Self, rustls::Error> {
        let versions: &[_] = if version == 1 {
            // V1 peers switch streams after the TLS 1.2 ChangeCipherSpec and Finished.
            &[&rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        };
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(versions)?
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
        config.resumption = Resumption::disabled();
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        Ok(Self {
            config: Arc::new(config),
            key: (version == 2).then(|| key(password.as_bytes())),
        })
    }

    pub(super) async fn handshake(
        &self,
        mut stream: BoxStream,
        name: ServerName<'static>,
    ) -> io::Result<BoxStream> {
        let mut tls =
            ClientConnection::new(self.config.clone(), name).map_err(|_| invalid_record())?;
        let mut transcript = self.key.as_ref().map(hmac::Context::with_key);
        let mut wire = Vec::new();
        let mut budget = 1 << 20;
        loop {
            while tls.wants_write() {
                wire.clear();
                tls.write_tls(&mut wire)?;
                stream.write_all(&wire).await?;
            }
            stream.flush().await?;
            if !tls.is_handshaking() {
                break;
            }

            // Read exactly one TLS record. The next bytes can already be raw v1 traffic.
            let mut header = [0; TLS_HEADER];
            stream.read_exact(&mut header).await?;
            let length = record_length(&header)?;
            if TLS_HEADER + length > budget {
                return Err(invalid_record());
            }
            budget -= TLS_HEADER + length;
            wire.resize(length, 0);
            stream.read_exact(&mut wire).await?;
            if let Some(mac) = &mut transcript {
                mac.update(&header);
                mac.update(&wire);
            }
            process(&mut tls, &header, &wire).map_err(|_| invalid_record())?;
        }
        let Some(mac) = transcript else {
            return Ok(stream);
        };
        let prefix = mac.sign().as_ref()[..8].try_into().expect("eight byte tag");
        let tls13 = tls.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
        Ok(Box::new(ShadowStream {
            stream,
            read: RecordReader::default(),
            framing: Framing::V2(V2 {
                prefix: Some(prefix),
                ticket_session: tls13.then(|| Box::new(tls)),
            }),
            write_buffer: Vec::new(),
            write_offset: 0,
            failed: false,
        }))
    }
}

// Feed the whole record even if rustls limits an individual read. An encrypted
// application payload or close_notify from the cover server cannot be carrier data.
fn process(tls: &mut ClientConnection, header: &[u8], body: &[u8]) -> Result<(), rustls::Error> {
    for mut part in [header, body] {
        while !part.is_empty() {
            if tls
                .read_tls(&mut part)
                .map_err(|_| rustls::Error::General("record read failed".into()))?
                == 0
            {
                return Err(rustls::Error::General("incomplete record".into()));
            }
            let state = tls.process_new_packets()?;
            if state.peer_has_closed() || state.plaintext_bytes_to_read() != 0 {
                return Err(rustls::Error::General("unexpected cover traffic".into()));
            }
        }
    }
    Ok(())
}

pub(super) struct V2 {
    pub(super) prefix: Option<[u8; 8]>,
    ticket_session: Option<Box<ClientConnection>>,
}

impl V2 {
    // TLS 1.3 session tickets can race the first v2 write. Authenticate them
    // with the completed cover session until the first ordinary v2 frame.
    pub(super) fn discard(&mut self, record: &RecordReader) -> io::Result<bool> {
        if record.body.is_empty() {
            return Ok(true);
        }
        // RFC 8446 caps TLSCiphertext at 2^14 + 256. Larger v2 writes
        // still fit the protocol's 16-bit length, but cannot be tickets.
        if record.body.len() > 16_384 + 256 {
            self.ticket_session = None;
            return Ok(false);
        }
        let Some(tls) = self.ticket_session.as_mut() else {
            return Ok(false);
        };
        match process(tls, &record.header, &record.body) {
            Ok(()) => Ok(true),
            Err(rustls::Error::DecryptError) => {
                self.ticket_session = None;
                Ok(false)
            }
            Err(_) => Err(invalid_record()),
        }
    }
}
