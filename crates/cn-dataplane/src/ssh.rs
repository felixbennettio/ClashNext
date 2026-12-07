//! SSH direct-tcpip outbound with explicitly pinned host keys.

use crate::{
    bootstrap::{connect_happy_eyeballs, SocketProtector},
    map_connect_error,
    outbound::{ConfigError, DialFailure, TargetAddr, TargetHost},
    protocols::{parse_node_endpoint, BoxStream, UpstreamEndpoint},
    telemetry::FailureKind,
    Reply,
};
use async_io::Async;
use base64::{engine::general_purpose::STANDARD, Engine};
use cn_ir::model::{OutboundNode, OutboundSettings};
use ssh2::{BlockDirections, Channel, MethodType, Session};
use std::{
    future::poll_fn,
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

type Socket = Async<TcpStream>;
const MAX_AUTH_INPUT: usize = 64 * 1024;
const MAX_PINS: usize = 16;
const HOST_ALGORITHMS: &str = "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256";
const KEX_ALGORITHMS: &str = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group14-sha256";
const CIPHERS: &str = "aes256-gcm@openssh.com,aes128-gcm@openssh.com";

#[derive(Clone)]
pub(crate) struct SshUpstream {
    endpoint: UpstreamEndpoint,
    config: Arc<Credentials>,
}

struct Credentials {
    username: String,
    auth: Auth,
    host_keys: Vec<Vec<u8>>,
}

enum Auth {
    Password(String),
    PrivateKey {
        pem: String,
        passphrase: Option<String>,
    },
}

impl SshUpstream {
    pub(crate) fn from_node(node: &OutboundNode) -> Result<Self, ConfigError> {
        let field_error =
            |field, message| ConfigError::new(format!("proxies[{}].{field}", node.name), message);
        let OutboundSettings::Ssh {
            username,
            password,
            private_key,
            private_key_passphrase,
            host_keys,
        } = &node.settings
        else {
            return Err(field_error("type", "expected SSH outbound settings"));
        };
        if node.udp || node.tls.is_some() || node.dialer_proxy.is_some() {
            return Err(field_error(
                "type",
                "SSH requires plain TCP to the upstream",
            ));
        }
        let endpoint = parse_node_endpoint(node, "SSH")?;
        if !valid_text(username, 255) || username.trim().is_empty() {
            return Err(field_error("username", "invalid SSH username"));
        }
        let auth = match (password, private_key, private_key_passphrase) {
            (Some(password), None, None) if valid_text(password, MAX_AUTH_INPUT) => {
                Auth::Password(password.clone())
            }
            (None, Some(pem), passphrase)
                if valid_text(pem, MAX_AUTH_INPUT)
                    && pem.starts_with("-----BEGIN ")
                    && passphrase
                        .as_deref()
                        .is_none_or(|p| valid_text(p, MAX_AUTH_INPUT)) =>
            {
                Auth::PrivateKey {
                    pem: pem.clone(),
                    passphrase: passphrase.clone(),
                }
            }
            _ => {
                return Err(field_error(
                    "password",
                    "provide one SSH password or inline private key",
                ))
            }
        };
        let pin_error = || field_error("host-key", "provide valid OpenSSH host public key pins");
        if host_keys.is_empty() || host_keys.len() > MAX_PINS {
            return Err(pin_error());
        }
        let host_keys = host_keys
            .iter()
            .map(|pin| decode_host_pin(pin).ok_or_else(pin_error))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            endpoint,
            config: Arc::new(Credentials {
                username: username.clone(),
                auth,
                host_keys,
            }),
        })
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) async fn connect(
        &self,
        addrs: &[SocketAddr],
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
    ) -> Result<(BoxStream, Option<SocketAddr>), DialFailure> {
        let tcp = connect_happy_eyeballs(addrs, protector)
            .await
            .map_err(|err| {
                let reply = map_connect_error(err);
                DialFailure {
                    reply,
                    kind: FailureKind::from_reply(reply, false),
                }
            })?;
        let local_addr = tcp.local_addr().ok();
        let tcp = tcp.into_std().map_err(|_| DialFailure::general())?;
        let socket = Async::new_nonblocking(tcp).map_err(|_| DialFailure::general())?;
        let mut session = Session::new().map_err(|_| DialFailure::general())?;
        session.set_tcp_stream(
            socket
                .get_ref()
                .try_clone()
                .map_err(|_| DialFailure::general())?,
        );
        session.set_blocking(false);
        for (kind, algorithms) in [
            (MethodType::Kex, KEX_ALGORITHMS),
            (MethodType::HostKey, HOST_ALGORITHMS),
            (MethodType::CryptCs, CIPHERS),
            (MethodType::CryptSc, CIPHERS),
        ] {
            session
                .method_pref(kind, algorithms)
                .map_err(|_| DialFailure::protocol())?;
        }
        let readiness_session = session.clone();
        poll_fn(|cx| {
            drive(cx, &socket, &readiness_session, || {
                session.handshake().map_err(io::Error::from)
            })
        })
        .await
        .map_err(|_| DialFailure::protocol())?;
        if !session
            .host_key()
            .is_some_and(|(key, _)| self.config.host_keys.iter().any(|pin| pin == key))
        {
            return Err(auth_failure());
        }
        poll_fn(|cx| {
            drive(cx, &socket, &session, || {
                match &self.config.auth {
                    Auth::Password(password) => {
                        session.userauth_password(&self.config.username, password)
                    }
                    Auth::PrivateKey { pem, passphrase } => session.userauth_pubkey_memory(
                        &self.config.username,
                        None,
                        pem,
                        passphrase.as_deref(),
                    ),
                }
                .map_err(io::Error::from)
            })
        })
        .await
        .map_err(|_| auth_failure())?;
        if !session.authenticated() {
            return Err(auth_failure());
        }
        let host = match target.host {
            TargetHost::Ip(ip) => ip.to_string(),
            TargetHost::Domain(name) if valid_text(name, 255) => name.to_owned(),
            _ => return Err(DialFailure::protocol()),
        };
        let channel = poll_fn(|cx| {
            drive(cx, &socket, &session, || {
                session
                    .channel_direct_tcpip(&host, target.port, None)
                    .map_err(io::Error::from)
            })
        })
        .await
        .map_err(|_| DialFailure {
            reply: Reply::ConnectionRefused,
            kind: FailureKind::ConnectionRefused,
        })?;
        Ok((
            Box::new(SshStream {
                channel,
                session,
                socket,
                sent_eof: false,
            }),
            local_addr,
        ))
    }
}

fn auth_failure() -> DialFailure {
    DialFailure {
        reply: Reply::NotAllowed,
        kind: FailureKind::AuthenticationFailed,
    }
}

fn valid_text(value: &str, limit: usize) -> bool {
    !value.is_empty() && value.len() <= limit && !value.as_bytes().contains(&0)
}

fn decode_host_pin(pin: &str) -> Option<Vec<u8>> {
    if pin.len() > 16 * 1024 {
        return None;
    }
    let mut fields = pin.split_ascii_whitespace();
    let algorithm = fields.next()?;
    if !matches!(
        algorithm,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
    ) {
        return None;
    }
    let blob = STANDARD.decode(fields.next()?).ok()?;
    let name_len = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
    let end = 4usize.checked_add(name_len)?;
    if blob.get(4..end)? != algorithm.as_bytes() || end >= blob.len() {
        return None;
    }
    Some(blob)
}

fn drive<T>(
    cx: &mut Context<'_>,
    socket: &Socket,
    session: &Session,
    mut operation: impl FnMut() -> io::Result<T>,
) -> Poll<io::Result<T>> {
    for _ in 0..4 {
        let error = match operation() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => error,
            result => return Poll::Ready(result),
        };
        let ready = match session.block_directions() {
            BlockDirections::Inbound => socket.poll_readable(cx),
            BlockDirections::Outbound => socket.poll_writable(cx),
            BlockDirections::Both => match (socket.poll_readable(cx), socket.poll_writable(cx)) {
                (Poll::Ready(Err(error)), _) | (_, Poll::Ready(Err(error))) => {
                    Poll::Ready(Err(error))
                }
                (Poll::Ready(Ok(())), _) | (_, Poll::Ready(Ok(()))) => Poll::Ready(Ok(())),
                _ => Poll::Pending,
            },
            BlockDirections::None => return Poll::Ready(Err(io::Error::other(error))),
        };
        std::task::ready!(ready)?;
    }
    cx.waker().wake_by_ref();
    Poll::Pending
}

struct SshStream {
    channel: Channel,
    session: Session,
    socket: Socket,
    sent_eof: bool,
}

impl AsyncRead for SshStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        let read = std::task::ready!(drive(cx, &this.socket, &this.session, || {
            this.channel.read(buf.initialize_unfilled())
        }))?;
        buf.advance(read);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SshStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.sent_eof {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        drive(cx, &this.socket, &this.session, || this.channel.write(buf))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // libssh2 writes to the SSH channel directly. Its flush API drops received data.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.sent_eof {
            std::task::ready!(drive(cx, &this.socket, &this.session, || {
                this.channel.send_eof().map_err(io::Error::from)
            }))?;
            this.sent_eof = true;
        }
        Poll::Ready(Ok(()))
    }
}
