//! Byte streams over HTTP/2 DATA, with optional GunService Hunk framing.

#[cfg(test)]
pub(crate) mod tests;

use crate::{
    naive::{self, MAX_RECORD_OVERHEAD},
    outbound::{ConfigError, DialFailure},
    protocols::BoxStream,
};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{header, uri::Authority, HeaderMap, Request, StatusCode, Uri};
use prost::Message;
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::JoinHandle,
};

const GRPC_HEADER: usize = 5;
const MAX_MESSAGE: usize = 256 * 1024;
const WRITE_CHUNK: usize = 16 * 1024;
// One protobuf tag and up to three bytes for the payload length.
const MAX_FRAME_OVERHEAD: usize = GRPC_HEADER + 4;

#[derive(Message)]
struct Hunk {
    #[prost(bytes = "bytes", tag = "1")]
    data: Bytes,
}

#[derive(Clone, Debug)]
pub(crate) struct GrpcConfig {
    uri: Uri,
}

impl GrpcConfig {
    pub(crate) fn new(
        node_name: &str,
        authority: &str,
        tls: bool,
        service_name: &str,
    ) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{node_name}].grpc-opts");
        if service_name.len() > 255
            || !service_name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'~'))
        {
            return Err(ConfigError::new(prefix, "unsupported gRPC service name"));
        }
        Self::new_path(node_name, authority, tls, &format!("/{service_name}/Tun"))
    }

    pub(crate) fn new_path(
        node_name: &str,
        authority: &str,
        tls: bool,
        path: &str,
    ) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{node_name}].grpc-opts.grpc-service-name");
        if !path.starts_with('/') || path.len() > 4096 || path.contains('#') {
            return Err(ConfigError::new(prefix, "invalid gRPC request path"));
        }
        let authority: Authority = authority
            .parse()
            .map_err(|_| ConfigError::new(&prefix, "invalid gRPC authority"))?;
        let uri = Uri::builder()
            .scheme(if tls { "https" } else { "http" })
            .authority(authority)
            .path_and_query(path)
            .build()
            .map_err(|_| ConfigError::new(prefix, "invalid gRPC request URI"))?;
        Ok(Self { uri })
    }

    pub(crate) async fn wrap(&self, stream: BoxStream) -> Result<BoxStream, DialFailure> {
        let request = Request::post(self.uri.clone())
            .header(header::CONTENT_TYPE, "application/grpc")
            .version(http::Version::HTTP_2)
            .header(header::TE, "trailers")
            .body(())
            .map_err(|_| DialFailure::protocol())?;
        open_http2(stream, request, Http2Mode::Grpc).await
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Http2Mode {
    Raw,
    Grpc,
    Naive { read: u8, write: u8 },
}

pub(crate) async fn open_http2(
    stream: BoxStream,
    request: Request<()>,
    mode: Http2Mode,
) -> Result<BoxStream, DialFailure> {
    open_http2_stream(stream, request, mode, None).await
}

/// Wait for proxy authentication and padding negotiation before reporting a
/// successful local CONNECT. A plain HTTP/2 proxy cannot stand in for Naive.
pub(crate) async fn open_naive_connect(
    stream: BoxStream,
    request: Request<()>,
) -> Result<BoxStream, DialFailure> {
    let (mut sender, driver) = connect_http2(stream).await?;
    let (response, send) = sender
        .send_request(request, false)
        .map_err(|_| DialFailure::protocol())?;
    let response = response.await.map_err(|_| DialFailure::protocol())?;
    if response.status() != StatusCode::OK
        || !naive::selected_variant_one(response.headers())
    {
        return Err(DialFailure::protocol());
    }
    let mode = Http2Mode::Naive {
        read: naive::PADDED_RECORDS,
        write: naive::PADDED_RECORDS,
    };
    let mut tunnel = Http2Stream::new(mode, driver, None, send, UploadResponse::Done);
    tunnel.recv = Some(response.into_body());
    Ok(Box::new(tunnel))
}

pub(crate) async fn open_http2_split(
    stream: BoxStream,
    upload: Request<()>,
    download: Request<()>,
    download_stream: Option<BoxStream>,
) -> Result<BoxStream, DialFailure> {
    open_http2_stream(stream, upload, Http2Mode::Raw, Some((download, download_stream))).await
}

pub(crate) async fn open_http2_download(
    stream: BoxStream,
    request: Request<()>,
) -> Result<(BoxStream, h2::client::SendRequest<Bytes>), DialFailure> {
    let (mut sender, driver) = connect_http2(stream).await?;
    let (response, send) = sender
        .send_request(request, true)
        .map_err(|_| DialFailure::protocol())?;
    let mut download =
        Http2Stream::new(Http2Mode::Raw, driver, Some(response), send, UploadResponse::Done);
    download.write_closed = true;
    Ok((Box::new(download), sender))
}

pub(crate) async fn connect_http2(
    stream: BoxStream,
) -> Result<(h2::client::SendRequest<Bytes>, ConnectionDriver), DialFailure> {
    let (sender, connection) = h2::client::Builder::new()
        .max_header_list_size(8192)
        .max_send_buffer_size(WRITE_CHUNK + MAX_FRAME_OVERHEAD)
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(|_| DialFailure::protocol())?;
    let driver = ConnectionDriver(tokio::spawn(connection));
    let sender = sender.ready().await.map_err(|_| DialFailure::protocol())?;
    Ok((sender, driver))
}

async fn open_http2_stream(
    stream: BoxStream,
    request: Request<()>,
    mode: Http2Mode,
    download: Option<(Request<()>, Option<BoxStream>)>,
) -> Result<BoxStream, DialFailure> {
    let (mut sender, driver) = connect_http2(stream).await?;
    let (download_response, download_driver) = match download {
        Some((download, Some(stream))) => {
            let (mut download_sender, download_driver) = connect_http2(stream).await?;
            let (response, _) = download_sender
                .send_request(download, true)
                .map_err(|_| DialFailure::protocol())?;
            (Some(response), Some(download_driver))
        }
        Some((download, None)) => {
            let (response, _) = sender
                .send_request(download, true)
                .map_err(|_| DialFailure::protocol())?;
            sender = sender.ready().await.map_err(|_| DialFailure::protocol())?;
            (Some(response), None)
        }
        None => (None, None),
    };
    let (response, send) = sender
        .send_request(request, false)
        .map_err(|_| DialFailure::protocol())?;
    let (response, upload_response) = match download_response {
        Some(download) => (download, UploadResponse::Headers(response)),
        None => (response, UploadResponse::Done),
    };
    // The peer may send response headers after the outbound protocol writes its request.
    let mut tunnel = Http2Stream::new(mode, driver, Some(response), send, upload_response);
    tunnel._download_driver = download_driver;
    Ok(Box::new(tunnel))
}

pub(crate) struct ConnectionDriver(JoinHandle<Result<(), h2::Error>>);

impl Drop for ConnectionDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Default)]
struct Decoder {
    // At most one incomplete message and one HTTP/2 data frame.
    frame: BytesMut,
    pending: Bytes,
}

impl Decoder {
    fn next(&mut self) -> io::Result<Option<Bytes>> {
        let Some(header) = self.frame.get(..GRPC_HEADER) else {
            return Ok(None);
        };
        if header[0] != 0 {
            return Err(invalid("compressed or invalid gRPC message"));
        }
        let length = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
        if length > MAX_MESSAGE {
            return Err(invalid("oversized gRPC message"));
        }
        if self.frame.len() < GRPC_HEADER + length {
            return Ok(None);
        }
        let mut message = self.frame.split_to(GRPC_HEADER + length).freeze();
        message.advance(GRPC_HEADER);
        Hunk::decode(message)
            .map(|hunk| Some(hunk.data))
            .map_err(|_| invalid("invalid gRPC Hunk"))
    }
}

fn encode(data: &[u8]) -> Bytes {
    let message = Hunk {
        data: Bytes::copy_from_slice(data),
    };
    let len = message.encoded_len();
    let mut frame = BytesMut::with_capacity(GRPC_HEADER + len);
    frame.put_u8(0);
    frame.put_u32(len as u32);
    message.encode_raw(&mut frame);
    frame.freeze()
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn transport_error(_: h2::Error) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "HTTP/2 stream failed")
}

fn check_status(headers: &HeaderMap) -> io::Result<()> {
    match headers.get("grpc-status").map(|value| value.as_bytes()) {
        Some(b"0") => Ok(()),
        Some(_) => Err(invalid("gRPC peer rejected or failed the stream")),
        None => Err(invalid("missing gRPC status")),
    }
}

enum UploadResponse {
    Headers(h2::client::ResponseFuture),
    Body(h2::RecvStream),
    Done,
}

impl UploadResponse {
    fn poll_discard(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if let Self::Headers(response) = self {
            let Poll::Ready(response) = Pin::new(response).poll(cx) else {
                return Ok(());
            };
            let response = response.map_err(transport_error)?;
            if response.status() != StatusCode::OK {
                return Err(invalid("HTTP/2 upload rejected by peer"));
            }
            *self = Self::Body(response.into_body());
        }
        if let Self::Body(body) = self {
            // Consume only a bounded number of keepalive frames per poll.
            for _ in 0..8 {
                match body.poll_data(cx) {
                    Poll::Ready(Some(Ok(data))) => body
                        .flow_control()
                        .release_capacity(data.len())
                        .map_err(transport_error)?,
                    Poll::Ready(Some(Err(err))) => return Err(transport_error(err)),
                    Poll::Ready(None) => {
                        *self = Self::Done;
                        return Ok(());
                    }
                    Poll::Pending => return Ok(()),
                }
            }
            cx.waker().wake_by_ref();
        }
        Ok(())
    }
}

struct Http2Stream {
    mode: Http2Mode,
    _driver: ConnectionDriver,
    _download_driver: Option<ConnectionDriver>,
    response: Option<h2::client::ResponseFuture>,
    upload_response: UploadResponse,
    send: h2::SendStream<Bytes>,
    recv: Option<h2::RecvStream>,
    decode: Decoder,
    read_closed: bool,
    read_failed: bool,
    write_closed: bool,
}

impl Http2Stream {
    fn new(
        mode: Http2Mode,
        driver: ConnectionDriver,
        response: Option<h2::client::ResponseFuture>,
        send: h2::SendStream<Bytes>,
        upload_response: UploadResponse,
    ) -> Self {
        Self {
            mode,
            _driver: driver,
            _download_driver: None,
            response,
            upload_response,
            send,
            recv: None,
            decode: Decoder::default(),
            read_closed: false,
            read_failed: false,
            write_closed: false,
        }
    }

    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.upload_response.poll_discard(cx)?;
        let grpc = matches!(self.mode, Http2Mode::Grpc);
        if let Some(response) = &mut self.response {
            let response = ready!(Pin::new(response).poll(cx)).map_err(transport_error)?;
            self.response = None;
            let content_type = response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                .map(str::trim);
            if response.status() != StatusCode::OK {
                return Poll::Ready(Err(invalid("HTTP/2 stream rejected by peer")));
            }
            if grpc
                && !matches!(
                    content_type,
                    Some("application/grpc" | "application/grpc+proto")
                )
            {
                return Poll::Ready(Err(invalid("invalid gRPC response headers")));
            }
            if !grpc
                && response
                    .headers()
                    .get(header::CONTENT_ENCODING)
                    .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
            {
                return Poll::Ready(Err(invalid("unsupported HTTP/2 response content encoding")));
            }
            if grpc && response.headers().contains_key("grpc-status") {
                check_status(response.headers())?;
                if !response.body().is_end_stream() {
                    return Poll::Ready(Err(invalid("data after final gRPC status")));
                }
                self.read_closed = true;
                return Poll::Ready(Ok(()));
            }
            self.recv = Some(response.into_body());
        }
        let recv = self.recv.as_mut().expect("HTTP/2 response already opened");
        for _ in 0..32 {
            if !self.decode.pending.is_empty() {
                let count = out.remaining().min(self.decode.pending.len());
                out.put_slice(&self.decode.pending.split_to(count));
                return Poll::Ready(Ok(()));
            }
            let next = match &mut self.mode {
                Http2Mode::Naive { read, .. } => {
                    naive::decode_record(&mut self.decode.frame, read)
                }
                Http2Mode::Grpc => self.decode.next()?,
                Http2Mode::Raw => None,
            };
            if let Some(data) = next {
                self.decode.pending = data;
                continue;
            }
            match ready!(recv.poll_data(cx)) {
                Some(Ok(data)) => {
                    recv.flow_control()
                        .release_capacity(data.len())
                        .map_err(transport_error)?;
                    if grpc || matches!(self.mode, Http2Mode::Naive { read: 1.., .. }) {
                        self.decode.frame.extend_from_slice(&data);
                    } else {
                        self.decode.pending = data;
                    }
                }
                Some(Err(err)) => return Poll::Ready(Err(transport_error(err))),
                None => {
                    if matches!(self.mode, Http2Mode::Naive { .. }) && !self.decode.frame.is_empty()
                    {
                        return Poll::Ready(Err(invalid("truncated NaiveProxy record")));
                    }
                    if !grpc {
                        self.read_closed = true;
                        return Poll::Ready(Ok(()));
                    }
                    if !self.decode.frame.is_empty() {
                        return Poll::Ready(Err(invalid("truncated gRPC message")));
                    }
                    let trailers = ready!(recv.poll_trailers(cx))
                        .map_err(transport_error)?
                        .ok_or_else(|| invalid("missing gRPC trailers"))?;
                    check_status(&trailers)?;
                    self.read_closed = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncRead for Http2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_failed {
            return Poll::Ready(Err(invalid("HTTP/2 response stream failed")));
        }
        if self.read_closed || out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let result = self.poll_receive(cx, out);
        if matches!(result, Poll::Ready(Err(_))) {
            self.read_failed = true;
            self.send.send_reset(h2::Reason::CANCEL);
        }
        result
    }
}

impl AsyncWrite for Http2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed || self.read_failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let (limit, overhead) = match self.mode {
            // Fit even a maximally padded record in one bounded send buffer.
            Http2Mode::Naive { write: 1.., .. } => (WRITE_CHUNK - MAX_RECORD_OVERHEAD, MAX_RECORD_OVERHEAD),
            _ => (WRITE_CHUNK, MAX_FRAME_OVERHEAD),
        };
        let count = data.len().min(limit);
        self.send.reserve_capacity(count + overhead);
        // h2 splits this bounded message across DATA frames, even with a tiny window.
        // Require available credit before enqueueing another message to bound the queue.
        if self.send.capacity() == 0 {
            let capacity = ready!(self.send.poll_capacity(cx))
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?
                .map_err(transport_error)?;
            if capacity == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        let bytes = match &mut self.mode {
            Http2Mode::Naive { write, .. } => naive::encode_record(&data[..count], write)?,
            Http2Mode::Raw => Bytes::copy_from_slice(&data[..count]),
            Http2Mode::Grpc => encode(&data[..count]),
        };
        self.send.send_data(bytes, false).map_err(transport_error)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The connection task drives writes. Send capacity bounds the outstanding data.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(transport_error)?;
            self.write_closed = true;
        }
        Poll::Ready(Ok(()))
    }
}
