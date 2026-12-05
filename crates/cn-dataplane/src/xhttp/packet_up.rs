//! A single XHTTP packet-up session with bounded uploads.

use super::XhttpConfig;
use crate::{
    grpc::{connect_http2, open_http2_download},
    outbound::DialFailure,
    protocols::BoxStream,
};
use bytes::Bytes;
use http::{header, Method, StatusCode};
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{ready, Context, Poll},
    time::Duration,
};
use tokio::{
    io::{self as tokio_io, AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf},
    sync::oneshot,
    task::JoinHandle,
    time::{sleep_until, timeout, Instant},
};

const PACKET_BYTES: usize = 64 * 1024;
const POST_GAP: Duration = Duration::from_millis(30);
const POST_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) async fn open(
    stream: BoxStream,
    config: &XhttpConfig,
    session: String,
    get: http::Request<()>,
    download_stream: Option<BoxStream>,
) -> Result<BoxStream, DialFailure> {
    let (download, sender, upload_driver) = match download_stream {
        Some(download_stream) => {
            let (download, _) = open_http2_download(download_stream, get).await?;
            let (sender, driver) = connect_http2(stream).await?;
            (download, sender, Some(driver))
        }
        None => {
            let (download, sender) = open_http2_download(stream, get).await?;
            (download, sender, None)
        }
    };
    let (upload, feeder) = tokio_io::duplex(PACKET_BYTES);
    let (status, upload_status) = oneshot::channel();
    let config = config.clone();
    let worker = tokio::spawn(async move {
        let _upload_driver = upload_driver;
        let result = send_packets(config, session, sender, feeder).await;
        let _ = status.send(result.as_ref().map(|_| ()).map_err(io::Error::kind));
        result
    });
    Ok(Box::new(PacketStream {
        download,
        upload,
        upload_status: Some(upload_status),
        upload_error: None,
        worker: Some(worker),
    }))
}

async fn send_packets(
    config: XhttpConfig,
    session: String,
    mut sender: h2::client::SendRequest<Bytes>,
    mut feeder: DuplexStream,
) -> io::Result<()> {
    let mut payload = vec![0; PACKET_BYTES];
    let mut sequence = 0u64;
    let mut next_at = Instant::now();
    loop {
        let len = feeder.read(&mut payload).await?;
        if len == 0 {
            return Ok(());
        }
        sleep_until(next_at).await;
        let suffix = format!("{session}/{sequence}");
        let mut request = config
            .request(Method::POST, Some(&suffix))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid XHTTP upload URI"))?;
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, len.into());
        timeout(POST_TIMEOUT, async {
            std::future::poll_fn(|cx| sender.poll_ready(cx))
                .await
                .map_err(h2_error)?;
            next_at = Instant::now() + POST_GAP;
            let (response, mut send) = sender.send_request(request, false).map_err(h2_error)?;
            // h2 frames this bounded buffer using the peer's stream and connection windows.
            send.send_data(Bytes::copy_from_slice(&payload[..len]), true)
                .map_err(h2_error)?;
            let response = response.await.map_err(h2_error)?;
            if response.status() != StatusCode::OK {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "XHTTP upload rejected by peer",
                ));
            }
            let mut body = response.into_body();
            while let Some(data) = body.data().await {
                let data = data.map_err(h2_error)?;
                body.flow_control()
                    .release_capacity(data.len())
                    .map_err(h2_error)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "XHTTP upload timed out"))??;
        sequence = sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("XHTTP sequence exhausted"))?;
    }
}

fn h2_error(_: h2::Error) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "XHTTP upload failed")
}

struct PacketStream {
    download: BoxStream,
    upload: DuplexStream,
    upload_status: Option<oneshot::Receiver<Result<(), io::ErrorKind>>>,
    upload_error: Option<io::ErrorKind>,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl Drop for PacketStream {
    fn drop(&mut self) {
        if let Some(worker) = &self.worker {
            worker.abort();
        }
    }
}

impl AsyncRead for PacketStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(status) = &mut self.upload_status {
            if let Poll::Ready(result) = Pin::new(status).poll(cx) {
                self.upload_error = result
                    .unwrap_or(Err(io::ErrorKind::ConnectionAborted))
                    .err();
                self.upload_status = None;
            }
        }
        if let Some(kind) = self.upload_error {
            return Poll::Ready(Err(io::Error::new(kind, "XHTTP upload failed")));
        }
        Pin::new(&mut self.download).poll_read(cx, data)
    }
}

impl AsyncWrite for PacketStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.upload).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.upload).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.upload).poll_shutdown(cx))?;
        if let Some(worker) = &mut self.worker {
            let result = ready!(Pin::new(worker).poll(cx));
            self.worker = None;
            result.map_err(|_| {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "XHTTP upload worker failed",
                )
            })??;
        }
        Poll::Ready(Ok(()))
    }
}
