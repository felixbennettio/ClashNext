//! Loopback Clash-compatible HTTP/1.1 REST controller with constant-time Bearer `secret` auth.

use crate::{outbound::SelectionError, prober::ProbeError, runtime::ProxyRuntime};
use cn_ir::{
    clash::import_clash_yaml, model::RoutingMode, singbox::import_singbox_json,
    surge::import_surge_conf,
};
use percent_encoding::percent_decode_str;
use ring::constant_time::verify_slices_are_equal;
use serde_json::{json, Value};
use std::{
    fs::File,
    future::Future,
    io::{self, Read as _},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(32);

#[derive(Clone, Debug, Default)]
pub struct ControllerConfig {
    /// Optional Bearer secret; when `Some`, every request must present
    /// `Authorization: Bearer <secret>` verified in constant time.
    pub secret: Option<String>,
    /// Optional default profile file path reloaded on `PUT /configs` when inline `payload` is omitted.
    pub default_profile_path: Option<PathBuf>,
    /// Default profile format (`"clash"`, `"singbox"`, `"surge"`) for `default_profile_path`.
    pub default_format: String,
}

pub struct HttpControllerServer {
    listener: TcpListener,
    runtime: Arc<ProxyRuntime>,
    config: Arc<ControllerConfig>,
}

impl HttpControllerServer {
    pub async fn bind(
        addr: SocketAddr,
        runtime: Arc<ProxyRuntime>,
        mut config: ControllerConfig,
    ) -> io::Result<Self> {
        if !addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP controller requires a loopback address",
            ));
        }
        if config.secret.as_deref().is_some_and(str::is_empty) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP controller secret must not be empty when configured",
            ));
        }
        if config.default_format.is_empty() {
            config.default_format = "clash".to_string();
        }
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            runtime,
            config: Arc::new(config),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let Self {
            listener,
            runtime,
            config,
        } = self;
        let mut jobs = JoinSet::new();
        tokio::pin!(shutdown);
        let res = loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break Ok(()),
                _ = jobs.join_next(), if !jobs.is_empty() => {},
                accepted = listener.accept(), if jobs.len() < 64 => {
                    match accepted {
                        Ok((stream, peer)) if peer.ip().is_loopback() => {
                            jobs.spawn(handle_connection(
                                stream,
                                Arc::clone(&runtime),
                                Arc::clone(&config),
                            ));
                        }
                        Ok(_) => {},
                        Err(err) => break Err(err),
                    }
                }
            }
        };
        drop(listener);
        jobs.shutdown().await;
        res
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: Option<String>,
    auth_header: Option<String>,
    body: Vec<u8>,
}

async fn handle_connection(
    mut stream: TcpStream,
    runtime: Arc<ProxyRuntime>,
    config: Arc<ControllerConfig>,
) {
    let _ = timeout(REQUEST_TIMEOUT, async {
        let req = match read_http_request(&mut stream).await {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(status) => {
                let _ = write_json_response(&mut stream, status, Some(&json!({"message": status})))
                    .await;
                return;
            }
        };

        if let Some(expected_secret) = &config.secret {
            if !verify_bearer(req.auth_header.as_deref(), expected_secret.as_bytes()) {
                let _ = write_json_response(
                    &mut stream,
                    "401 Unauthorized",
                    Some(&json!({"message": "Unauthorized"})),
                )
                .await;
                return;
            }
        }

        let (status, body) = dispatch_request(&req, &runtime, &config).await;
        let _ = write_json_response(&mut stream, status, body.as_ref()).await;
    })
    .await;
}

fn verify_bearer(header: Option<&str>, expected: &[u8]) -> bool {
    let Some(raw) = header else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return false;
    }
    let token = trimmed[7..].trim().as_bytes();
    verify_slices_are_equal(token, expected).is_ok()
}

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>, &'static str> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("431 Request Header Fields Too Large");
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| "400 Bad Request")?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("400 Bad Request");
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| "400 Bad Request")?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().ok_or("400 Bad Request")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or("400 Bad Request")?.to_ascii_uppercase();
    let raw_target = parts.next().ok_or("400 Bad Request")?;
    let version = parts.next().ok_or("400 Bad Request")?;
    if parts.next().is_some() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err("400 Bad Request");
    }

    let mut content_length: usize = 0;
    let mut auth_header = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(':').ok_or("400 Bad Request")?;
        let kt = k.trim();
        let vt = v.trim();
        if kt.eq_ignore_ascii_case("content-length") {
            content_length = vt.parse::<usize>().map_err(|_| "400 Bad Request")?;
            if content_length > MAX_BODY_BYTES {
                return Err("413 Payload Too Large");
            }
        } else if kt.eq_ignore_ascii_case("authorization") {
            auth_header = Some(vt.to_owned());
        } else if kt.eq_ignore_ascii_case("transfer-encoding") {
            return Err("501 Not Implemented");
        }
    }

    let mut body = buf[header_end..].to_vec();
    if body.len() > content_length {
        body.truncate(content_length);
    } else {
        while body.len() < content_length {
            let need = (content_length - body.len()).min(chunk.len());
            let n = stream
                .read(&mut chunk[..need])
                .await
                .map_err(|_| "400 Bad Request")?;
            if n == 0 {
                return Err("400 Bad Request");
            }
            body.extend_from_slice(&chunk[..n]);
        }
    }

    let (path_part, query_part) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (raw_target.to_owned(), None),
    };
    Ok(Some(HttpRequest {
        method,
        path: path_part,
        query: query_part,
        auth_header,
        body,
    }))
}

async fn write_json_response(
    stream: &mut TcpStream,
    status: &'static str,
    body: Option<&Value>,
) -> io::Result<()> {
    match body {
        None => {
            let head =
                format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
            stream.write_all(head.as_bytes()).await?;
        }
        Some(val) => {
            let serialized = val.to_string();
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                serialized.len()
            );
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(serialized.as_bytes()).await?;
        }
    }
    stream.flush().await?;
    stream.shutdown().await
}

fn parse_query_params(raw: Option<&str>) -> (Option<String>, Option<u64>) {
    let Some(qs) = raw else {
        return (None, None);
    };
    let mut url_param = None;
    let mut timeout_ms = None;
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == "url" {
            if let Ok(decoded) = percent_decode_str(v).decode_utf8() {
                if !decoded.is_empty() {
                    url_param = Some(decoded.into_owned());
                }
            }
        } else if k == "timeout" {
            if let Ok(ms) = v.parse::<u64>() {
                timeout_ms = Some(ms.clamp(50, 30_000));
            }
        }
    }
    (url_param, timeout_ms)
}

async fn dispatch_request(
    req: &HttpRequest,
    runtime: &ProxyRuntime,
    config: &ControllerConfig,
) -> (&'static str, Option<Value>) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/version") => (
            "200 OK",
            Some(json!({
                "name": "ClashNext",
                "version": env!("CARGO_PKG_VERSION"),
            })),
        ),
        ("GET", "/proxies") => (
            "200 OK",
            Some(json!({
                "proxies": runtime.proxies_json(),
            })),
        ),
        ("GET", p) if p.starts_with("/proxies/") && p.ends_with("/delay") => {
            let inner = &p["/proxies/".len()..p.len() - "/delay".len()];
            if inner.is_empty() {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Missing proxy name"})),
                );
            }
            let Ok(name) = percent_decode_str(inner).decode_utf8() else {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid proxy name"})),
                );
            };
            let (url_opt, timeout_opt) = parse_query_params(req.query.as_deref());
            let probe_url =
                url_opt.unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string());
            let timeout_ms = timeout_opt.unwrap_or(5_000);
            match runtime
                .probe_delay(&name, &probe_url, Duration::from_millis(timeout_ms))
                .await
            {
                Ok(ms) => ("200 OK", Some(json!({ "delay": ms }))),
                Err(ProbeError::UnknownTarget(_)) => (
                    "404 Not Found",
                    Some(json!({ "message": "Proxy not found" })),
                ),
                Err(ProbeError::InvalidUrl(reason)) => {
                    ("400 Bad Request", Some(json!({ "message": reason })))
                }
                Err(ProbeError::TimedOut) => (
                    "504 Gateway Timeout",
                    Some(json!({ "message": "Request Timeout" })),
                ),
                Err(err) => (
                    "502 Bad Gateway",
                    Some(json!({ "message": err.to_string() })),
                ),
            }
        }
        ("GET", p) if p.starts_with("/proxies/") => {
            let raw_name = &p["/proxies/".len()..];
            let Ok(name) = percent_decode_str(raw_name).decode_utf8() else {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid proxy name"})),
                );
            };
            let mut map = runtime.proxies_json();
            match map.remove(name.as_ref()) {
                Some(entry) => ("200 OK", Some(entry)),
                None => ("404 Not Found", Some(json!({"message": "Proxy not found"}))),
            }
        }
        ("PUT", p) if p.starts_with("/proxies/") => {
            let raw_name = &p["/proxies/".len()..];
            let Ok(group_name) = percent_decode_str(raw_name).decode_utf8() else {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid group name"})),
                );
            };
            let Ok(payload) = serde_json::from_slice::<Value>(&req.body) else {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid JSON body"})),
                );
            };
            let Some(member) = payload.get("name").and_then(Value::as_str) else {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Missing string field `name`"})),
                );
            };
            match runtime.select_group(&group_name, member) {
                Ok(()) => ("204 No Content", None),
                Err(SelectionError::UnknownGroup(_)) => (
                    "404 Not Found",
                    Some(json!({"message": "Unknown proxy group"})),
                ),
                Err(err) => ("400 Bad Request", Some(json!({"message": err.to_string()}))),
            }
        }
        ("GET", "/rules") => {
            let rules = runtime.rules();
            let hdr = rules.header();
            (
                "200 OK",
                Some(json!({
                    "rule_count": hdr.rule_count,
                    "payload_bytes": hdr.payload_len,
                    "sha256": hdr.sha256_hex(),
                })),
            )
        }
        ("GET", "/traffic") => {
            let snap = runtime.snapshot();
            let win = runtime.sample_traffic();
            (
                "200 OK",
                Some(json!({
                    "up": win.up_bps,
                    "down": win.down_bps,
                    "uploadTotal": snap.bytes_uploaded,
                    "downloadTotal": snap.bytes_downloaded,
                    "activeConnections": snap.active_connections,
                    "totalConnections": snap.total_connections,
                    "rejectedConnections": snap.rejected_connections,
                    "history": win.history,
                })),
            )
        }
        ("GET", "/connections") => {
            let _ = runtime.telemetry().refresh_traffic_rates();
            let snap = runtime.snapshot();
            let conns: Vec<Value> = runtime
                .active_connections()
                .into_iter()
                .map(|c| {
                    json!({
                        "id": c.id.to_string(),
                        "upload": c.upload,
                        "download": c.download,
                        "uploadBps": c.upload_bps,
                        "downloadBps": c.download_bps,
                        "start": c.started_unix_ms,
                        "chains": c.chains,
                        "rule": c.rule,
                        "metadata": {
                            "network": c.network,
                            "host": c.host,
                            "destinationIP": c.destination_ip.unwrap_or_default(),
                            "destinationPort": c.destination_port.to_string(),
                            "sourcePort": c.source_port.to_string(),
                        },
                    })
                })
                .collect();
            (
                "200 OK",
                Some(json!({
                    "uploadTotal": snap.bytes_uploaded,
                    "downloadTotal": snap.bytes_downloaded,
                    "activeConnections": snap.active_connections,
                    "totalConnections": snap.total_connections,
                    "rejectedConnections": snap.rejected_connections,
                    "connections": conns,
                })),
            )
        }
        ("DELETE", "/connections") => {
            runtime.close_all_connections();
            ("204 No Content", None)
        }
        ("DELETE", p) if p.starts_with("/connections/") => {
            let id_raw = &p["/connections/".len()..];
            let Ok(id) = id_raw.parse::<u64>() else {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid connection ID"})),
                );
            };
            if runtime.close_connection(id) {
                ("204 No Content", None)
            } else {
                (
                    "404 Not Found",
                    Some(json!({"message": "Connection not found"})),
                )
            }
        }
        ("GET", "/configs") => (
            "200 OK",
            Some(json!({
                "mode": routing_mode_str(runtime.routing_mode()),
                "allow-lan": false,
                "engine": runtime.engine_backend(),
            })),
        ),
        ("PATCH", "/configs") => handle_patch_configs(&req.body, runtime),
        ("PUT", "/configs") => handle_reload_configs(&req.body, runtime, config),
        ("POST", "/memory-warning") => {
            let evicted = runtime.on_memory_warning();
            ("200 OK", Some(json!({ "evicted": evicted })))
        }
        ("GET", "/v2/snapshot") => ("200 OK", Some(runtime.snapshot_v2(false))),
        ("GET", "/v2/trace") => handle_v2_trace(req.query.as_deref(), runtime),
        ("POST", "/v2/probe") => handle_v2_probe(&req.body, runtime).await,
        _ => ("404 Not Found", Some(json!({"message": "Not Found"}))),
    }
}

fn handle_v2_trace(
    raw_query: Option<&str>,
    runtime: &ProxyRuntime,
) -> (&'static str, Option<Value>) {
    let mut target: Option<String> = None;
    let mut ip: Option<IpAddr> = None;
    let mut port: Option<u16> = None;
    let mut network: Option<String> = None;
    let mut process: Option<String> = None;
    let mut conn_id: Option<u64> = None;

    if let Some(qs) = raw_query {
        for pair in qs.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let Ok(decoded) = percent_decode_str(v).decode_utf8() else {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid UTF-8 query parameter"})),
                );
            };
            let val = decoded.as_ref();
            if val.is_empty() {
                continue;
            }
            match k {
                "target" => target = Some(val.to_owned()),
                "ip" => match val.parse::<IpAddr>() {
                    Ok(parsed) => ip = Some(parsed),
                    Err(_) => {
                        return (
                            "400 Bad Request",
                            Some(json!({"message": "Invalid IP parameter"})),
                        )
                    }
                },
                "port" => match val.parse::<u16>() {
                    Ok(parsed) if parsed > 0 => port = Some(parsed),
                    _ => {
                        return (
                            "400 Bad Request",
                            Some(json!({"message": "Invalid port parameter"})),
                        )
                    }
                },
                "network" => network = Some(val.to_owned()),
                "process" => process = Some(val.to_owned()),
                "id" => match val.parse::<u64>() {
                    Ok(parsed) => conn_id = Some(parsed),
                    Err(_) => {
                        return (
                            "400 Bad Request",
                            Some(json!({"message": "Invalid connection id parameter"})),
                        )
                    }
                },
                _ => {}
            }
        }
    }

    if target.is_none() && conn_id.is_none() {
        return (
            "400 Bad Request",
            Some(json!({"message": "Provide `target` or `id` query parameter"})),
        );
    }

    let trace = runtime.trace_live(
        target.as_deref().unwrap_or(""),
        ip,
        port,
        network.as_deref(),
        process.as_deref(),
        conn_id,
    );
    ("200 OK", Some(trace))
}

async fn handle_v2_probe(raw_body: &[u8], runtime: &ProxyRuntime) -> (&'static str, Option<Value>) {
    let body: Value = if raw_body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(raw_body) {
            Ok(v) if v.is_object() => v,
            _ => {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid JSON object body"})),
                )
            }
        }
    };

    let target = body
        .get("target")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let url_str = body
        .get("url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://www.gstatic.com/generate_204");
    let exit_url = body
        .get("exit_url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let timeout_ms = body
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(5_000)
        .clamp(50, 30_000);

    let report = runtime
        .probe_targets_v2(target, url_str, exit_url, Duration::from_millis(timeout_ms))
        .await;
    ("200 OK", Some(report))
}

fn read_bounded_utf8(path: &Path) -> Result<String, &'static str> {
    let file = File::open(path).map_err(|_| "cannot open profile")?;
    let mut bytes = Vec::new();
    file.take(MAX_BODY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read profile")?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err("profile exceeds 8 MiB");
    }
    String::from_utf8(bytes).map_err(|_| "profile is not UTF-8")
}

fn routing_mode_str(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::Rule => "rule",
        RoutingMode::Global => "global",
        RoutingMode::Direct => "direct",
    }
}

fn parse_routing_mode(raw: &str) -> Option<RoutingMode> {
    if raw.eq_ignore_ascii_case("rule") {
        Some(RoutingMode::Rule)
    } else if raw.eq_ignore_ascii_case("global") {
        Some(RoutingMode::Global)
    } else if raw.eq_ignore_ascii_case("direct") {
        Some(RoutingMode::Direct)
    } else {
        None
    }
}

fn handle_patch_configs(raw_body: &[u8], runtime: &ProxyRuntime) -> (&'static str, Option<Value>) {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(raw_body) else {
        return (
            "400 Bad Request",
            Some(json!({"message": "Invalid JSON body"})),
        );
    };
    let Some(mode_raw) = obj.get("mode").and_then(Value::as_str) else {
        return (
            "400 Bad Request",
            Some(json!({"message": "Missing string field `mode`"})),
        );
    };
    let Some(mode) = parse_routing_mode(mode_raw) else {
        return (
            "400 Bad Request",
            Some(json!({"message": "Unsupported routing mode"})),
        );
    };
    runtime.set_routing_mode(mode);
    ("204 No Content", None)
}

fn handle_reload_configs(
    raw_body: &[u8],
    runtime: &ProxyRuntime,
    config: &ControllerConfig,
) -> (&'static str, Option<Value>) {
    let body: Value = if raw_body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(raw_body) {
            Ok(v) => v,
            Err(_) => {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid JSON body"})),
                )
            }
        }
    };

    let format = body
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or(config.default_format.as_str());

    let text = if let Some(inline) = body.get("payload").and_then(Value::as_str) {
        inline.to_owned()
    } else if let Some(path_str) = body.get("path").and_then(Value::as_str) {
        match read_bounded_utf8(Path::new(path_str)) {
            Ok(t) => t,
            Err(reason) => return ("400 Bad Request", Some(json!({"message": reason}))),
        }
    } else if let Some(default_path) = &config.default_profile_path {
        match read_bounded_utf8(default_path) {
            Ok(t) => t,
            Err(reason) => return ("400 Bad Request", Some(json!({"message": reason}))),
        }
    } else {
        return (
            "400 Bad Request",
            Some(json!({"message": "Provide `payload` or `path`"})),
        );
    };

    let ir = match format {
        "clash" => import_clash_yaml(&text).map_err(|e| e.to_string()),
        "singbox" => import_singbox_json(&text).map_err(|e| e.to_string()),
        "surge" => import_surge_conf(&text).map_err(|e| e.to_string()),
        _ => Err("unsupported profile format".to_string()),
    };
    let ir = match ir {
        Ok(p) => p,
        Err(msg) => return ("400 Bad Request", Some(json!({"message": msg}))),
    };

    let res = if let Some(cnrb_path) = body.get("cnrb_path").and_then(Value::as_str) {
        runtime.reload_profile_and_cnrb_mmap(&ir, Path::new(cnrb_path), true)
    } else {
        runtime.reload_profile(&ir)
    };
    match res {
        Ok(()) => ("204 No Content", None),
        Err(err) => ("400 Bad Request", Some(json!({"message": err.to_string()}))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_dns::{configured::SharedDns, IpFamily};
    use std::net::Ipv4Addr;
    use tokio::sync::oneshot;

    async fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        json_body: Option<&Value>,
    ) -> (u16, Value) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let body_str = json_body.map(Value::to_string).unwrap_or_default();
        let auth_line = bearer
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_line}Content-Length: {}\r\n\r\n{body_str}",
            body_str.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8(raw).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let code: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let parsed = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(body).unwrap()
        };
        (code, parsed)
    }

    #[tokio::test]
    async fn enforces_bearer_secret_and_serves_proxies_rules_reload_and_memory_warning() {
        let yaml = "\
dns:
  enable: true
  listen: '127.0.0.1:0'
  enhanced-mode: fake-ip
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
proxies:
  - {name: node-a, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: node-b, type: socks5, server: 127.0.0.1, port: 1082}
proxy-groups:
  - {name: 'Main Group', type: select, proxies: [node-a, node-b, DIRECT]}
rules:
  - DOMAIN,example.org,Main Group
  - MATCH,REJECT
";
        let ir = import_clash_yaml(yaml).unwrap();
        let dns = SharedDns::from_config(&ir.dns).unwrap();
        let _ = dns
            .allocate_fake_ip("cached.example", IpFamily::V4)
            .unwrap();
        let runtime = ProxyRuntime::from_profile_with_dns(&ir, dns).unwrap();

        // Non-loopback bind must fail closed
        assert!(HttpControllerServer::bind(
            SocketAddr::from(([192, 0, 2, 1], 9090)),
            Arc::clone(&runtime),
            ControllerConfig::default(),
        )
        .await
        .is_err());

        let srv = HttpControllerServer::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            Arc::clone(&runtime),
            ControllerConfig {
                secret: Some("s3cr3t-token".to_string()),
                default_profile_path: None,
                default_format: "clash".to_string(),
            },
        )
        .await
        .unwrap();
        let addr = srv.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(srv.serve(async move {
            let _ = stop_rx.await;
        }));

        // Unauthenticated & wrong token -> 401
        assert_eq!(http_call(addr, "GET", "/version", None, None).await.0, 401);
        assert_eq!(
            http_call(addr, "GET", "/version", Some("wrong"), None)
                .await
                .0,
            401
        );

        // Authenticated /version & /rules
        let (code, ver) = http_call(addr, "GET", "/version", Some("s3cr3t-token"), None).await;
        assert_eq!(code, 200);
        assert_eq!(ver["name"], "ClashNext");

        let (code, rules) = http_call(addr, "GET", "/rules", Some("s3cr3t-token"), None).await;
        assert_eq!(code, 200);
        assert_eq!(rules["rule_count"], 2);

        // Percent-encoded group lookup & selection update (`Main%20Group`)
        let (code, _) = http_call(
            addr,
            "PUT",
            "/proxies/Main%20Group",
            Some("s3cr3t-token"),
            Some(&json!({"name": "node-b"})),
        )
        .await;
        assert_eq!(code, 204);

        let (code, grp) = http_call(
            addr,
            "GET",
            "/proxies/Main%20Group",
            Some("s3cr3t-token"),
            None,
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(grp["now"], "node-b");

        // Invalid config reload -> 400 and preserves previous rules/selections
        let (code, _) = http_call(
            addr,
            "PUT",
            "/configs",
            Some("s3cr3t-token"),
            Some(&json!({"payload": "allow-lan: true\nrules: ['MATCH,DIRECT']"})),
        )
        .await;
        assert_eq!(code, 400);
        assert_eq!(runtime.rules().header().rule_count, 2);

        // Valid Sing-box JSON inline reload -> 204
        let sb_payload = r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}],"route":{"rules":[],"final":"DIRECT"}}"#;
        let (code, _) = http_call(
            addr,
            "PUT",
            "/configs",
            Some("s3cr3t-token"),
            Some(&json!({"format": "singbox", "payload": sb_payload})),
        )
        .await;
        assert_eq!(code, 204);
        assert_eq!(runtime.rules().header().rule_count, 1);

        // Memory-warning hook evicts the Fake-IP entry
        let (code, mem) =
            http_call(addr, "POST", "/memory-warning", Some("s3cr3t-token"), None).await;
        assert_eq!(code, 200);
        assert_eq!(mem["evicted"], 1);

        // Verify Contract v2 endpoints (`/v2/snapshot`, `/v2/trace`, `/v2/probe`)
        let (v2_snap_code, v2_snap) =
            http_call(addr, "GET", "/v2/snapshot", Some("s3cr3t-token"), None).await;
        assert_eq!(v2_snap_code, 200);
        assert_eq!(v2_snap["schema_version"], 2);
        assert_eq!(v2_snap["origin"], "live_runtime");

        let (v2_trace_code, v2_trace) = http_call(
            addr,
            "GET",
            "/v2/trace?target=example.org&port=443&network=tcp",
            Some("s3cr3t-token"),
            None,
        )
        .await;
        assert_eq!(v2_trace_code, 200);
        assert_eq!(v2_trace["schema_version"], 2);
        assert_eq!(v2_trace["final_action"], "direct");

        let (v2_probe_code, v2_probe) = http_call(
            addr,
            "POST",
            "/v2/probe",
            Some("s3cr3t-token"),
            Some(&json!({"target": "DIRECT", "url": "http://127.0.0.1:1/", "timeout_ms": 200})),
        )
        .await;
        assert_eq!(v2_probe_code, 200);
        assert_eq!(v2_probe["schema_version"], 2);
        assert!(v2_probe["results"]["DIRECT"].is_object());
        let _ = stop_tx.send(());
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn configs_mode_switching_global_selector_and_supervised_outbound_lock() {
        let yaml = "\
proxies:
  - {name: node-a, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: node-b, type: socks5, server: 127.0.0.1, port: 1082}
proxy-groups:
  - {name: Main, type: select, proxies: [node-a, node-b, DIRECT]}
rules:
  - MATCH,Main
";
        let ir = import_clash_yaml(yaml).unwrap();
        let runtime = ProxyRuntime::from_profile(&ir).unwrap();
        let srv = HttpControllerServer::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            Arc::clone(&runtime),
            ControllerConfig {
                secret: Some("mode-secret".to_string()),
                default_profile_path: None,
                default_format: "clash".to_string(),
            },
        )
        .await
        .unwrap();
        let addr = srv.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(srv.serve(async move {
            let _ = stop_rx.await;
        }));

        let (code, cfg) = http_call(addr, "GET", "/configs", Some("mode-secret"), None).await;
        assert_eq!(code, 200);
        assert_eq!(
            cfg,
            json!({"mode": "rule", "allow-lan": false, "engine": "rust-native"})
        );

        for (raw, expected, expected_str) in [
            ("Global", RoutingMode::Global, "global"),
            ("DIRECT", RoutingMode::Direct, "direct"),
            ("RuLe", RoutingMode::Rule, "rule"),
        ] {
            let (code, _) = http_call(
                addr,
                "PATCH",
                "/configs",
                Some("mode-secret"),
                Some(&json!({"mode": raw})),
            )
            .await;
            assert_eq!(code, 204);
            assert_eq!(runtime.routing_mode(), expected);
            let (code, cfg) = http_call(addr, "GET", "/configs", Some("mode-secret"), None).await;
            assert_eq!(code, 200);
            assert_eq!(
                cfg,
                json!({"mode": expected_str, "allow-lan": false, "engine": "rust-native"})
            );
        }

        // Missing or invalid mode on PATCH /configs -> 400 Bad Request
        for bad in [json!({}), json!({"mode": "script"}), json!(["global"])] {
            let (code, _) =
                http_call(addr, "PATCH", "/configs", Some("mode-secret"), Some(&bad)).await;
            assert_eq!(code, 400);
        }
        assert_eq!(runtime.routing_mode(), RoutingMode::Rule);

        // Synthesized GLOBAL selector allows switching between groups, leaf nodes, and DIRECT/REJECT
        let (code, global_doc) =
            http_call(addr, "GET", "/proxies/GLOBAL", Some("mode-secret"), None).await;
        assert_eq!(code, 200);
        assert_eq!(global_doc["now"], "Main");
        assert_eq!(
            global_doc["all"],
            json!(["Main", "node-a", "node-b", "DIRECT", "REJECT"])
        );

        let (code, _) = http_call(
            addr,
            "PUT",
            "/proxies/GLOBAL",
            Some("mode-secret"),
            Some(&json!({"name": "node-b"})),
        )
        .await;
        assert_eq!(code, 204);
        let (_, global_doc) =
            http_call(addr, "GET", "/proxies/GLOBAL", Some("mode-secret"), None).await;
        assert_eq!(global_doc["now"], "node-b");

        // Locking supervised outbounds blocks PUT /configs while keeping PATCH /configs + PUT /proxies/GLOBAL live
        runtime.lock_supervised_outbounds();
        let (put_code, put_err) = http_call(
            addr,
            "PUT",
            "/configs",
            Some("mode-secret"),
            Some(&json!({"payload": "rules: ['MATCH,DIRECT']"})),
        )
        .await;
        assert_eq!(put_code, 400);
        assert!(put_err["message"]
            .as_str()
            .unwrap()
            .contains("supervised external workers"));

        let (patch_code, _) = http_call(
            addr,
            "PATCH",
            "/configs",
            Some("mode-secret"),
            Some(&json!({"mode": "global"})),
        )
        .await;
        assert_eq!(patch_code, 204);
        assert_eq!(runtime.routing_mode(), RoutingMode::Global);

        let (sel_code, _) = http_call(
            addr,
            "PUT",
            "/proxies/GLOBAL",
            Some("mode-secret"),
            Some(&json!({"name": "DIRECT"})),
        )
        .await;
        assert_eq!(sel_code, 204);
        let (_, global_doc) =
            http_call(addr, "GET", "/proxies/GLOBAL", Some("mode-secret"), None).await;
        assert_eq!(global_doc["now"], "DIRECT");

        let _ = stop_tx.send(());
        task.await.unwrap().unwrap();
    }
}
