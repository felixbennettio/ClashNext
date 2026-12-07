use crate::{load_ir, load_root_store, profile_bytes, read_profile, Format};
use clap::ValueEnum;
use cn_dataplane::runtime::ProxyRuntime;
use cn_rules::Query;
use serde_json::{json, Value};
use std::{
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};

const MAX_CTRL_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_CTRL_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(clap::Args, Clone, Debug, Default)]
pub(crate) struct ControllerArgs {
    /// Loopback JSON-line control socket (`127.0.0.1:<port>`).
    #[arg(long, value_name = "IP:PORT", conflicts_with = "http_controller")]
    pub control: Option<SocketAddr>,
    /// Loopback HTTP REST controller (`127.0.0.1:<port>` or `http://127.0.0.1:<port>`).
    #[arg(long, value_name = "ADDR_OR_URL", conflicts_with = "control")]
    pub http_controller: Option<String>,
    /// Optional Bearer secret for `--http-controller`.
    #[arg(long, value_name = "TOKEN")]
    pub secret: Option<String>,
}

#[derive(clap::Args)]
pub(crate) struct TraceArgs {
    /// Target hostname or IP literal to trace (optional when `--id` is supplied in live mode).
    pub target: Option<String>,
    /// Trace an active live connection by numeric session ID.
    #[arg(long, value_name = "CONN_ID", conflicts_with = "profile")]
    pub id: Option<u64>,
    /// Offline static profile path (`origin: "offline_profile"`).
    #[arg(
        long,
        conflicts_with_all = ["control", "http_controller", "secret", "id"]
    )]
    pub profile: Option<PathBuf>,
    #[arg(long, default_value = "clash")]
    pub format: String,
    #[command(flatten)]
    pub controller: ControllerArgs,
    #[arg(long)]
    pub ip: Option<IpAddr>,
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(long)]
    pub network: Option<String>,
    #[arg(long)]
    pub process: Option<String>,
    /// Optional base directory for local `rule-providers` files (offline mode).
    #[arg(long, value_name = "DIR")]
    pub rule_set_dir: Option<PathBuf>,
    /// Optional GeoIP CIDR dataset (`.json` or `.yaml`, offline mode).
    #[arg(long, value_name = "FILE")]
    pub geoip: Option<PathBuf>,
    /// Optional Geosite domain dataset (`.json` or `.yaml`, offline mode).
    #[arg(long, value_name = "FILE")]
    pub geosite: Option<PathBuf>,
    /// Emit structured Contract v2 JSON instead of human-readable instrument output.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct StatusArgs {
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Emit full Contract v2 runtime snapshot JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ModeArgs {
    /// Target routing mode (`rule`, `global`, or `direct`); prints current mode when omitted.
    pub mode: Option<String>,
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct GroupsArgs {
    /// Target policy group name when paired with `--select <MEMBER>`.
    #[arg(long)]
    pub group: Option<String>,
    /// Switch group selection (`--select <GROUP> <MEMBER>` or `--group <GROUP> --select <MEMBER>`).
    #[arg(long, num_args = 1..=2, value_names = ["GROUP_OR_MEMBER", "MEMBER"])]
    pub select: Option<Vec<String>>,
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct NodesArgs {
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum ConnectionSort {
    #[default]
    Rate,
    Download,
    Upload,
    Age,
}

#[derive(clap::Args)]
pub(crate) struct ConnectionsArgs {
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Case-insensitive substring filter over host, IP, rule, protocol, or chain.
    #[arg(long)]
    pub filter: Option<String>,
    /// Sort order for active connections.
    #[arg(long, value_enum, default_value_t = ConnectionSort::Rate)]
    pub sort: ConnectionSort,
    /// Terminate a single active connection by ID.
    #[arg(long, value_name = "ID", conflicts_with = "close_all")]
    pub close: Option<u64>,
    /// Terminate all active connections.
    #[arg(long, conflicts_with = "close")]
    pub close_all: bool,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct TrafficArgs {
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ProfileDiffArgs {
    #[arg(long, value_name = "PATH")]
    pub old: PathBuf,
    #[arg(long, value_name = "PATH")]
    pub new: PathBuf,
    #[arg(long, default_value = "clash")]
    pub old_format: String,
    #[arg(long, default_value = "clash")]
    pub new_format: String,
    /// Sample destination hostnames or IPs to compare across both profiles (repeatable).
    #[arg(long = "target", value_name = "HOST_OR_IP")]
    pub target: Vec<String>,
    /// Emit structured Contract v2 JSON diff.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct LatencyArgs {
    /// Static profile path (when omitted, probes through `--control` or `--http-controller`).
    #[arg(long, conflicts_with_all = ["control", "http_controller", "secret"])]
    pub profile: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "clash")]
    pub format: Format,
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Specific proxy node or group name; probes all proxy nodes when omitted.
    #[arg(long)]
    pub proxy: Option<String>,
    #[arg(long, default_value = "https://www.gstatic.com/generate_204")]
    pub url: String,
    /// Optional HTTP(S) endpoint returning exit IP / country / ASN metadata through the target.
    #[arg(long)]
    pub exit_url: Option<String>,
    #[arg(long, default_value_t = 5000)]
    pub timeout_ms: u64,
    #[arg(long)]
    pub tls_ca_cert: Option<PathBuf>,
    /// Format output as an aligned human-readable table instead of default JSON.
    #[arg(long, conflicts_with = "json")]
    pub human: bool,
    /// Explicitly request JSON output (default when `--human` is omitted).
    #[arg(long, conflicts_with = "human")]
    pub json: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum LiveClient {
    ControlSocket(SocketAddr),
    HttpController {
        addr: SocketAddr,
        secret: Option<String>,
    },
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn parse_http_controller_endpoint(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty --http-controller address".into());
    }
    let without_scheme = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else if trimmed.contains("://") {
        return Err("--http-controller only supports loopback http:// or IP:PORT".into());
    } else {
        trimmed
    };
    let authority = without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .trim();
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err("HTTP controller requires a loopback address and non-zero port".into());
        }
        return Ok(addr);
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.eq_ignore_ascii_case("localhost") {
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 {
                    return Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
                }
            }
        }
    }
    Err(
        "invalid --http-controller endpoint; expected loopback IP:PORT or http://127.0.0.1:PORT"
            .into(),
    )
}

impl LiveClient {
    pub(crate) fn from_args(args: &ControllerArgs) -> Result<Self, String> {
        match (args.control, args.http_controller.as_deref()) {
            (Some(addr), None) => {
                if !addr.ip().is_loopback() || addr.port() == 0 {
                    return Err(
                        "control socket requires a loopback address and non-zero port".into(),
                    );
                }
                Ok(Self::ControlSocket(addr))
            }
            (None, Some(raw)) => {
                let addr = parse_http_controller_endpoint(raw)?;
                Ok(Self::HttpController {
                    addr,
                    secret: args.secret.clone(),
                })
            }
            (Some(_), Some(_)) => {
                Err("specify either --control or --http-controller, not both".into())
            }
            (None, None) => Err(
                "live runtime command requires --control <IP:PORT> or --http-controller <ADDR>"
                    .into(),
            ),
        }
    }

    #[cfg_attr(target_os = "ios", allow(dead_code))]
    pub(crate) fn endpoint_label(&self) -> String {
        match self {
            Self::ControlSocket(addr) => format!("ctrl://{addr}"),
            Self::HttpController { addr, .. } => format!("http://{addr}"),
        }
    }

    async fn control_call(
        addr: SocketAddr,
        payload: &Value,
        wait: Duration,
    ) -> Result<Value, String> {
        timeout(wait, async move {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| format!("cannot connect to control socket {addr}: {e}"))?;
            let (reader, mut writer) = stream.into_split();
            let mut line = payload.to_string();
            line.push('\n');
            writer
                .write_all(line.as_bytes())
                .await
                .map_err(|e| format!("control socket write failed: {e}"))?;
            let _ = writer.shutdown().await;

            let mut bytes = Vec::new();
            BufReader::new(reader.take(MAX_CTRL_RESPONSE_BYTES + 1))
                .read_until(b'\n', &mut bytes)
                .await
                .map_err(|e| format!("control socket read failed: {e}"))?;
            if bytes.is_empty() {
                return Err("control socket closed without response".into());
            }
            if bytes.len() as u64 > MAX_CTRL_RESPONSE_BYTES {
                return Err("control socket response exceeded size limit".into());
            }
            serde_json::from_slice(&bytes)
                .map_err(|e| format!("invalid JSON from control socket: {e}"))
        })
        .await
        .map_err(|_| "control socket request timed out".to_string())?
    }

    async fn http_call(
        addr: SocketAddr,
        secret: Option<&str>,
        method: &str,
        path_and_query: &str,
        body: Option<&Value>,
        wait: Duration,
    ) -> Result<(u16, Value), String> {
        timeout(wait, async move {
            let mut stream = TcpStream::connect(addr)
                .await
                .map_err(|e| format!("cannot connect to HTTP controller {addr}: {e}"))?;
            let body_str = body.map(Value::to_string).unwrap_or_default();
            let auth_hdr = match secret {
                Some(tok) if !tok.is_empty() => format!("Authorization: Bearer {tok}\r\n"),
                _ => String::new(),
            };
            let content_type = if body.is_some() {
                "Content-Type: application/json\r\n"
            } else {
                ""
            };
            let req = format!(
                "{method} {path_and_query} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}{content_type}Connection: close\r\nContent-Length: {}\r\n\r\n{body_str}",
                body_str.len()
            );
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| format!("HTTP controller write failed: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("HTTP controller flush failed: {e}"))?;

            let mut raw = Vec::new();
            (&mut stream)
                .take(MAX_CTRL_RESPONSE_BYTES + 1)
                .read_to_end(&mut raw)
                .await
                .map_err(|e| format!("HTTP controller read failed: {e}"))?;
            if raw.len() as u64 > MAX_CTRL_RESPONSE_BYTES {
                return Err("HTTP controller response exceeded size limit".into());
            }
            let text = std::str::from_utf8(&raw)
                .map_err(|_| "HTTP controller returned non-UTF-8 response".to_string())?;
            let Some((head, resp_body)) = text.split_once("\r\n\r\n") else {
                return Err("malformed HTTP controller response".into());
            };
            let status_line = head.lines().next().unwrap_or_default();
            let code: u16 = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|c| c.parse().ok())
                .ok_or_else(|| "invalid HTTP status line from controller".to_string())?;
            let parsed = if resp_body.trim().is_empty() {
                Value::Null
            } else {
                serde_json::from_str(resp_body)
                    .map_err(|e| format!("invalid JSON from HTTP controller: {e}"))?
            };
            if code == 401 {
                return Err("HTTP controller returned 401 Unauthorized (check --secret)".into());
            }
            Ok((code, parsed))
        })
        .await
        .map_err(|_| "HTTP controller request timed out".to_string())?
    }

    pub(crate) async fn snapshot_value_with_timeout(
        &self,
        wait: Duration,
    ) -> Result<Value, String> {
        match self {
            Self::ControlSocket(addr) => {
                let resp = Self::control_call(*addr, &json!({"op": "snapshot"}), wait).await?;
                if resp.get("ok") == Some(&Value::Bool(false)) {
                    let msg = resp["error"].as_str().unwrap_or("snapshot failed");
                    return Err(msg.to_owned());
                }
                Ok(resp)
            }
            Self::HttpController { addr, secret } => {
                let (code, body) =
                    Self::http_call(*addr, secret.as_deref(), "GET", "/v2/snapshot", None, wait)
                        .await?;
                if code != 200 {
                    let msg = body["message"].as_str().unwrap_or("unexpected HTTP status");
                    return Err(format!("GET /v2/snapshot failed ({code}): {msg}"));
                }
                Ok(body)
            }
        }
    }

    pub(crate) async fn snapshot(&self) -> Result<Value, String> {
        self.snapshot_value_with_timeout(DEFAULT_CTRL_TIMEOUT).await
    }

    #[cfg_attr(target_os = "ios", allow(dead_code))]
    pub(crate) async fn snapshot_with_timeout(
        &self,
        wait: Duration,
    ) -> Result<cn_client::RuntimeSnapshotV2, String> {
        let val = self.snapshot_value_with_timeout(wait).await?;
        let snap: cn_client::RuntimeSnapshotV2 = serde_json::from_value(val)
            .map_err(|e| format!("invalid RuntimeSnapshotV2 payload: {e}"))?;
        if snap.schema_version != cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported snapshot schema_version {} (expected {})",
                snap.schema_version,
                cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION
            ));
        }
        Ok(snap)
    }

    #[cfg_attr(target_os = "ios", allow(dead_code))]
    pub(crate) async fn snapshot_typed(&self) -> Result<cn_client::RuntimeSnapshotV2, String> {
        self.snapshot_with_timeout(DEFAULT_CTRL_TIMEOUT).await
    }

    pub(crate) async fn trace(
        &self,
        target: Option<&str>,
        ip: Option<IpAddr>,
        port: Option<u16>,
        network: Option<&str>,
        process: Option<&str>,
        conn_id: Option<u64>,
    ) -> Result<Value, String> {
        match self {
            Self::ControlSocket(addr) => {
                let payload = json!({
                    "op": "trace",
                    "target": target.unwrap_or(""),
                    "ip": ip.map(|v| v.to_string()),
                    "port": port,
                    "network": network,
                    "process": process,
                    "id": conn_id,
                });
                Self::control_call(*addr, &payload, DEFAULT_CTRL_TIMEOUT).await
            }
            Self::HttpController { addr, secret } => {
                let mut params = Vec::new();
                if let Some(t) = target {
                    if !t.is_empty() {
                        params.push(format!("target={}", percent_encode_component(t)));
                    }
                }
                if let Some(addr_ip) = ip {
                    params.push(format!(
                        "ip={}",
                        percent_encode_component(&addr_ip.to_string())
                    ));
                }
                if let Some(p) = port {
                    params.push(format!("port={p}"));
                }
                if let Some(net) = network {
                    params.push(format!("network={}", percent_encode_component(net)));
                }
                if let Some(proc_name) = process {
                    params.push(format!("process={}", percent_encode_component(proc_name)));
                }
                if let Some(id) = conn_id {
                    params.push(format!("id={id}"));
                }
                let path = if params.is_empty() {
                    "/v2/trace".to_string()
                } else {
                    format!("/v2/trace?{}", params.join("&"))
                };
                let (code, body) = Self::http_call(
                    *addr,
                    secret.as_deref(),
                    "GET",
                    &path,
                    None,
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if code != 200 {
                    let msg = body["message"].as_str().unwrap_or("trace request failed");
                    return Err(format!("GET /v2/trace failed ({code}): {msg}"));
                }
                Ok(body)
            }
        }
    }

    #[cfg_attr(target_os = "ios", allow(dead_code))]
    pub(crate) async fn trace_typed(
        &self,
        target: Option<&str>,
        ip: Option<IpAddr>,
        port: Option<u16>,
        network: Option<&str>,
        process: Option<&str>,
        conn_id: Option<u64>,
    ) -> Result<cn_client::RouteTraceV2, String> {
        let val = self
            .trace(target, ip, port, network, process, conn_id)
            .await?;
        serde_json::from_value(val).map_err(|e| format!("invalid RouteTraceV2 payload: {e}"))
    }

    pub(crate) async fn set_mode(&self, mode: &str) -> Result<(), String> {
        match self {
            Self::ControlSocket(addr) => {
                let resp = Self::control_call(
                    *addr,
                    &json!({"op": "set_mode", "mode": mode}),
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if resp["ok"] != true {
                    return Err(resp["error"]
                        .as_str()
                        .unwrap_or("failed to switch mode")
                        .to_owned());
                }
                Ok(())
            }
            Self::HttpController { addr, secret } => {
                let (code, body) = Self::http_call(
                    *addr,
                    secret.as_deref(),
                    "PATCH",
                    "/configs",
                    Some(&json!({"mode": mode})),
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if code != 204 && code != 200 {
                    let msg = body["message"].as_str().unwrap_or("failed to switch mode");
                    return Err(format!("PATCH /configs failed ({code}): {msg}"));
                }
                Ok(())
            }
        }
    }

    pub(crate) async fn select_group(&self, group: &str, member: &str) -> Result<(), String> {
        match self {
            Self::ControlSocket(addr) => {
                let resp = Self::control_call(
                    *addr,
                    &json!({"op": "select", "group": group, "member": member}),
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if resp["ok"] != true {
                    return Err(resp["error"]
                        .as_str()
                        .unwrap_or("failed to select group member")
                        .to_owned());
                }
                Ok(())
            }
            Self::HttpController { addr, secret } => {
                let path = format!("/proxies/{}", percent_encode_component(group));
                let (code, body) = Self::http_call(
                    *addr,
                    secret.as_deref(),
                    "PUT",
                    &path,
                    Some(&json!({"name": member})),
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if code != 204 && code != 200 {
                    let msg = body["message"]
                        .as_str()
                        .unwrap_or("failed to select group member");
                    return Err(format!("PUT {path} failed ({code}): {msg}"));
                }
                Ok(())
            }
        }
    }

    pub(crate) async fn close_connection(&self, id: u64) -> Result<(), String> {
        match self {
            Self::ControlSocket(addr) => {
                let resp = Self::control_call(
                    *addr,
                    &json!({"op": "close_connection", "id": id}),
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if resp["ok"] != true {
                    return Err(resp["error"]
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("connection {id} not found")));
                }
                Ok(())
            }
            Self::HttpController { addr, secret } => {
                let path = format!("/connections/{id}");
                let (code, body) = Self::http_call(
                    *addr,
                    secret.as_deref(),
                    "DELETE",
                    &path,
                    None,
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if code != 204 && code != 200 {
                    let msg = body["message"].as_str().unwrap_or("connection not found");
                    return Err(format!("DELETE {path} failed ({code}): {msg}"));
                }
                Ok(())
            }
        }
    }

    pub(crate) async fn close_all_connections(&self) -> Result<Option<u64>, String> {
        match self {
            Self::ControlSocket(addr) => {
                let resp = Self::control_call(
                    *addr,
                    &json!({"op": "close_connection", "all": true}),
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if resp["ok"] != true {
                    return Err(resp["error"]
                        .as_str()
                        .unwrap_or("failed to close connections")
                        .to_owned());
                }
                Ok(resp["closed"].as_u64())
            }
            Self::HttpController { addr, secret } => {
                let (code, body) = Self::http_call(
                    *addr,
                    secret.as_deref(),
                    "DELETE",
                    "/connections",
                    None,
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if code != 204 && code != 200 {
                    let msg = body["message"]
                        .as_str()
                        .unwrap_or("failed to close connections");
                    return Err(format!("DELETE /connections failed ({code}): {msg}"));
                }
                Ok(None)
            }
        }
    }

    pub(crate) async fn probe(
        &self,
        target: Option<&str>,
        url: &str,
        exit_url: Option<&str>,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        let wait = Duration::from_millis(timeout_ms.saturating_mul(4).max(12_000));
        match self {
            Self::ControlSocket(addr) => {
                let payload = json!({
                    "op": "probe",
                    "target": target,
                    "url": url,
                    "exit_url": exit_url,
                    "timeout_ms": timeout_ms,
                });
                Self::control_call(*addr, &payload, wait).await
            }
            Self::HttpController { addr, secret } => {
                let payload = json!({
                    "target": target,
                    "url": url,
                    "exit_url": exit_url,
                    "timeout_ms": timeout_ms,
                });
                let (code, body) = Self::http_call(
                    *addr,
                    secret.as_deref(),
                    "POST",
                    "/v2/probe",
                    Some(&payload),
                    wait,
                )
                .await?;
                if code != 200 {
                    let msg = body["message"].as_str().unwrap_or("probe failed");
                    return Err(format!("POST /v2/probe failed ({code}): {msg}"));
                }
                Ok(body)
            }
        }
    }
}

pub(crate) fn block_on_cli<F: std::future::Future>(fut: F) -> Result<F::Output, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
        .map(|rt| rt.block_on(fut))
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", b / GIB)
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", b / MIB)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub(crate) fn format_rate(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}

pub(crate) fn format_age_ms(age_ms: u64) -> String {
    if age_ms < 1_000 {
        format!("{age_ms}ms")
    } else if age_ms < 60_000 {
        format!("{:.1}s", (age_ms as f64) / 1000.0)
    } else if age_ms < 3_600_000 {
        format!("{}m{}s", age_ms / 60_000, (age_ms % 60_000) / 1000)
    } else {
        format!("{}h{}m", age_ms / 3_600_000, (age_ms % 3_600_000) / 60_000)
    }
}

fn opt_ms(v: &Value) -> String {
    match v.as_u64() {
        Some(ms) => format!("{ms}ms"),
        None => "-".to_string(),
    }
}

pub(crate) fn sparkline(values: &[u64]) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if values.is_empty() {
        return "(no samples yet)".to_string();
    }
    let max = values.iter().copied().max().unwrap_or(0);
    if max == 0 {
        return std::iter::repeat('▁').take(values.len()).collect();
    }
    values
        .iter()
        .map(|&v| {
            let idx = ((v.saturating_mul(7)) / max) as usize;
            BARS[idx.min(7)]
        })
        .collect()
}

pub(crate) fn write_stdout(text: &str) -> Result<(), String> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

pub(crate) fn run_trace(args: TraceArgs) -> Result<Option<Value>, String> {
    let has_live = args.controller.control.is_some() || args.controller.http_controller.is_some();
    if !has_live && args.profile.is_none() {
        return Err(
            "specify either --profile <PATH> (offline) or --control / --http-controller (live)"
                .into(),
        );
    }

    let doc = if let Some(profile_path) = &args.profile {
        let Some(dest) = args.target.as_deref() else {
            return Err("offline `cn trace --profile` requires <TARGET>".into());
        };
        let literal = dest.parse::<IpAddr>().ok();
        if literal.is_some() && args.ip.is_some() && literal != args.ip {
            let err_doc = json!({
                "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                "origin": "offline_profile",
                "status": "error",
                "error": { "category": "invalid_query" }
            });
            if args.json {
                return Ok(Some(err_doc));
            }
            return Err("conflicting destination IP addresses".into());
        }
        let q = Query {
            domain: literal.is_none().then_some(dest),
            destination: literal.or(args.ip),
            dst_port: args.port,
            process_name: args.process.as_deref(),
            network: args.network.as_deref(),
            ..Query::default()
        };
        let bytes = profile_bytes(profile_path)?;
        cn_client::trace_offline_with_assets(
            &args.format,
            &bytes,
            &q,
            args.rule_set_dir.as_deref(),
            args.geoip.as_deref(),
            args.geosite.as_deref(),
        )
    } else {
        if args.target.is_none() && args.id.is_none() {
            return Err("live `cn trace` requires <TARGET> or `--id <CONN_ID>`".into());
        }
        let client = LiveClient::from_args(&args.controller)?;
        block_on_cli(client.trace(
            args.target.as_deref(),
            args.ip,
            args.port,
            args.network.as_deref(),
            args.process.as_deref(),
            args.id,
        ))??
    };

    if args.json {
        return Ok(Some(doc));
    }
    if doc["status"] == "error" {
        let cat = doc["error"]["category"].as_str().unwrap_or("trace_failed");
        return Err(format!("trace failed: {cat}"));
    }

    let origin = doc["origin"].as_str().unwrap_or("offline_profile");
    let badge = if origin == "live_runtime" {
        "[OBSERVED / 已观测]"
    } else {
        "[ESTIMATED / 预计]"
    };

    let mut buf = String::new();
    buf.push_str(&format!("Route Trace {badge}\n"));
    buf.push_str(&format!("  {:<16} {}\n", "Origin:", origin));
    if let Some(pid) = doc["profile_id"].as_str() {
        let short = &pid[..12.min(pid.len())];
        buf.push_str(&format!("  {:<16} {short}...\n", "Profile SHA256:"));
    }
    let input = &doc["input"];
    let mut target_desc = input["target"].as_str().unwrap_or("-").to_owned();
    if let Some(p) = input["port"].as_u64() {
        target_desc.push_str(&format!(":{p}"));
    }
    if let Some(net) = input["network"].as_str() {
        target_desc.push_str(&format!(" ({net})"));
    }
    if let Some(cid) = input["connection_id"].as_u64() {
        target_desc.push_str(&format!(" [conn #{cid}]"));
    }
    buf.push_str(&format!("  {:<16} {target_desc}\n", "Input:"));
    buf.push_str(&format!(
        "  {:<16} {}\n",
        "Routing Mode:",
        doc["mode"].as_str().unwrap_or("-")
    ));

    let dns = &doc["dns_step"];
    let mut dns_desc = dns["status"].as_str().unwrap_or("-").to_owned();
    if let Some(rec) = dns["recovered_domain"].as_str() {
        dns_desc.push_str(&format!(" (recovered={rec})"));
    }
    if let Some(fip) = dns["mapped_fake_ip"].as_str() {
        dns_desc.push_str(&format!(" (fake_ip={fip})"));
    }
    if let Some(rip) = dns["resolved_ip"].as_str() {
        dns_desc.push_str(&format!(" (ip={rip})"));
    }
    buf.push_str(&format!("  {:<16} {dns_desc}\n", "DNS Step:"));

    let rule = &doc["rule_step"];
    let rule_status = rule["status"].as_str().unwrap_or("-");
    let rule_desc = match rule_status {
        "matched" => format!(
            "{}[{}] -> {}",
            rule["kind"].as_str().unwrap_or("RULE"),
            rule["rule_index"]
                .as_u64()
                .map(|i| i.to_string())
                .unwrap_or_else(|| "?".into()),
            rule["target"].as_str().unwrap_or("-")
        ),
        "needs_address" => format!(
            "needs_address at rule #{}",
            rule["rule_index"].as_u64().unwrap_or(0)
        ),
        "bypassed_by_mode" => format!(
            "bypassed_by_mode -> {}",
            rule["target"].as_str().unwrap_or("-")
        ),
        other => other.to_owned(),
    };
    buf.push_str(&format!("  {:<16} {rule_desc}\n", "Rule Step:"));

    if let Some(ghops) = doc["group_hops"].as_array() {
        if ghops.is_empty() {
            buf.push_str(&format!("  {:<16} (direct target)\n", "Group Hops:"));
        } else {
            let formatted: Vec<String> = ghops
                .iter()
                .map(|g| {
                    format!(
                        "{} ({}) -> {}",
                        g["group"].as_str().unwrap_or("?"),
                        g["kind"].as_str().unwrap_or("?"),
                        g["selected"].as_str().unwrap_or("?")
                    )
                })
                .collect();
            buf.push_str(&format!(
                "  {:<16} {}\n",
                "Group Hops:",
                formatted.join(" => ")
            ));
        }
    }

    if let Some(ochain) = doc["outbound_chain"].as_array() {
        if ochain.is_empty() {
            buf.push_str(&format!("  {:<16} (none)\n", "Outbound Chain:"));
        } else {
            let hops: Vec<String> = ochain
                .iter()
                .map(|h| {
                    let name = h["node"].as_str().unwrap_or("?");
                    let proto = h["protocol"].as_str().unwrap_or("?");
                    let mut extras = Vec::new();
                    extras.push(proto.to_owned());
                    if let Some(healthy) = h["healthy"].as_bool() {
                        extras.push(if healthy { "healthy" } else { "unhealthy" }.to_owned());
                    }
                    if let Some(rtt) = h["rtt_ms"].as_u64() {
                        extras.push(format!("rtt={rtt}ms"));
                    }
                    format!("{name} [{}]", extras.join(", "))
                })
                .collect();
            buf.push_str(&format!(
                "  {:<16} {}\n",
                "Outbound Chain:",
                hops.join(" -> ")
            ));
        }
    }

    buf.push_str(&format!(
        "  {:<16} {}\n",
        "Final Action:",
        doc["final_action"]
            .as_str()
            .unwrap_or("unresolved")
            .to_ascii_uppercase()
    ));

    write_stdout(&buf)?;
    Ok(None)
}

pub(crate) fn run_status(args: StatusArgs) -> Result<Option<Value>, String> {
    let client = LiveClient::from_args(&args.controller)?;
    let snap = block_on_cli(client.snapshot())??;
    if args.json {
        return Ok(Some(snap));
    }

    let sampled = snap["sampled_unix_ms"].as_u64().unwrap_or(0);
    let takeover = &snap["takeover"];
    let traffic = &snap["traffic"];
    let counts = &snap["counts"];

    let listen_desc = if takeover["proxy_listening"] == true {
        takeover["listen_addr"].as_str().unwrap_or("listening")
    } else {
        "off"
    };
    let tun_desc = if takeover["tun_active"] == true {
        "active"
    } else {
        "off"
    };
    let dns_desc = if takeover["dns_enabled"] == true {
        "enabled"
    } else {
        "off"
    };
    let fake_desc = if let Some(pool) = takeover["fake_ip_pool"].as_object() {
        format!(
            "v4 {}/{} | v6 {}/{}",
            pool.get("ipv4_used").and_then(Value::as_u64).unwrap_or(0),
            pool.get("ipv4_capacity")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            pool.get("ipv6_used").and_then(Value::as_u64).unwrap_or(0),
            pool.get("ipv6_capacity")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        )
    } else {
        "disabled".to_string()
    };

    let mut buf = String::new();
    buf.push_str("ClashNext Runtime Status [OBSERVED / 已观测]\n");
    buf.push_str(&format!(
        "  {:<16} {:<14} {:<14} {}\n",
        "Mode:",
        snap["mode"].as_str().unwrap_or("-"),
        "Engine:",
        snap["engine"].as_str().unwrap_or("-")
    ));
    buf.push_str(&format!(
        "  {:<16} {:<14} {:<14} {}\n",
        "Proxy Listener:", listen_desc, "TUN Stack:", tun_desc
    ));
    buf.push_str(&format!(
        "  {:<16} {:<14} {:<14} {}\n",
        "DNS Takeover:",
        dns_desc,
        "Scope:",
        takeover["network_scope"].as_str().unwrap_or("-")
    ));
    buf.push_str(&format!(
        "  {:<16} {:<14} {:<14} {}\n",
        "Rules Loaded:",
        snap["rule_count"].as_u64().unwrap_or(0),
        "Fake-IP Pool:",
        fake_desc
    ));
    buf.push_str(&format!(
        "  {:<16} up {:<11} down {:<11} (total ↑ {} / ↓ {})\n",
        "Traffic:",
        format_rate(traffic["up_bps"].as_u64().unwrap_or(0)),
        format_rate(traffic["down_bps"].as_u64().unwrap_or(0)),
        format_bytes(traffic["bytes_uploaded"].as_u64().unwrap_or(0)),
        format_bytes(traffic["bytes_downloaded"].as_u64().unwrap_or(0)),
    ));
    buf.push_str(&format!(
        "  {:<16} active={} total={} direct={} proxied={} rejected={}\n",
        "Connections:",
        counts["active_connections"].as_u64().unwrap_or(0),
        counts["total_connections"].as_u64().unwrap_or(0),
        counts["direct_connections"].as_u64().unwrap_or(0),
        counts["proxied_connections"].as_u64().unwrap_or(0),
        counts["rejected_connections"].as_u64().unwrap_or(0),
    ));

    if let Some(events) = snap["events"].as_array() {
        if !events.is_empty() {
            buf.push_str("\nRecent Events:\n");
            buf.push_str(&format!(
                "  {:<6} {:<10} {:<18} {:<20} {}\n",
                "SEQ", "AGE", "KIND", "SUBJECT", "DETAIL"
            ));
            let start = events.len().saturating_sub(10);
            for ev in &events[start..] {
                let seq = ev["seq"].as_u64().unwrap_or(0);
                let ts = ev["unix_ms"].as_u64().unwrap_or(sampled);
                let age = format_age_ms(sampled.saturating_sub(ts));
                let kind = ev["kind"].as_str().unwrap_or("-");
                let subj = ev["subject"].as_str().unwrap_or("-");
                let detail = ev["detail"].as_str().unwrap_or("-");
                buf.push_str(&format!(
                    "  {:<6} {:<10} {:<18} {:<20} {}\n",
                    seq, age, kind, subj, detail
                ));
            }
        }
    }

    write_stdout(&buf)?;
    Ok(None)
}

pub(crate) fn run_mode(args: ModeArgs) -> Result<Option<Value>, String> {
    let client = LiveClient::from_args(&args.controller)?;
    block_on_cli(async {
        let before = client.snapshot().await?;
        let prev_mode = before["mode"].as_str().unwrap_or("rule").to_owned();
        let Some(raw_next) = args.mode.as_deref() else {
            if args.json {
                return Ok(Some(json!({
                    "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                    "origin": "live_runtime",
                    "status": "ok",
                    "mode": prev_mode,
                    "changed": false,
                })));
            }
            write_stdout(&format!("Routing Mode: {prev_mode}\n"))?;
            return Ok(None);
        };

        let normalized = if raw_next.eq_ignore_ascii_case("rule") {
            "rule"
        } else if raw_next.eq_ignore_ascii_case("global") {
            "global"
        } else if raw_next.eq_ignore_ascii_case("direct") {
            "direct"
        } else {
            return Err("unsupported mode; expected `rule`, `global`, or `direct`".into());
        };

        client.set_mode(normalized).await?;
        let after = client.snapshot().await?;
        let cur_mode = after["mode"].as_str().unwrap_or(normalized).to_owned();
        if args.json {
            return Ok(Some(json!({
                "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                "origin": "live_runtime",
                "status": "ok",
                "previous_mode": prev_mode,
                "mode": cur_mode,
                "changed": prev_mode != cur_mode,
            })));
        }
        write_stdout(&format!("Routing Mode: {prev_mode} -> {cur_mode}\n"))?;
        Ok(None)
    })?
}

pub(crate) fn run_groups(args: GroupsArgs) -> Result<Option<Value>, String> {
    let selection_pair: Option<(String, String)> = match (&args.group, &args.select) {
        (None, None) => None,
        (Some(_), None) => {
            return Err("--group requires --select <MEMBER>".into());
        }
        (Some(g), Some(vals)) if vals.len() == 1 => Some((g.clone(), vals[0].clone())),
        (None, Some(vals)) if vals.len() == 2 => Some((vals[0].clone(), vals[1].clone())),
        _ => {
            return Err(
                "use either `--select <GROUP> <MEMBER>` or `--group <GROUP> --select <MEMBER>`"
                    .into(),
            );
        }
    };

    let client = LiveClient::from_args(&args.controller)?;
    block_on_cli(async {
        let selected_group = if let Some((ref grp, ref mem)) = selection_pair {
            client.select_group(grp, mem).await?;
            Some(grp.clone())
        } else {
            None
        };

        let snap = client.snapshot().await?;
        let groups_obj = snap["groups"].clone();
        let order: Vec<String> = snap["group_order"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_else(|| {
                groups_obj
                    .as_object()
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default()
            });

        if args.json {
            let selected_info = selected_group
                .as_deref()
                .and_then(|g| groups_obj.get(g).cloned());
            return Ok(Some(json!({
                "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                "origin": "live_runtime",
                "status": "ok",
                "selected": selected_info,
                "group_order": order,
                "groups": groups_obj,
            })));
        }

        let mut buf = String::new();
        if let Some(ref gname) = selected_group {
            let now = groups_obj
                .get(gname)
                .and_then(|g| g["now"].as_str())
                .unwrap_or("-");
            buf.push_str(&format!("Selected: {gname} -> {now}\n\n"));
        }
        buf.push_str(&format!(
            "{:<22} {:<14} {:<22} {:<8} {}\n",
            "GROUP", "KIND", "SELECTED (NOW)", "MEMBERS", "PROXIES"
        ));
        for gname in &order {
            let Some(g) = groups_obj.get(gname) else {
                continue;
            };
            let kind = g["kind"].as_str().unwrap_or("-");
            let now = g["now"].as_str().unwrap_or("-");
            let all_vec: Vec<&str> = g["all"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            buf.push_str(&format!(
                "{:<22} {:<14} {:<22} {:<8} {}\n",
                gname,
                kind,
                now,
                all_vec.len(),
                all_vec.join(", ")
            ));
        }
        write_stdout(&buf)?;
        Ok(None)
    })?
}

pub(crate) fn run_nodes(args: NodesArgs) -> Result<Option<Value>, String> {
    let client = LiveClient::from_args(&args.controller)?;
    let snap = block_on_cli(client.snapshot())??;
    let sampled_ms = snap["sampled_unix_ms"].as_u64().unwrap_or(0);

    if args.json {
        return Ok(Some(json!({
            "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
            "origin": "live_runtime",
            "status": "ok",
            "sampled_unix_ms": sampled_ms,
            "nodes": snap["nodes"],
        })));
    }

    let mut buf = String::new();
    buf.push_str(&format!(
        "{:<18} {:<10} {:<8} {:<9} {:<10} {:<9} {:<9} {:<18} {:<9} {}\n",
        "NODE",
        "PROTO",
        "HEALTH",
        "HS_RTT",
        "PROBE_RTT",
        "EWMA_RTT",
        "OK/FAIL",
        "LAST_ERR",
        "AGE",
        "EXIT_IP / ASN"
    ));

    if let Some(nodes_map) = snap["nodes"].as_object() {
        for (name, n) in nodes_map {
            let proto = n["protocol"].as_str().unwrap_or("-");
            let health = if n["healthy"] == true { "up" } else { "down" };
            let hs = opt_ms(&n["handshake_rtt_ms"]);
            let probe = opt_ms(&n["probe_rtt_ms"]);
            let ewma = opt_ms(&n["ewma_rtt_ms"]);
            let ok_fail = format!(
                "{}/{}",
                n["success_count"].as_u64().unwrap_or(0),
                n["failure_count"].as_u64().unwrap_or(0)
            );
            let last_err = n["last_error"].as_str().unwrap_or("-");
            let age = match n["last_sample_unix_ms"].as_u64() {
                Some(ts) => format_age_ms(sampled_ms.saturating_sub(ts)),
                None => "-".to_string(),
            };
            let exit_desc = if let Some(obs) = n["exit_observation"].as_object() {
                let ip = obs.get("exit_ip").and_then(Value::as_str).unwrap_or("-");
                let cc = obs
                    .get("country_code")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let asn = obs.get("asn").and_then(Value::as_str).unwrap_or("");
                let mut parts = vec![ip.to_owned()];
                if !cc.is_empty() {
                    parts.push(format!("[{cc}]"));
                }
                if !asn.is_empty() {
                    parts.push(asn.to_owned());
                }
                parts.join(" ")
            } else {
                "-".to_string()
            };

            buf.push_str(&format!(
                "{:<18} {:<10} {:<8} {:<9} {:<10} {:<9} {:<9} {:<18} {:<9} {}\n",
                name, proto, health, hs, probe, ewma, ok_fail, last_err, age, exit_desc
            ));
        }
    }

    write_stdout(&buf)?;
    Ok(None)
}

pub(crate) fn run_connections(args: ConnectionsArgs) -> Result<Option<Value>, String> {
    let client = LiveClient::from_args(&args.controller)?;
    block_on_cli(async {
        if let Some(close_id) = args.close {
            client.close_connection(close_id).await?;
            if args.json {
                return Ok(Some(json!({
                    "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                    "origin": "live_runtime",
                    "status": "ok",
                    "ok": true,
                    "closed_id": close_id,
                })));
            }
            write_stdout(&format!("Closed connection #{close_id}\n"))?;
            return Ok(None);
        }

        if args.close_all {
            let count = client.close_all_connections().await?;
            if args.json {
                return Ok(Some(json!({
                    "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                    "origin": "live_runtime",
                    "status": "ok",
                    "ok": true,
                    "closed_all": true,
                    "closed_count": count,
                })));
            }
            match count {
                Some(n) => write_stdout(&format!("Closed {n} active connection(s)\n"))?,
                None => write_stdout("Closed all active connections\n")?,
            }
            return Ok(None);
        }

        let snap = client.snapshot().await?;
        let sampled_ms = snap["sampled_unix_ms"].as_u64().unwrap_or(0);
        let mut conns: Vec<Value> = snap["connections"].as_array().cloned().unwrap_or_default();
        let total_active = conns.len();

        if let Some(ref needle_raw) = args.filter {
            let needle = needle_raw.to_ascii_lowercase();
            conns.retain(|c| {
                let id_str = c["id"].as_u64().unwrap_or(0).to_string();
                let host = c["host"].as_str().unwrap_or("").to_ascii_lowercase();
                let dip = c["destination_ip"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let rule = c["rule"].as_str().unwrap_or("").to_ascii_lowercase();
                let net = c["network"].as_str().unwrap_or("").to_ascii_lowercase();
                let chains: String = c["chains"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" ")
                            .to_ascii_lowercase()
                    })
                    .unwrap_or_default();
                id_str.contains(&needle)
                    || host.contains(&needle)
                    || dip.contains(&needle)
                    || rule.contains(&needle)
                    || net.contains(&needle)
                    || chains.contains(&needle)
            });
        }

        conns.sort_by(|a, b| {
            let a_id = a["id"].as_u64().unwrap_or(0);
            let b_id = b["id"].as_u64().unwrap_or(0);
            match args.sort {
                ConnectionSort::Rate => {
                    let a_rate = a["upload_bps"]
                        .as_u64()
                        .unwrap_or(0)
                        .saturating_add(a["download_bps"].as_u64().unwrap_or(0));
                    let b_rate = b["upload_bps"]
                        .as_u64()
                        .unwrap_or(0)
                        .saturating_add(b["download_bps"].as_u64().unwrap_or(0));
                    b_rate.cmp(&a_rate).then_with(|| a_id.cmp(&b_id))
                }
                ConnectionSort::Download => {
                    let a_dl = a["download"].as_u64().unwrap_or(0);
                    let b_dl = b["download"].as_u64().unwrap_or(0);
                    b_dl.cmp(&a_dl).then_with(|| a_id.cmp(&b_id))
                }
                ConnectionSort::Upload => {
                    let a_ul = a["upload"].as_u64().unwrap_or(0);
                    let b_ul = b["upload"].as_u64().unwrap_or(0);
                    b_ul.cmp(&a_ul).then_with(|| a_id.cmp(&b_id))
                }
                ConnectionSort::Age => {
                    let a_start = a["started_unix_ms"].as_u64().unwrap_or(u64::MAX);
                    let b_start = b["started_unix_ms"].as_u64().unwrap_or(u64::MAX);
                    a_start.cmp(&b_start).then_with(|| a_id.cmp(&b_id))
                }
            }
        });

        if args.json {
            return Ok(Some(json!({
                "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                "origin": "live_runtime",
                "status": "ok",
                "sampled_unix_ms": sampled_ms,
                "total_active": total_active,
                "connections": conns,
            })));
        }

        let mut buf = String::new();
        buf.push_str(&format!(
            "{:<6} {:<5} {:<28} {:<18} {:<20} {:<12} {:<12} {:<10} {:<10} {}\n",
            "ID",
            "NET",
            "DESTINATION",
            "RULE",
            "CHAIN",
            "UP_RATE",
            "DOWN_RATE",
            "UP_BYTES",
            "DOWN_BYTES",
            "AGE"
        ));
        for c in &conns {
            let id = c["id"].as_u64().unwrap_or(0);
            let net = c["network"].as_str().unwrap_or("tcp");
            let host = c["host"].as_str().unwrap_or("");
            let dip = c["destination_ip"].as_str().unwrap_or("");
            let dport = c["destination_port"].as_u64().unwrap_or(0);
            let target_host = if !host.is_empty() { host } else { dip };
            let dest = format!("{target_host}:{dport}");
            let rule = c["rule"].as_str().unwrap_or("-");
            let chain = c["chains"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" <- ")
                })
                .unwrap_or_default();
            let up_rate = format_rate(c["upload_bps"].as_u64().unwrap_or(0));
            let down_rate = format_rate(c["download_bps"].as_u64().unwrap_or(0));
            let up_tot = format_bytes(c["upload"].as_u64().unwrap_or(0));
            let down_tot = format_bytes(c["download"].as_u64().unwrap_or(0));
            let started = c["started_unix_ms"].as_u64().unwrap_or(sampled_ms);
            let age = format_age_ms(sampled_ms.saturating_sub(started));

            buf.push_str(&format!(
                "{:<6} {:<5} {:<28} {:<18} {:<20} {:<12} {:<12} {:<10} {:<10} {}\n",
                id, net, dest, rule, chain, up_rate, down_rate, up_tot, down_tot, age
            ));
        }

        write_stdout(&buf)?;
        Ok(None)
    })?
}

pub(crate) fn run_traffic(args: TrafficArgs) -> Result<Option<Value>, String> {
    let client = LiveClient::from_args(&args.controller)?;
    let snap = block_on_cli(client.snapshot())??;
    let t = &snap["traffic"];
    let up_bps = t["up_bps"].as_u64().unwrap_or(0);
    let down_bps = t["down_bps"].as_u64().unwrap_or(0);
    let up_tot = t["bytes_uploaded"].as_u64().unwrap_or(0);
    let down_tot = t["bytes_downloaded"].as_u64().unwrap_or(0);
    let history = t["history"].as_array().cloned().unwrap_or_default();

    if args.json {
        return Ok(Some(json!({
            "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
            "origin": "live_runtime",
            "status": "ok",
            "up_bps": up_bps,
            "down_bps": down_bps,
            "bytes_uploaded": up_tot,
            "bytes_downloaded": down_tot,
            "history": history,
        })));
    }

    let up_series: Vec<u64> = history
        .iter()
        .map(|s| s["up_bps"].as_u64().unwrap_or(0))
        .collect();
    let down_series: Vec<u64> = history
        .iter()
        .map(|s| s["down_bps"].as_u64().unwrap_or(0))
        .collect();

    let mut buf = String::new();
    buf.push_str("ClashNext Live Traffic [OBSERVED / 已观测]\n");
    buf.push_str(&format!(
        "  {:<18} {} ({up_bps} B/s)\n",
        "Upload Rate:",
        format_rate(up_bps)
    ));
    buf.push_str(&format!(
        "  {:<18} {} ({down_bps} B/s)\n",
        "Download Rate:",
        format_rate(down_bps)
    ));
    buf.push_str(&format!(
        "  {:<18} {} ({up_tot} B)\n",
        "Total Uploaded:",
        format_bytes(up_tot)
    ));
    buf.push_str(&format!(
        "  {:<18} {} ({down_tot} B)\n",
        "Total Downloaded:",
        format_bytes(down_tot)
    ));
    buf.push_str(&format!(
        "  {:<18} {}\n",
        "60s Up Sparkline:",
        sparkline(&up_series)
    ));
    buf.push_str(&format!(
        "  {:<18} {}\n",
        "60s Down Spark:",
        sparkline(&down_series)
    ));

    if !history.is_empty() {
        buf.push_str("\nRecent Samples:\n");
        buf.push_str(&format!(
            "  {:<14} {:<16} {}\n",
            "UNIX_SEC", "UP_RATE", "DOWN_RATE"
        ));
        let start = history.len().saturating_sub(10);
        for s in &history[start..] {
            buf.push_str(&format!(
                "  {:<14} {:<16} {}\n",
                s["unix_sec"].as_u64().unwrap_or(0),
                format_rate(s["up_bps"].as_u64().unwrap_or(0)),
                format_rate(s["down_bps"].as_u64().unwrap_or(0)),
            ));
        }
    }

    write_stdout(&buf)?;
    Ok(None)
}

pub(crate) fn run_profile_diff(args: ProfileDiffArgs) -> Result<Option<Value>, String> {
    let old_bytes = profile_bytes(&args.old)?;
    let new_bytes = profile_bytes(&args.new)?;
    let doc = cn_client::diff_profiles(
        &args.old_format,
        &old_bytes,
        &args.new_format,
        &new_bytes,
        &args.target,
    );

    if args.json {
        return Ok(Some(doc));
    }
    if doc["status"] == "error" {
        let cat = doc["error"]["category"].as_str().unwrap_or("diff_failed");
        return Err(format!("profile diff failed: {cat}"));
    }

    let old_id = doc["old_profile_id"].as_str().unwrap_or("-");
    let new_id = doc["new_profile_id"].as_str().unwrap_or("-");
    let old_short = &old_id[..12.min(old_id.len())];
    let new_short = &new_id[..12.min(new_id.len())];

    let mut buf = String::new();
    buf.push_str("Profile Diff [ESTIMATED / 预计]\n");
    buf.push_str(&format!(
        "  {:<16} {old_short}... -> {new_short}...\n",
        "Profile SHA256:"
    ));
    buf.push_str(&format!(
        "  {:<16} {} -> {}{}\n",
        "Routing Mode:",
        doc["old_mode"].as_str().unwrap_or("-"),
        doc["new_mode"].as_str().unwrap_or("-"),
        if doc["mode_changed"] == true {
            " (CHANGED)"
        } else {
            ""
        }
    ));

    let nodes = &doc["nodes"];
    let n_add = nodes["added"].as_array().map(Vec::len).unwrap_or(0);
    let n_rem = nodes["removed"].as_array().map(Vec::len).unwrap_or(0);
    let n_chg = nodes["changed"].as_array().map(Vec::len).unwrap_or(0);
    let n_unc = nodes["unchanged_count"].as_u64().unwrap_or(0);
    buf.push_str(&format!(
        "  {:<16} +{n_add} added, -{n_rem} removed, ~{n_chg} changed, ={n_unc} unchanged\n",
        "Nodes:"
    ));

    let groups = &doc["groups"];
    let g_add = groups["added"].as_array().map(Vec::len).unwrap_or(0);
    let g_rem = groups["removed"].as_array().map(Vec::len).unwrap_or(0);
    let g_chg = groups["changed"].as_array().map(Vec::len).unwrap_or(0);
    let g_unc = groups["unchanged_count"].as_u64().unwrap_or(0);
    buf.push_str(&format!(
        "  {:<16} +{g_add} added, -{g_rem} removed, ~{g_chg} changed, ={g_unc} unchanged\n",
        "Groups:"
    ));

    let rules = &doc["rules"];
    buf.push_str(&format!(
        "  {:<16} {} -> {} (equal={}, order_changed={})\n",
        "Rules:",
        rules["old_count"].as_u64().unwrap_or(0),
        rules["new_count"].as_u64().unwrap_or(0),
        rules["equal"].as_bool().unwrap_or(false),
        rules["order_changed"].as_bool().unwrap_or(false),
    ));

    if let Some(changes) = doc["target_changes"].as_array() {
        buf.push_str(&format!(
            "\nSample Target Changes ({} changed / {} evaluated):\n",
            changes.len(),
            doc["evaluated_targets"].as_u64().unwrap_or(0)
        ));
        if !changes.is_empty() {
            buf.push_str(&format!(
                "  {:<24} {:<28} {}\n",
                "TARGET", "OLD ROUTE", "NEW ROUTE"
            ));
            for ch in changes {
                let target = ch["target"].as_str().unwrap_or("-");
                let old_act = ch["old_final_action"].as_str().unwrap_or("none");
                let new_act = ch["new_final_action"].as_str().unwrap_or("none");
                let old_chain = ch["old_outbound_chain"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("->")
                    })
                    .unwrap_or_default();
                let new_chain = ch["new_outbound_chain"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("->")
                    })
                    .unwrap_or_default();
                let old_desc = if old_chain.is_empty() {
                    old_act.to_owned()
                } else {
                    format!("{old_act} ({old_chain})")
                };
                let new_desc = if new_chain.is_empty() {
                    new_act.to_owned()
                } else {
                    format!("{new_act} ({new_chain})")
                };
                buf.push_str(&format!("  {:<24} {:<28} {}\n", target, old_desc, new_desc));
            }
        }
    }

    write_stdout(&buf)?;
    Ok(None)
}

pub(crate) fn run_latency(args: LatencyArgs) -> Result<Option<Value>, String> {
    let timeout_ms = args.timeout_ms.clamp(50, 30_000);
    let doc = if let Some(ref profile_path) = args.profile {
        let ir = load_ir(args.format, &read_profile(profile_path)?)?;
        let roots = load_root_store(args.tls_ca_cert.as_deref())?;
        let runtime =
            ProxyRuntime::from_profile_with_roots(&ir, roots).map_err(|e| e.to_string())?;
        let timeout_dur = Duration::from_millis(timeout_ms);
        let targets: Vec<String> = match &args.proxy {
            Some(name) => vec![name.clone()],
            None => {
                let non_builtin: Vec<String> = ir
                    .nodes
                    .iter()
                    .filter(|n| !matches!(n.name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP"))
                    .map(|n| n.name.clone())
                    .collect();
                if non_builtin.is_empty() {
                    ir.nodes.iter().map(|n| n.name.clone()).collect()
                } else {
                    non_builtin
                }
            }
        };
        let results = block_on_cli(async {
            let mut map = serde_json::Map::new();
            for name in targets {
                match runtime
                    .probe_target_detailed(&name, &args.url, args.exit_url.as_deref(), timeout_dur)
                    .await
                {
                    Ok(rep) => {
                        map.insert(
                            name.clone(),
                            json!({
                                "name": name,
                                "ok": true,
                                "delay_ms": rep.end_to_end_rtt_ms,
                                "handshake_rtt_ms": rep.handshake_rtt_ms,
                                "resolved_leaf": rep.resolved_leaf,
                                "exit": rep.exit_observation,
                            }),
                        );
                    }
                    Err(err) => {
                        map.insert(
                            name.clone(),
                            json!({
                                "name": name,
                                "ok": false,
                                "error": err.to_string(),
                            }),
                        );
                    }
                }
            }
            map
        })?;
        json!({ "results": results })
    } else {
        let client = LiveClient::from_args(&args.controller)?;
        block_on_cli(client.probe(
            args.proxy.as_deref(),
            &args.url,
            args.exit_url.as_deref(),
            timeout_ms,
        ))??
    };

    if !args.human {
        return Ok(Some(doc));
    }

    let mut buf = String::new();
    buf.push_str(&format!(
        "{:<20} {:<8} {:<10} {:<10} {}\n",
        "TARGET", "STATUS", "HS_RTT", "HTTP_RTT", "EXIT / DETAIL"
    ));
    if let Some(results) = doc["results"].as_object() {
        for (name, entry) in results {
            if entry["ok"] == true {
                let hs = opt_ms(&entry["handshake_rtt_ms"]);
                let e2e = opt_ms(&entry["delay_ms"]);
                let exit_detail = if let Some(obs) = entry["exit"].as_object() {
                    let ip = obs.get("exit_ip").and_then(Value::as_str).unwrap_or("-");
                    let cc = obs
                        .get("country_code")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let asn = obs.get("asn").and_then(Value::as_str).unwrap_or("");
                    format!("{ip} {cc} {asn}").trim().to_owned()
                } else {
                    entry["resolved_leaf"].as_str().unwrap_or("-").to_owned()
                };
                buf.push_str(&format!(
                    "{:<20} {:<8} {:<10} {:<10} {}\n",
                    name, "ok", hs, e2e, exit_detail
                ));
            } else {
                let err = entry["error"].as_str().unwrap_or("probe failed");
                buf.push_str(&format!(
                    "{:<20} {:<8} {:<10} {:<10} {}\n",
                    name, "error", "-", "-", err
                ));
            }
        }
    }

    write_stdout(&buf)?;
    Ok(None)
}
