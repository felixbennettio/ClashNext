mod config_cli;
mod cui;
mod doctor;
mod live_cli;
mod tui;
mod update_rules;
mod webdav_cli;

use clap::{Parser, Subcommand, ValueEnum};
use cn_dataplane::{
    controller::{ControllerConfig, HttpControllerServer},
    runtime::ProxyRuntime,
    EngineBackend, Limits, Socks5Server,
};
use cn_dns::{
    configured::{ConfiguredDns, SharedDns},
    resolver::webpki_root_store,
};
use cn_ir::{
    clash::import_clash_yaml,
    export::export_clash_yaml,
    model::IrProfile,
    singbox::{export_singbox_json, import_singbox_json},
    surge::import_surge_conf,
};
use cn_rules::{Decision, Query, RuleCatalog, RuleTable};
use cn_sync::backend::{HttpVaultClient, LocalVaultStore, VaultSyncServer};
use rustls::{pki_types::CertificateDer, RootCertStore};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};

#[derive(Parser)]
#[command(version, about = "Inspect and exercise ClashNext routing policies")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Inspect profile integrity, DNS, TLS, outbounds, and the running controller.
    Doctor(doctor::Args),
    /// Explain, compile, or update routing rules.
    #[command(subcommand)]
    Rules(RulesAction),
    /// Inspect or convert a static profile.
    #[command(subcommand)]
    Profile(ProfileAction),
    /// Initialize, validate, or edit the shared client settings file.
    #[command(subcommand)]
    Config(config_cli::Action),
    /// Measure HTTP/HTTPS latency and optional exit IP metadata through proxy outbounds.
    Latency(live_cli::LatencyArgs),
    /// Trace routing decisions hop-by-hop against an offline profile or live runtime.
    Trace(live_cli::TraceArgs),
    /// Inspect live runtime status, takeover state, traffic rates, session counts, and events.
    Status(live_cli::StatusArgs),
    /// Get or switch the live routing mode (`rule`, `global`, `direct`).
    Mode(live_cli::ModeArgs),
    /// List policy groups or switch a group's selected member on a live runtime.
    Groups(live_cli::GroupsArgs),
    /// List outbound nodes with 4-metric health, RTTs, failure counts, and exit observations.
    Nodes(live_cli::NodesArgs),
    /// Inspect, filter, sort, or close active connections on a live runtime.
    Connections(live_cli::ConnectionsArgs),
    /// Display live upload/download rates, totals, and 60-second traffic history.
    Traffic(live_cli::TrafficArgs),
    /// Interactive fuzzy group & outbound selector (`Enter` switches and confirms, `Esc` cancels).
    Cui(cui::CuiArgs),
    /// Full-screen real-time signal console (`ratatui` + `crossterm`).
    Tui(tui::TuiArgs),
    /// Serve profile DNS or query a resolver.
    #[command(subcommand)]
    Dns(DnsAction),
    /// Run a local routing proxy.
    #[command(subcommand)]
    Proxy(ProxyAction),
    /// Zero-knowledge `CNS1` encrypted vault push, pull, and loopback sync server.
    #[command(subcommand)]
    Sync(SyncAction),
}

#[derive(Subcommand)]
enum RulesAction {
    /// Explain a destination without issuing DNS queries.
    Explain(Explain),
    /// Compile a profile into a SHA-256-verified `CNRB` v1 rule table.
    Compile(CompileRules),
    /// Verify and install a signed rule update.
    Update(update_rules::Args),
}

#[derive(Subcommand)]
enum ProfileAction {
    /// Inspect a profile and print its client contract JSON.
    Inspect {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long, default_value = "clash")]
        format: String,
    },
    /// Convert a static Clash, Surge, or Sing-box profile into Clash YAML or Sing-box JSON.
    Convert(Convert),
    /// Compare two static profiles (nodes, groups, rules, and sample target route changes).
    Diff(live_cli::ProfileDiffArgs),
}

#[derive(Subcommand)]
enum DnsAction {
    /// Find the first address for a name through an explicit numeric resolver.
    Query {
        name: String,
        #[arg(long, value_name = "IP:PORT")]
        resolver: SocketAddr,
    },
    /// Serve profile-defined DNS over UDP and TCP on loopback until interrupted.
    Serve {
        #[arg(long)]
        profile: PathBuf,
        /// Optional additional DER root CA certificate for `tls://` / `https://` upstreams.
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ProxyAction {
    /// Serve profile-defined Mixed (SOCKS5 + HTTP CONNECT + HTTP) routing on loopback.
    Serve(Proxy),
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Clash,
    Surge,
    Singbox,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Clash,
    Singbox,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliEngine {
    #[default]
    #[value(name = "rust-native")]
    RustNative,
    #[cfg(feature = "direct_edition")]
    #[value(name = "mihomo")]
    Mihomo,
    #[cfg(feature = "direct_edition")]
    #[value(name = "sing-box")]
    SingBox,
    #[cfg(feature = "direct_edition")]
    #[value(name = "xray")]
    Xray,
}

impl From<CliEngine> for EngineBackend {
    fn from(value: CliEngine) -> Self {
        match value {
            CliEngine::RustNative => Self::RustNative,
            #[cfg(feature = "direct_edition")]
            CliEngine::Mihomo => Self::Mihomo,
            #[cfg(feature = "direct_edition")]
            CliEngine::SingBox => Self::SingBox,
            #[cfg(feature = "direct_edition")]
            CliEngine::Xray => Self::Xray,
        }
    }
}

#[derive(clap::Args)]
struct Explain {
    destination: String,
    #[arg(long, required_unless_present = "cnrb", conflicts_with = "cnrb")]
    profile: Option<PathBuf>,
    /// Evaluate directly against a memory-mapped `CNRB` v1 binary rule blob.
    #[arg(long, conflicts_with = "profile")]
    cnrb: Option<PathBuf>,
    #[arg(long, default_value = "clash")]
    format: String,
    #[arg(long)]
    ip: Option<IpAddr>,
    #[arg(long)]
    port: Option<u16>,
    #[arg(long)]
    process: Option<String>,
    #[arg(long)]
    network: Option<String>,
    /// Optional base directory for local `rule-providers` files.
    #[arg(long, value_name = "DIR", conflicts_with = "cnrb")]
    rule_set_dir: Option<PathBuf>,
    /// Optional GeoIP CIDR dataset (`.json` or `.yaml`).
    #[arg(long, value_name = "FILE", conflicts_with = "cnrb")]
    geoip: Option<PathBuf>,
    /// Optional Geosite domain dataset (`.json` or `.yaml`).
    #[arg(long, value_name = "FILE", conflicts_with = "cnrb")]
    geosite: Option<PathBuf>,
}

#[derive(clap::Args)]
struct CompileRules {
    #[arg(long)]
    profile: PathBuf,
    #[arg(long, value_enum, default_value = "clash")]
    format: Format,
    #[arg(long)]
    output: PathBuf,
    /// Optional base directory for local `rule-providers` files.
    #[arg(long, value_name = "DIR")]
    rule_set_dir: Option<PathBuf>,
    /// Optional GeoIP CIDR dataset (`.json` or `.yaml`).
    #[arg(long, value_name = "FILE")]
    geoip: Option<PathBuf>,
    /// Optional Geosite domain dataset (`.json` or `.yaml`).
    #[arg(long, value_name = "FILE")]
    geosite: Option<PathBuf>,
}

#[derive(clap::Args)]
struct Convert {
    #[arg(long)]
    profile: PathBuf,
    #[arg(long, value_enum, default_value = "clash")]
    from: Format,
    #[arg(long, value_enum)]
    to: OutputFormat,
    /// Optional destination file; prints the converted profile to stdout when omitted.
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(clap::Args)]
struct Proxy {
    #[arg(long)]
    profile: PathBuf,
    #[arg(long, value_enum, default_value = "clash")]
    format: Format,
    /// Optional memory-mapped `CNRB` v1 binary rule blob overriding `profile.rules`.
    #[arg(long)]
    cnrb: Option<PathBuf>,
    /// Follow committed signed CNRB updates in this app-private rules update state directory.
    #[arg(long, conflicts_with = "cnrb")]
    rule_state_dir: Option<PathBuf>,
    /// Optional base directory for local `rule-providers` files when compiling `profile.rules`.
    #[arg(long, value_name = "DIR")]
    rule_set_dir: Option<PathBuf>,
    /// Optional GeoIP CIDR dataset (`.json` or `.yaml`) when compiling `profile.rules`.
    #[arg(long, value_name = "FILE")]
    geoip: Option<PathBuf>,
    /// Optional Geosite domain dataset (`.json` or `.yaml`) when compiling `profile.rules`.
    #[arg(long, value_name = "FILE")]
    geosite: Option<PathBuf>,
    /// Loopback bind address; defaults to 127.0.0.1:<mixed-port>.
    #[arg(long)]
    listen: Option<SocketAddr>,
    /// Optional loopback JSON-line control socket (`stats`, `select`, `set_mode`, `reload`).
    #[arg(long)]
    control: Option<SocketAddr>,
    /// Optional loopback Clash-compatible HTTP REST controller (`/version`, `/proxies`, `/rules`, `/traffic`, `/configs`).
    #[arg(long)]
    http_controller: Option<SocketAddr>,
    /// Optional Bearer secret for `--http-controller` (inherits `secret` from profile when omitted).
    #[arg(long)]
    controller_secret: Option<String>,
    /// Also bind the profile's loopback DNS listener and share its Fake-IP/split-DNS state with the proxy.
    #[arg(long)]
    enable_dns: bool,
    /// Enable bounded non-destructive TLS ClientHello SNI and HTTP Host sniffing on raw-IP connections.
    #[arg(long)]
    sniff: bool,
    /// Restrict `DIRECT` routes and bootstrap DNS fallback to loopback addresses for deterministic sandboxing.
    #[arg(long)]
    sandbox_loopback: bool,
    /// Optional periodic background health-check interval in seconds (`0` disables periodic probing).
    #[arg(long, default_value_t = 0)]
    health_check_interval_secs: u64,
    /// Optional override URL for periodic background health checks.
    #[arg(long)]
    health_check_url: Option<String>,
    /// Optional additional DER root CA certificate for `tls://` / `https://` upstreams.
    #[arg(long)]
    tls_ca_cert: Option<PathBuf>,
    /// Outbound execution backend.
    #[arg(long, value_enum, default_value_t = CliEngine::RustNative)]
    engine: CliEngine,
    /// Path to a trusted external engine executable when `--engine` is not `rust-native`.
    #[cfg(feature = "direct_edition")]
    #[arg(long, value_name = "EXECUTABLE", conflicts_with = "tail_control")]
    engine_bin: Option<PathBuf>,
    /// Absolute path to a trusted TS2021 control helper. Rust forwards through direct peer endpoints.
    #[cfg(feature = "direct_edition")]
    #[arg(long, conflicts_with = "engine_bin")]
    tail_control: Option<PathBuf>,
}
#[derive(Subcommand)]
enum SyncAction {
    /// Back up to a user-owned WebDAV collection without a ClashNext service.
    #[command(subcommand)]
    Webdav(webdav_cli::Action),
    /// Encrypt a local file into a `CNS1` vault and push to a local path or `https://` endpoint.
    Push {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long)]
        password_file: PathBuf,
        #[arg(long)]
        bearer_token: Option<String>,
        #[arg(long)]
        if_match: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
    },
    /// Pull and authenticate a `CNS1` vault from a local path or `https://` endpoint and write plaintext.
    Pull {
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long)]
        password_file: PathBuf,
        #[arg(long)]
        bearer_token: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
    },
    /// Serve a loopback zero-knowledge `CNS1` vault endpoint backed by an atomic local file store.
    Serve {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long)]
        bearer_token: Option<String>,
    },
}

fn load_ir(format: Format, text: &str) -> Result<IrProfile, String> {
    match format {
        Format::Clash => import_clash_yaml(text),
        Format::Surge => import_surge_conf(text),
        Format::Singbox => import_singbox_json(text),
    }
    .map_err(|e| e.to_string())
}

fn load_root_store_and_der(
    ca_der_path: Option<&Path>,
) -> Result<(RootCertStore, Option<Vec<u8>>), String> {
    let mut roots = webpki_root_store();
    let mut raw_der = None;
    if let Some(path) = ca_der_path {
        let bytes = fs::read(path).map_err(|_| "cannot read TLS CA certificate".to_string())?;
        if bytes.is_empty() || bytes.len() > 1024 * 1024 {
            return Err("invalid TLS CA certificate size".into());
        }
        roots
            .add(CertificateDer::from(bytes.clone()))
            .map_err(|_| "invalid DER TLS CA certificate".to_string())?;
        raw_der = Some(bytes);
    }
    Ok((roots, raw_der))
}

fn load_root_store(ca_der_path: Option<&Path>) -> Result<RootCertStore, String> {
    load_root_store_and_der(ca_der_path).map(|(roots, _)| roots)
}

fn rule_query(args: &Explain) -> Result<Query<'_>, String> {
    let literal = args.destination.parse::<IpAddr>().ok();
    if literal.is_some() && args.ip.is_some() && literal != args.ip {
        return Err("conflicting destination addresses".into());
    }
    Ok(Query {
        domain: literal.is_none().then_some(args.destination.as_str()),
        destination: literal.or(args.ip),
        dst_port: args.port,
        process_name: args.process.as_deref(),
        network: args.network.as_deref(),
        ..Query::default()
    })
}

fn explain_table(q: &Query<'_>, table: &RuleTable) -> Value {
    match table.evaluate(q) {
        Decision::Matched {
            index,
            kind,
            target,
        } => json!({"status":"matched","rule_index":index,"kind":kind,"target":target}),
        Decision::NeedsAddress { index } => json!({"status":"needs_address","rule_index":index}),
        Decision::NoMatch => json!({"status":"no_match"}),
    }
}

const MAX_PROFILE_BYTES: u64 = cn_client::MAX_PROFILE_BYTES as u64;

// Keep one extra byte so the shared contract can classify oversized input.
fn profile_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|_| "cannot open profile")?;
    let mut bytes = Vec::new();
    file.take(MAX_PROFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read profile")?;
    Ok(bytes)
}

fn read_profile(path: &Path) -> Result<String, String> {
    let bytes = profile_bytes(path)?;
    if bytes.len() as u64 > MAX_PROFILE_BYTES {
        return Err("profile exceeds 8 MiB".into());
    }
    String::from_utf8(bytes).map_err(|_| "profile is not UTF-8".into())
}

fn parse_routing_mode(raw: &str) -> Option<cn_ir::model::RoutingMode> {
    if raw.eq_ignore_ascii_case("rule") {
        Some(cn_ir::model::RoutingMode::Rule)
    } else if raw.eq_ignore_ascii_case("global") {
        Some(cn_ir::model::RoutingMode::Global)
    } else if raw.eq_ignore_ascii_case("direct") {
        Some(cn_ir::model::RoutingMode::Direct)
    } else {
        None
    }
}

async fn handle_control_client(
    stream: TcpStream,
    runtime: Arc<ProxyRuntime>,
    profile_path: PathBuf,
    format: Format,
) {
    let _ = timeout(Duration::from_secs(35), async move {
        let (reader, mut writer) = stream.into_split();
        let mut bounded = BufReader::new(reader.take(64 * 1024));
        let mut line = String::new();
        if bounded.read_line(&mut line).await.ok().unwrap_or(0) == 0 {
            return;
        }
        let response = match serde_json::from_str::<Value>(&line) {
            Ok(cmd) => match cmd.get("op").and_then(Value::as_str) {
                Some("diagnostics") => doctor::live(&runtime),
                Some("stats") => json!({
                    "ok": true,
                    "mode": runtime.routing_mode(),
                    "engine": runtime.engine_backend(),
                    "stats": runtime.snapshot(),
                }),
                Some("set_mode") => {
                    match cmd
                        .get("mode")
                        .and_then(Value::as_str)
                        .and_then(parse_routing_mode)
                    {
                        Some(mode) => {
                            runtime.set_routing_mode(mode);
                            json!({"ok": true, "mode": runtime.routing_mode()})
                        }
                        None => json!({"ok": false, "error": "invalid routing mode"}),
                    }
                }
                Some("select") => {
                    let group = cmd.get("group").and_then(Value::as_str);
                    let member = cmd.get("member").and_then(Value::as_str);
                    match (group, member) {
                        (Some(g), Some(m)) => match runtime.select_group(g, m) {
                            Ok(()) => json!({"ok": true}),
                            Err(e) => json!({"ok": false, "error": e.to_string()}),
                        },
                        _ => {
                            json!({"ok": false, "error": "select requires string group and member"})
                        }
                    }
                }
                Some("reload") => {
                    let outcome = read_profile(&profile_path)
                        .and_then(|text| load_ir(format, &text))
                        .and_then(|ir| runtime.reload_profile(&ir).map_err(|e| e.to_string()));
                    match outcome {
                        Ok(()) => json!({"ok": true}),
                        Err(e) => json!({"ok": false, "error": e}),
                    }
                }
                Some("snapshot") => runtime.snapshot_v2(false),
                Some("trace") => {
                    let target = cmd.get("target").and_then(Value::as_str).unwrap_or("");
                    let ip_res = match cmd.get("ip") {
                        None | Some(Value::Null) => Ok(None),
                        Some(Value::String(s)) if s.is_empty() => Ok(None),
                        Some(Value::String(s)) => s.parse::<IpAddr>().map(Some).map_err(|_| ()),
                        _ => Err(()),
                    };
                    let port_res = match cmd.get("port") {
                        None | Some(Value::Null) => Ok(None),
                        Some(v) => v
                            .as_u64()
                            .and_then(|n| u16::try_from(n).ok())
                            .filter(|&p| p > 0)
                            .map(Some)
                            .ok_or(()),
                    };
                    let id_res = match cmd.get("id") {
                        None | Some(Value::Null) => Ok(None),
                        Some(v) => v.as_u64().map(Some).ok_or(()),
                    };
                    match (ip_res, port_res, id_res) {
                        (Ok(ip), Ok(port), Ok(conn_id)) => runtime.trace_live(
                            target,
                            ip,
                            port,
                            cmd.get("network").and_then(Value::as_str),
                            cmd.get("process").and_then(Value::as_str),
                            conn_id,
                        ),
                        _ => json!({
                            "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                            "origin": "live_runtime",
                            "status": "error",
                            "error": { "category": "invalid_query" }
                        }),
                    }
                }
                Some("probe") => {
                    let target = cmd
                        .get("target")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty());
                    let url = cmd
                        .get("url")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("https://www.gstatic.com/generate_204");
                    let exit_url = cmd
                        .get("exit_url")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty());
                    let timeout_ms = cmd
                        .get("timeout_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(5_000)
                        .clamp(50, 30_000);
                    runtime
                        .probe_targets_v2(target, url, exit_url, Duration::from_millis(timeout_ms))
                        .await
                }
                Some("connections") => {
                    let win = runtime.refresh_traffic_rates();
                    let snap = runtime.snapshot();
                    json!({
                        "ok": true,
                        "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                        "origin": "live_runtime",
                        "up_bps": win.up_bps,
                        "down_bps": win.down_bps,
                        "bytes_uploaded": snap.bytes_uploaded,
                        "bytes_downloaded": snap.bytes_downloaded,
                        "active_connections": snap.active_connections,
                        "connections": runtime.active_connections(),
                    })
                }
                Some("close_connection") => {
                    if cmd.get("all").and_then(Value::as_bool) == Some(true) {
                        let closed = runtime.close_all_connections();
                        json!({ "ok": true, "closed": closed })
                    } else {
                        let id_opt = cmd.get("id").and_then(Value::as_u64).or_else(|| {
                            cmd.get("id")
                                .and_then(Value::as_str)
                                .and_then(|s| s.parse::<u64>().ok())
                        });
                        match id_opt {
                            Some(id) => json!({ "ok": runtime.close_connection(id), "id": id }),
                            None => json!({
                                "ok": false,
                                "error": "close_connection requires numeric id or all: true"
                            }),
                        }
                    }
                }
                _ => json!({"ok": false, "error": "unsupported control op"}),
            },
            Err(_) => json!({"ok": false, "error": "invalid control JSON"}),
        };
        let mut payload = response.to_string();
        payload.push('\n');
        let _ = writer.write_all(payload.as_bytes()).await;
        let _ = writer.shutdown().await;
    })
    .await;
}

async fn serve_control(
    listener: TcpListener,
    runtime: Arc<ProxyRuntime>,
    profile_path: PathBuf,
    format: Format,
) -> io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        if !peer.ip().is_loopback() {
            continue;
        }
        tokio::spawn(handle_control_client(
            stream,
            Arc::clone(&runtime),
            profile_path.clone(),
            format,
        ));
    }
}

fn run() -> Result<Option<Value>, String> {
    match Cli::parse().command {
        Command::Doctor(args) => doctor::run(args).map(Some),
        Command::Config(action) => config_cli::run(action).map(Some),
        Command::Rules(RulesAction::Update(args)) => update_rules::run(args).map(Some),
        Command::Rules(RulesAction::Explain(args)) => {
            let query = rule_query(&args)?;
            if let Some(cnrb_path) = &args.cnrb {
                let table = RuleTable::mmap_cnrb(cnrb_path, true).map_err(|e| e.to_string())?;
                Ok(Some(explain_table(&query, &table)))
            } else {
                let profile_path = args.profile.as_deref().ok_or("missing --profile")?;
                Ok(Some(cn_client::inspect_with_assets(
                    &args.format,
                    &profile_bytes(profile_path)?,
                    Some(&query),
                    args.rule_set_dir.as_deref(),
                    args.geoip.as_deref(),
                    args.geosite.as_deref(),
                )))
            }
        }
        Command::Rules(RulesAction::Compile(args)) => {
            let p = load_ir(args.format, &read_profile(&args.profile)?)?;
            if p.mode != cn_ir::model::RoutingMode::Rule {
                return Err("rules compile requires rule mode".into());
            }
            let catalog = RuleCatalog::from_profile(
                &p,
                args.rule_set_dir.as_deref(),
                args.geoip.as_deref(),
                args.geosite.as_deref(),
            )
            .map_err(|e| e.to_string())?;
            let table = RuleTable::compile_profile(&p, &catalog).map_err(|e| e.to_string())?;
            let bytes = table.as_cnrb_bytes();
            fs::write(&args.output, bytes).map_err(|_| "cannot write CNRB output file")?;
            let hdr = table.header();
            Ok(Some(json!({
                "rule_count": hdr.rule_count,
                "payload_bytes": hdr.payload_len,
                "total_bytes": bytes.len(),
                "sha256": hdr.sha256_hex(),
            })))
        }
        Command::Profile(ProfileAction::Inspect { profile, format }) => Ok(Some(
            cn_client::inspect(&format, &profile_bytes(&profile)?, None),
        )),
        Command::Profile(ProfileAction::Convert(args)) => {
            let ir = load_ir(args.from, &read_profile(&args.profile)?)?;
            let rendered = match args.to {
                OutputFormat::Clash => export_clash_yaml(&ir).map_err(|e| e.to_string())?,
                OutputFormat::Singbox => export_singbox_json(&ir).map_err(|e| e.to_string())?,
            };
            if let Some(output_path) = &args.output {
                fs::write(output_path, rendered.as_bytes())
                    .map_err(|_| "cannot write converted profile".to_string())?;
                Ok(Some(json!({
                    "nodes": ir.nodes.len(),
                    "groups": ir.groups.len(),
                    "rules": ir.rules.len(),
                    "bytes": rendered.len(),
                })))
            } else {
                let mut stdout = io::stdout().lock();
                stdout
                    .write_all(rendered.as_bytes())
                    .map_err(|e| e.to_string())?;
                if !rendered.ends_with('\n') {
                    stdout.write_all(b"\n").map_err(|e| e.to_string())?;
                }
                stdout.flush().map_err(|e| e.to_string())?;
                Ok(None)
            }
        }
        Command::Profile(ProfileAction::Diff(args)) => live_cli::run_profile_diff(args),
        Command::Latency(args) => live_cli::run_latency(args),
        Command::Trace(args) => live_cli::run_trace(args),
        Command::Status(args) => live_cli::run_status(args),
        Command::Mode(args) => live_cli::run_mode(args),
        Command::Groups(args) => live_cli::run_groups(args),
        Command::Nodes(args) => live_cli::run_nodes(args),
        Command::Connections(args) => live_cli::run_connections(args),
        Command::Traffic(args) => live_cli::run_traffic(args),
        Command::Cui(args) => cui::run(args),
        Command::Tui(args) => tui::run(args),
        Command::Dns(DnsAction::Query { name, resolver }) => {
            // All routes point at the selected resolver, including domestic and MagicDNS names.
            let endpoint = resolver.to_string();
            let config = cn_ir::model::DnsConfig {
                enable: true,
                listen: "127.0.0.1:0".into(),
                proxy_nameservers: vec![endpoint.clone()],
                direct_nameservers: vec![endpoint.clone()],
                magic_nameserver: Some(endpoint),
                ipv6: true,
                ..Default::default()
            };
            let dns = SharedDns::from_config(&config).map_err(|e| e.to_string())?;
            let address = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(dns.resolve_ip_for_routing(&name))
                .map_err(|e| e.to_string())?;
            Ok(Some(
                json!({"name":name,"resolver":resolver,"address":address}),
            ))
        }
        Command::Dns(DnsAction::Serve {
            profile,
            tls_ca_cert,
        }) => {
            let ir = import_clash_yaml(&read_profile(&profile)?).map_err(|e| e.to_string())?;
            let roots = load_root_store(tls_ca_cert.as_deref())?;
            let dns =
                ConfiguredDns::from_config_with_roots(&ir.dns, roots).map_err(|e| e.to_string())?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(async {
                    let (udp, tcp) = dns.bind_pair().await?;
                    println!("{}", json!({"listening":udp.local_addr()?.to_string()}));
                    io::stdout().flush()?;
                    dns.serve(udp, tcp).await
                })
                .map_err(|e| e.to_string())?;
            Ok(None)
        }
        Command::Proxy(ProxyAction::Serve(args)) => {
            let ir = load_ir(args.format, &read_profile(&args.profile)?)?;
            let listen = args
                .listen
                .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, ir.mixed_port)));
            if let Some(ctrl) = args.control {
                if !ctrl.ip().is_loopback() {
                    return Err("control listener requires a loopback address".into());
                }
            }
            if let Some(http_ctrl) = args.http_controller {
                if !http_ctrl.ip().is_loopback() {
                    return Err("HTTP controller requires a loopback address".into());
                }
            }
            #[cfg(feature = "direct_edition")]
            let engine_backend = EngineBackend::from(args.engine);
            #[cfg(feature = "direct_edition")]
            {
                match (engine_backend, &args.engine_bin) {
                    (EngineBackend::RustNative, Some(_)) => {
                        return Err("--engine-bin requires a non-native --engine".into());
                    }
                    (EngineBackend::RustNative, None) => {}
                    (_, None) => {
                        return Err("--engine requires --engine-bin <EXECUTABLE>".into());
                    }
                    (EngineBackend::Xray, Some(_)) if args.tls_ca_cert.is_some() => {
                        return Err("--tls-ca-cert is not supported with --engine xray".into());
                    }
                    (_, Some(_)) => {}
                }
                if engine_backend != EngineBackend::RustNative && args.tail_control.is_some() {
                    return Err("--tail-control requires --engine rust-native".into());
                }
            }
            #[cfg(not(feature = "direct_edition"))]
            let _ = EngineBackend::from(args.engine);
            let (roots, custom_ca_der) = load_root_store_and_der(args.tls_ca_cert.as_deref())?;
            #[cfg(not(feature = "direct_edition"))]
            let _ = &custom_ca_der;
            let effective_secret = args
                .controller_secret
                .clone()
                .or_else(|| ir.controller_secret.clone());
            let default_fmt_str = match args.format {
                Format::Clash => "clash",
                Format::Surge => "surge",
                Format::Singbox => "singbox",
            }
            .to_string();
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(async {
                    let build_catalog = || {
                        RuleCatalog::from_profile(
                            &ir,
                            args.rule_set_dir.as_deref(),
                            args.geoip.as_deref(),
                            args.geosite.as_deref(),
                        )
                        .map_err(io::Error::other)
                    };
                    let native_runtime = || {
                        if let Some(dir) = &args.rule_state_dir {
                            let rules =
                                cn_updater::read_committed_rules(dir).map_err(io::Error::other)?;
                            let runtime = ProxyRuntime::from_profile_and_rules_with_roots(
                                &ir,
                                rules,
                                roots.clone(),
                            )
                            .map_err(io::Error::other)?;
                            runtime.require_signed_rule_updates();
                            return Ok(runtime);
                        }
                        match &args.cnrb {
                            Some(path) => ProxyRuntime::from_profile_and_cnrb_mmap_with_roots(
                                &ir,
                                path,
                                true,
                                roots.clone(),
                            )
                            .map_err(io::Error::other),
                            None => {
                                let catalog = build_catalog()?;
                                ProxyRuntime::from_profile_with_catalog_and_roots(
                                    &ir,
                                    &catalog,
                                    roots.clone(),
                                )
                                .map_err(io::Error::other)
                            }
                        }
                    };
                    #[cfg(feature = "direct_edition")]
                    let has_supervised =
                        engine_backend != EngineBackend::RustNative || args.tail_control.is_some();
                    #[cfg(feature = "direct_edition")]
                    let mut stop = has_supervised.then(bridge_shutdown).transpose()?;
                    #[cfg(feature = "direct_edition")]
                    let all_outbounds = args.cnrb.is_some() || args.rule_state_dir.is_some();
                    #[cfg(feature = "direct_edition")]
                    let initial_supervised_rules = if has_supervised {
                        args.rule_state_dir
                            .as_deref()
                            .map(cn_updater::read_committed_rules)
                            .transpose()
                            .map_err(io::Error::other)?
                    } else {
                        None
                    };
                    #[cfg(feature = "direct_edition")]
                    let supervised_catalog = if has_supervised && args.cnrb.is_none() {
                        Some(build_catalog()?)
                    } else {
                        None
                    };
                    #[cfg(feature = "direct_edition")]
                    let (runtime, bridge) = if let Some(path) = &args.engine_bin {
                        let (runtime, bridge) =
                            cn_dataplane::bridge::BridgeSupervisor::start_engine(
                                engine_backend,
                                &ir,
                                path,
                                args.cnrb.as_deref(),
                                supervised_catalog.as_ref(),
                                all_outbounds,
                                roots.clone(),
                                custom_ca_der.as_deref(),
                            )
                            .await
                            .map_err(io::Error::other)?;
                        (runtime, Some(bridge))
                    } else if let Some(path) = &args.tail_control {
                        (
                            ProxyRuntime::with_tail_control_and_catalog(
                                &ir,
                                path,
                                args.cnrb.as_deref(),
                                supervised_catalog.as_ref(),
                                all_outbounds,
                                roots.clone(),
                            )
                            .map_err(io::Error::other)?,
                            None,
                        )
                    } else {
                        (native_runtime()?, None)
                    };
                    #[cfg(not(feature = "direct_edition"))]
                    let runtime = native_runtime()?;

                    let result = async {
                        #[cfg(feature = "direct_edition")]
                        if has_supervised {
                            runtime.lock_supervised_outbounds();
                            if let Some(rules) = initial_supervised_rules {
                                runtime.reload_rules(rules).map_err(io::Error::other)?;
                                runtime.require_signed_rule_updates();
                            }
                        }
                        runtime.set_sniff_enabled(args.sniff);
                        runtime.set_rule_asset_paths(
                            args.rule_set_dir.clone(),
                            args.geoip.clone(),
                            args.geosite.clone(),
                        );
                        if args.sandbox_loopback {
                            runtime.set_network_scope(cn_dataplane::NetworkScope::LoopbackSandbox);
                        }
                        let shared_dns = if args.enable_dns {
                            let dns = SharedDns::from_config_with_roots(&ir.dns, roots)
                                .map_err(io::Error::other)?;
                            runtime.attach_dns(Some(dns.clone()));
                            Some(dns)
                        } else {
                            None
                        };
                        let server = Socks5Server::bind_runtime(
                            listen,
                            Arc::clone(&runtime),
                            Limits::default(),
                        )
                        .await?;
                        let proxy_bound = server.local_addr()?;
                        let control_listener = match args.control {
                            Some(ctrl) => {
                                if ctrl == proxy_bound {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        "control listener conflicts with proxy listener",
                                    ));
                                }
                                let bound = TcpListener::bind(ctrl).await?;
                                Some(bound)
                            }
                            None => None,
                        };
                        let http_ctrl_server = match args.http_controller {
                            Some(http_addr) => {
                                if http_addr == proxy_bound
                                    || control_listener.as_ref().and_then(|c| c.local_addr().ok())
                                        == Some(http_addr)
                                {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        "HTTP controller conflicts with proxy or control listener",
                                    ));
                                }
                                let srv = HttpControllerServer::bind(
                                    http_addr,
                                    Arc::clone(&runtime),
                                    ControllerConfig {
                                        secret: effective_secret,
                                        default_profile_path: Some(args.profile.clone()),
                                        default_format: default_fmt_str,
                                    },
                                )
                                .await?;
                                Some(srv)
                            }
                            None => None,
                        };
                        let dns_pair = match &shared_dns {
                            Some(dns) => {
                                let (udp, tcp) = dns.bind_pair().await?;
                                let dns_addr = udp.local_addr()?;
                                if dns_addr == proxy_bound
                                    || control_listener.as_ref().and_then(|c| c.local_addr().ok())
                                        == Some(dns_addr)
                                    || http_ctrl_server.as_ref().and_then(|h| h.local_addr().ok())
                                        == Some(dns_addr)
                                {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        "DNS listener conflicts with proxy or controller listener",
                                    ));
                                }
                                Some((udp, tcp, dns_addr))
                            }
                            None => None,
                        };
                        let mut ready = serde_json::Map::new();
                        ready.insert(
                            "listening".to_string(),
                            Value::String(proxy_bound.to_string()),
                        );
                        if let Some(ctrl) = &control_listener {
                            ready.insert(
                                "control".to_string(),
                                Value::String(ctrl.local_addr()?.to_string()),
                            );
                        }
                        if let Some(http_srv) = &http_ctrl_server {
                            ready.insert(
                                "http_controller".to_string(),
                                Value::String(http_srv.local_addr()?.to_string()),
                            );
                        }
                        if let Some((_, _, dns_addr)) = &dns_pair {
                            ready.insert(
                                "dns_listening".to_string(),
                                Value::String(dns_addr.to_string()),
                            );
                        }
                        println!("{}", Value::Object(ready));
                        io::stdout().flush()?;
                        if let Some(ctrl) = control_listener {
                            let ctrl_runtime = Arc::clone(&runtime);
                            let profile_path = args.profile.clone();
                            let format = args.format;
                            tokio::spawn(async move {
                                let _ =
                                    serve_control(ctrl, ctrl_runtime, profile_path, format).await;
                            });
                        }
                        if let Some(http_srv) = http_ctrl_server {
                            tokio::spawn(async move {
                                let _ = http_srv.serve(std::future::pending()).await;
                            });
                        }
                        if let Some(dir) = &args.rule_state_dir {
                            tokio::spawn(update_rules::follow(dir.clone(), Arc::clone(&runtime)));
                        }
                        if args.health_check_interval_secs > 0 {
                            runtime.spawn_health_prober(
                                Duration::from_secs(args.health_check_interval_secs),
                                args.health_check_url.clone(),
                            );
                        }
                        if let (Some(dns), Some((udp, tcp, _))) = (shared_dns, dns_pair) {
                            tokio::spawn(async move {
                                let _ = dns.serve(udp, tcp).await;
                            });
                        }
                        #[cfg(feature = "direct_edition")]
                        if let Some(shutdown) = stop.take() {
                            return server.serve(shutdown).await;
                        }
                        server.serve(std::future::pending()).await
                    }
                    .await;
                    #[cfg(feature = "direct_edition")]
                    if let Some(bridge) = bridge {
                        bridge.shutdown().await;
                    }
                    result
                })
                .map_err(|e| e.to_string())?;
            Ok(None)
        }
        Command::Sync(action) => run_sync(action),
    }
}

#[cfg(all(feature = "direct_edition", unix))]
fn bridge_shutdown() -> io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} }
    })
}

#[cfg(all(feature = "direct_edition", windows))]
fn bridge_shutdown() -> io::Result<impl std::future::Future<Output = ()>> {
    let mut interrupt = tokio::signal::windows::ctrl_c()?;
    let mut terminate = tokio::signal::windows::ctrl_break()?;
    Ok(async move {
        tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} }
    })
}

fn read_password_file(path: &Path) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|_| "cannot open password file")?;
    let mut raw = Vec::new();
    file.take(2049)
        .read_to_end(&mut raw)
        .map_err(|_| "cannot read password file")?;
    if raw.len() > 2048 {
        return Err("password file exceeds maximum length".into());
    }
    if raw.ends_with(b"\r\n") {
        raw.truncate(raw.len() - 2);
    } else if raw.ends_with(b"\n") {
        raw.truncate(raw.len() - 1);
    }
    if raw.is_empty() {
        return Err("password must not be empty".into());
    }
    Ok(raw)
}

fn read_bounded_bytes(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|_| "cannot open input file")?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read input file")?;
    if bytes.len() as u64 > limit {
        return Err("input file exceeds size limit".into());
    }
    Ok(bytes)
}

fn run_sync(action: SyncAction) -> Result<Option<Value>, String> {
    match action {
        SyncAction::Webdav(action) => webdav_cli::run(action).map(Some),
        SyncAction::Push {
            input,
            target,
            password_file,
            bearer_token,
            if_match,
            tls_ca_cert,
        } => {
            let password = read_password_file(&password_file)?;
            let plaintext = read_bounded_bytes(&input, cn_sync::MAX_PLAINTEXT_LEN as u64)?;
            let sha = if target.starts_with("https://") || target.starts_with("http://") {
                let roots = load_root_store(tls_ca_cert.as_deref())?;
                let client = HttpVaultClient::with_roots(&target, bearer_token, roots)
                    .map_err(|e| e.to_string())?;
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?
                    .block_on(client.push_plaintext(&plaintext, &password, if_match.as_deref()))
                    .map_err(|e| e.to_string())?
            } else {
                if bearer_token.is_some() || tls_ca_cert.is_some() {
                    return Err(
                        "--bearer-token and --tls-ca-cert require an http(s):// target".into(),
                    );
                }
                let store = LocalVaultStore::new(target);
                store
                    .push_plaintext(&plaintext, &password, if_match.as_deref())
                    .map_err(|e| e.to_string())?
            };
            Ok(Some(json!({
                "sha256": sha,
                "plaintext_bytes": plaintext.len(),
            })))
        }
        SyncAction::Pull {
            output,
            target,
            password_file,
            bearer_token,
            tls_ca_cert,
        } => {
            let password = read_password_file(&password_file)?;
            let (plaintext, sha) =
                if target.starts_with("https://") || target.starts_with("http://") {
                    let roots = load_root_store(tls_ca_cert.as_deref())?;
                    let client = HttpVaultClient::with_roots(&target, bearer_token, roots)
                        .map_err(|e| e.to_string())?;
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|e| e.to_string())?
                        .block_on(client.pull_plaintext(&password))
                        .map_err(|e| e.to_string())?
                } else {
                    if bearer_token.is_some() || tls_ca_cert.is_some() {
                        return Err(
                            "--bearer-token and --tls-ca-cert require an http(s):// target".into(),
                        );
                    }
                    let store = LocalVaultStore::new(target);
                    store.pull_plaintext(&password).map_err(|e| e.to_string())?
                };
            fs::write(&output, &plaintext).map_err(|_| "cannot write decrypted output file")?;
            Ok(Some(json!({
                "sha256": sha,
                "plaintext_bytes": plaintext.len(),
            })))
        }
        SyncAction::Serve {
            store,
            listen,
            bearer_token,
        } => {
            let local_store = Arc::new(LocalVaultStore::new(store));
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(async {
                    let srv =
                        VaultSyncServer::bind_loopback(listen, local_store, bearer_token).await?;
                    let bound = srv.local_addr()?;
                    println!("{}", json!({ "listening": bound.to_string() }));
                    io::stdout().flush()?;
                    srv.serve(std::future::pending()).await
                })
                .map_err(|e| e.to_string())?;
            Ok(None)
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(Some(value)) => {
            println!("{value}");
            if value["status"] == "error" && value.get("schema_version").is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cn: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explains_without_resolving_or_exposing_credentials() {
        let Command::Rules(RulesAction::Explain(mut args)) = Cli::try_parse_from([
            "cn",
            "rules",
            "explain",
            "test.example",
            "--profile",
            "input.yaml",
        ])
        .unwrap()
        .command
        else {
            panic!("expected rules explain")
        };
        let input = "secret: test-fixture\nrules: ['IP-CIDR,10.0.0.0/8,DIRECT','MATCH,REJECT']";
        assert_eq!(
            cn_client::inspect(
                &args.format,
                input.as_bytes(),
                Some(&rule_query(&args).unwrap())
            )["decision"],
            json!({"status":"needs_address","rule_index":0})
        );
        args.ip = Some("192.0.2.1".parse().unwrap());
        assert_eq!(
            cn_client::inspect(
                &args.format,
                input.as_bytes(),
                Some(&rule_query(&args).unwrap())
            )["decision"],
            json!({"status":"matched","rule_index":1,"kind":"MATCH","target":"REJECT"})
        );
    }

    #[test]
    fn proxy_serve_defaults_to_rust_native_engine() {
        let Command::Proxy(ProxyAction::Serve(args)) =
            Cli::try_parse_from(["cn", "proxy", "serve", "--profile", "input.yaml"])
                .unwrap()
                .command
        else {
            panic!("expected proxy serve")
        };
        assert_eq!(EngineBackend::from(args.engine), EngineBackend::RustNative);
        #[cfg(not(feature = "direct_edition"))]
        {
            assert!(Cli::try_parse_from([
                "cn",
                "proxy",
                "serve",
                "--profile",
                "input.yaml",
                "--engine",
                "mihomo",
            ])
            .is_err());
            assert!(Cli::try_parse_from([
                "cn",
                "proxy",
                "serve",
                "--profile",
                "input.yaml",
                "--engine-bin",
                "/bin/false",
            ])
            .is_err());
        }
    }

    #[test]
    fn s31_cli_commands_parse_and_validate_cleanly() {
        use clap::CommandFactory;
        Cli::command().debug_assert();

        for argv in [
            &[
                "cn",
                "trace",
                "example.org",
                "--profile",
                "p.yaml",
                "--json",
            ][..],
            &[
                "cn",
                "trace",
                "--id",
                "7",
                "--control",
                "127.0.0.1:9001",
                "--json",
            ][..],
            &[
                "cn",
                "status",
                "--http-controller",
                "http://127.0.0.1:9090",
                "--secret",
                "tok",
            ][..],
            &[
                "cn",
                "mode",
                "global",
                "--control",
                "127.0.0.1:9001",
                "--json",
            ][..],
            &[
                "cn",
                "groups",
                "--select",
                "Main",
                "s2",
                "--control",
                "127.0.0.1:9001",
            ][..],
            &[
                "cn",
                "groups",
                "--group",
                "Main",
                "--select",
                "s2",
                "--control",
                "127.0.0.1:9001",
            ][..],
            &["cn", "nodes", "--control", "127.0.0.1:9001", "--json"][..],
            &[
                "cn",
                "connections",
                "--filter",
                "corp",
                "--sort",
                "rate",
                "--control",
                "127.0.0.1:9001",
            ][..],
            &[
                "cn",
                "connections",
                "--close",
                "42",
                "--control",
                "127.0.0.1:9001",
            ][..],
            &["cn", "traffic", "--control", "127.0.0.1:9001", "--json"][..],
            &[
                "cn",
                "latency",
                "--control",
                "127.0.0.1:9001",
                "--exit-url",
                "http://127.0.0.1:8080/ip",
                "--human",
            ][..],
            &[
                "cn", "profile", "diff", "--old", "a.yaml", "--new", "b.yaml", "--target",
                "app.test", "--json",
            ][..],
        ] {
            assert!(
                Cli::try_parse_from(argv).is_ok(),
                "failed to parse {argv:?}"
            );
        }
    }
}
