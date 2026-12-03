use clap::{Parser, Subcommand, ValueEnum};
use cn_dataplane::{runtime::ProxyRuntime, Limits, Socks5Server};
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
use cn_rules::{Decision, Query, RuleTable};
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
    /// Explain the first rule matching a destination, without issuing DNS queries.
    Why(Why),
    /// Compile profile rules into a deterministic, SHA-256-verified `CNRB` v1 binary blob.
    CompileRules(CompileRules),
    /// Convert a static Clash, Surge, or Sing-box profile into Clash YAML or Sing-box JSON.
    Convert(Convert),
    /// Serve profile-defined DNS over UDP and TCP on loopback until interrupted.
    Dns {
        #[arg(long)]
        profile: PathBuf,
        /// Optional additional DER root CA certificate for `tls://` upstreams.
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
    },
    /// Serve profile-defined Mixed (SOCKS5 + HTTP CONNECT + HTTP) routing on loopback until interrupted.
    Proxy(Proxy),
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

#[derive(clap::Args)]
struct Why {
    destination: String,
    #[arg(long, required_unless_present = "cnrb", conflicts_with = "cnrb")]
    profile: Option<PathBuf>,
    /// Evaluate directly against a memory-mapped `CNRB` v1 binary rule blob.
    #[arg(long, conflicts_with = "profile")]
    cnrb: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "clash")]
    format: Format,
    #[arg(long)]
    ip: Option<IpAddr>,
    #[arg(long)]
    port: Option<u16>,
    #[arg(long)]
    process: Option<String>,
    #[arg(long)]
    network: Option<String>,
}

#[derive(clap::Args)]
struct CompileRules {
    #[arg(long)]
    profile: PathBuf,
    #[arg(long, value_enum, default_value = "clash")]
    format: Format,
    #[arg(long)]
    output: PathBuf,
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
    /// Loopback bind address; defaults to 127.0.0.1:<mixed-port>.
    #[arg(long)]
    listen: Option<SocketAddr>,
    /// Optional loopback JSON-line control socket (`stats`, `select`, `reload`).
    #[arg(long)]
    control: Option<SocketAddr>,
    /// Also bind the profile's loopback DNS listener and share its Fake-IP/split-DNS state with the proxy.
    #[arg(long)]
    enable_dns: bool,
    /// Optional additional DER root CA certificate for `tls://` DNS upstreams.
    #[arg(long)]
    tls_ca_cert: Option<PathBuf>,
}

fn load_ir(format: Format, text: &str) -> Result<IrProfile, String> {
    match format {
        Format::Clash => import_clash_yaml(text),
        Format::Surge => import_surge_conf(text),
        Format::Singbox => import_singbox_json(text),
    }
    .map_err(|e| e.to_string())
}

fn load_root_store(ca_der_path: Option<&Path>) -> Result<RootCertStore, String> {
    let mut roots = webpki_root_store();
    if let Some(path) = ca_der_path {
        let bytes = fs::read(path).map_err(|_| "cannot read TLS CA certificate".to_string())?;
        if bytes.is_empty() || bytes.len() > 1024 * 1024 {
            return Err("invalid TLS CA certificate size".into());
        }
        roots
            .add(CertificateDer::from(bytes))
            .map_err(|_| "invalid DER TLS CA certificate".to_string())?;
    }
    Ok(roots)
}

fn explain_table(args: &Why, table: &RuleTable) -> Result<Value, String> {
    let literal = args.destination.parse::<IpAddr>().ok();
    if literal.is_some() && args.ip.is_some() && literal != args.ip {
        return Err("conflicting destination addresses".into());
    }
    let q = Query {
        domain: literal.is_none().then_some(args.destination.as_str()),
        destination: literal.or(args.ip),
        dst_port: args.port,
        process_name: args.process.as_deref(),
        network: args.network.as_deref(),
        ..Query::default()
    };
    Ok(match table.evaluate(&q) {
        Decision::Matched {
            index,
            kind,
            target,
        } => json!({"status":"matched","rule_index":index,"kind":kind,"target":target}),
        Decision::NeedsAddress { index } => json!({"status":"needs_address","rule_index":index}),
        Decision::NoMatch => json!({"status":"no_match"}),
    })
}

fn explain(args: &Why, text: &str) -> Result<Value, String> {
    let p = load_ir(args.format, text)?;
    use cn_ir::model::RoutingMode;
    if p.mode != RoutingMode::Rule {
        return Err("why requires rule mode".into());
    }
    let table = RuleTable::compile(&p.rules).map_err(|e| e.to_string())?;
    explain_table(args, &table)
}

fn read_profile(path: &Path) -> Result<String, String> {
    const MAX: u64 = 8 * 1024 * 1024;
    let file = File::open(path).map_err(|_| "cannot open profile")?;
    let mut bytes = Vec::new();
    file.take(MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read profile")?;
    if bytes.len() as u64 > MAX {
        return Err("profile exceeds 8 MiB".into());
    }
    String::from_utf8(bytes).map_err(|_| "profile is not UTF-8".into())
}

async fn handle_control_client(
    stream: TcpStream,
    runtime: Arc<ProxyRuntime>,
    profile_path: PathBuf,
    format: Format,
) {
    let _ = timeout(Duration::from_secs(5), async move {
        let (reader, mut writer) = stream.into_split();
        let mut bounded = BufReader::new(reader.take(64 * 1024));
        let mut line = String::new();
        if bounded.read_line(&mut line).await.ok().unwrap_or(0) == 0 {
            return;
        }
        let response = match serde_json::from_str::<Value>(&line) {
            Ok(cmd) => match cmd.get("op").and_then(Value::as_str) {
                Some("stats") => json!({
                    "ok": true,
                    "stats": runtime.snapshot(),
                }),
                Some("select") => {
                    let group = cmd.get("group").and_then(Value::as_str);
                    let member = cmd.get("member").and_then(Value::as_str);
                    match (group, member) {
                        (Some(g), Some(m)) => match runtime.select_group(g, m) {
                            Ok(()) => json!({"ok": true}),
                            Err(e) => json!({"ok": false, "error": e.to_string()}),
                        },
                        _ => json!({"ok": false, "error": "select requires string group and member"}),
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
        Command::Why(args) => {
            if let Some(cnrb_path) = &args.cnrb {
                let table = RuleTable::mmap_cnrb(cnrb_path, true).map_err(|e| e.to_string())?;
                explain_table(&args, &table).map(Some)
            } else {
                let profile_path = args.profile.as_deref().ok_or("missing --profile")?;
                explain(&args, &read_profile(profile_path)?).map(Some)
            }
        }
        Command::CompileRules(args) => {
            let p = load_ir(args.format, &read_profile(&args.profile)?)?;
            if p.mode != cn_ir::model::RoutingMode::Rule {
                return Err("compile-rules requires rule mode".into());
            }
            let table = RuleTable::compile(&p.rules).map_err(|e| e.to_string())?;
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
        Command::Convert(args) => {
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
        Command::Dns {
            profile,
            tls_ca_cert,
        } => {
            let ir = import_clash_yaml(&read_profile(&profile)?).map_err(|e| e.to_string())?;
            let roots = load_root_store(tls_ca_cert.as_deref())?;
            let dns = ConfiguredDns::from_config_with_roots(&ir.dns, roots)
                .map_err(|e| e.to_string())?;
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
        Command::Proxy(args) => {
            let ir = load_ir(args.format, &read_profile(&args.profile)?)?;
            let listen = args
                .listen
                .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, ir.mixed_port)));
            if let Some(ctrl) = args.control {
                if !ctrl.ip().is_loopback() {
                    return Err("control listener requires a loopback address".into());
                }
            }
            let roots = load_root_store(args.tls_ca_cert.as_deref())?;
            let runtime = ProxyRuntime::from_profile_with_roots(&ir, roots.clone())
                .map_err(|e| e.to_string())?;
            let shared_dns = if args.enable_dns {
                let dns = SharedDns::from_config_with_roots(&ir.dns, roots)
                    .map_err(|e| e.to_string())?;
                runtime.attach_dns(Some(dns.clone()));
                Some(dns)
            } else {
                None
            };
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(async {
                    let server =
                        Socks5Server::bind_runtime(listen, Arc::clone(&runtime), Limits::default())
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
                    let dns_pair = match &shared_dns {
                        Some(dns) => {
                            let (udp, tcp) = dns.bind_pair().await?;
                            let dns_addr = udp.local_addr()?;
                            if dns_addr == proxy_bound
                                || control_listener
                                    .as_ref()
                                    .and_then(|c| c.local_addr().ok())
                                    == Some(dns_addr)
                            {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "DNS listener conflicts with proxy or control listener",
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
                            let _ = serve_control(ctrl, ctrl_runtime, profile_path, format).await;
                        });
                    }
                    if let (Some(dns), Some((udp, tcp, _))) = (shared_dns, dns_pair) {
                        tokio::spawn(async move {
                            let _ = dns.serve(udp, tcp).await;
                        });
                    }
                    server.serve(std::future::pending()).await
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
            ExitCode::SUCCESS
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
        let Command::Why(mut args) =
            Cli::try_parse_from(["cn", "why", "test.example", "--profile", "input.yaml"])
                .unwrap()
                .command
        else {
            panic!("expected why")
        };
        let input = "secret: test-fixture\nrules: ['IP-CIDR,10.0.0.0/8,DIRECT','MATCH,REJECT']";
        assert_eq!(
            explain(&args, input).unwrap(),
            json!({"status":"needs_address","rule_index":0})
        );
        args.ip = Some("192.0.2.1".parse().unwrap());
        assert_eq!(
            explain(&args, input).unwrap(),
            json!({"status":"matched","rule_index":1,"kind":"MATCH","target":"REJECT"})
        );
    }
}
