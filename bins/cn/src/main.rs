use clap::{Parser, Subcommand, ValueEnum};
use cn_dataplane::{runtime::ProxyRuntime, Limits, Socks5Server};
use cn_ir::{clash::import_clash_yaml, model::IrProfile, surge::import_surge_conf};
use cn_rules::{Decision, Query, RuleTable};
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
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
    /// Serve profile-defined DNS over UDP and TCP on loopback until interrupted.
    Dns {
        #[arg(long)]
        profile: PathBuf,
    },
    /// Serve profile-defined SOCKS5 TCP CONNECT routing on loopback until interrupted.
    Proxy(Proxy),
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Clash,
    Surge,
}

#[derive(clap::Args)]
struct Why {
    destination: String,
    #[arg(long)]
    profile: PathBuf,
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
}

fn load_ir(format: Format, text: &str) -> Result<IrProfile, String> {
    match format {
        Format::Clash => import_clash_yaml(text),
        Format::Surge => import_surge_conf(text),
    }
    .map_err(|e| e.to_string())
}

fn explain(args: &Why, text: &str) -> Result<Value, String> {
    let p = load_ir(args.format, text)?;
    use cn_ir::model::RoutingMode;
    if p.mode != RoutingMode::Rule {
        return Err("why requires rule mode".into());
    }
    let table = RuleTable::compile(&p.rules).map_err(|e| e.to_string())?;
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

fn read_profile(path: &std::path::Path) -> Result<String, String> {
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
        Command::Why(args) => explain(&args, &read_profile(&args.profile)?).map(Some),
        Command::Dns { profile } => {
            let ir = import_clash_yaml(&read_profile(&profile)?).map_err(|e| e.to_string())?;
            let dns = cn_dns::configured::ConfiguredDns::from_config(&ir.dns)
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
            let runtime = ProxyRuntime::from_profile(&ir).map_err(|e| e.to_string())?;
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
                    let ready = match &control_listener {
                        Some(ctrl) => json!({
                            "listening": proxy_bound.to_string(),
                            "control": ctrl.local_addr()?.to_string(),
                        }),
                        None => json!({"listening": proxy_bound.to_string()}),
                    };
                    println!("{ready}");
                    io::stdout().flush()?;
                    if let Some(ctrl) = control_listener {
                        let ctrl_runtime = Arc::clone(&runtime);
                        let profile_path = args.profile.clone();
                        let format = args.format;
                        tokio::spawn(async move {
                            let _ = serve_control(ctrl, ctrl_runtime, profile_path, format).await;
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
