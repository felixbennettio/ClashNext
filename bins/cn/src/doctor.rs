use super::*;
use cn_dns::{DnsClassifier, DnsRoute};
use ring::digest::{digest, SHA256};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(clap::Args)]
pub(crate) struct Args {
    #[arg(long)]
    profile: PathBuf,
    #[arg(long, value_enum, default_value = "clash")]
    format: Format,
    /// Verify the embedded SHA-256 and rule encoding of this CNRB file.
    #[arg(long)]
    cnrb: Option<PathBuf>,
    /// Query a running proxy's loopback JSON control socket.
    #[arg(long)]
    control: Option<SocketAddr>,
    /// Resolve this name through its profile-selected resolver.
    #[arg(long)]
    dns_name: Option<String>,
    /// Actively measure node latency against this HTTP(S) endpoint.
    #[arg(long)]
    probe_url: Option<String>,
    /// Limit the active probe to one named node or group.
    #[arg(long, requires = "probe_url")]
    node: Option<String>,
    #[arg(long)]
    tls_ca_cert: Option<PathBuf>,
    /// Check a trusted Mihomo executable's reported version.
    #[cfg(feature = "direct_edition")]
    #[arg(long)]
    bridge_mihomo: Option<PathBuf>,
    /// Check a trusted sing-box executable's reported version.
    #[cfg(feature = "direct_edition")]
    #[arg(long)]
    bridge_singbox: Option<PathBuf>,
    /// Check a trusted Xray executable's reported version.
    #[cfg(feature = "direct_edition")]
    #[arg(long)]
    bridge_xray: Option<PathBuf>,
}

pub(crate) fn live(runtime: &ProxyRuntime) -> Value {
    let pool = runtime.dns().map(|dns| dns.fake_pool_usage());
    json!({
        "ok": true,
        "schema": 1,
        "mode": runtime.routing_mode(),
        "fake_pool": pool,
        "active_connections": runtime.snapshot().active_connections,
    })
}

async fn read_control(addr: SocketAddr) -> Result<Value, &'static str> {
    if !addr.ip().is_loopback() {
        return Err("requires_loopback");
    }
    let query = async {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|_| "connection_failed")?;
        stream
            .write_all(b"{\"op\":\"diagnostics\"}\n")
            .await
            .map_err(|_| "request_failed")?;
        let mut bytes = Vec::new();
        BufReader::new(stream.take(4097))
            .read_until(b'\n', &mut bytes)
            .await
            .map_err(|_| "read_failed")?;
        if bytes.len() > 4096 {
            return Err("invalid_response");
        }
        let report: Value = serde_json::from_slice(&bytes).map_err(|_| "invalid_response")?;
        if report["schema"] != 1 || report["ok"] != true {
            return Err("unsupported_response");
        }
        Ok(report)
    };
    timeout(Duration::from_secs(2), query)
        .await
        .map_err(|_| "timeout")?
}

fn artifact(path: Option<&Path>) -> Value {
    let Some(path) = path else {
        return json!({"status":"not_requested"});
    };
    match read_bounded_bytes(path, 64 * 1024 * 1024)
        .ok()
        .and_then(|bytes| RuleTable::from_cnrb_bytes(bytes, true).ok())
    {
        Some(table) => {
            json!({"status":"verified", "payload_sha256":table.header().sha256_hex(), "rules":table.header().rule_count})
        }
        None => json!({"status":"failed", "reason":"unreadable_or_invalid_cnrb"}),
    }
}

async fn dns_check(ir: &IrProfile, roots: &RootCertStore, name: Option<&str>) -> Value {
    if !ir.dns.enable {
        return json!({"status":"disabled"});
    }
    let Ok(resolver) = SharedDns::from_config_with_roots(&ir.dns, roots.clone()) else {
        return json!({"status":"invalid_resolver_config"});
    };
    let Some(name) = name else {
        return json!({"status":"configured", "probe":"not_requested"});
    };
    let route = DnsClassifier::new(&ir.dns.tailscale_magic_domain, &ir.dns.domestic_suffixes)
        .ok()
        .and_then(|c| c.classify(name).ok());
    let Some(route) = route else {
        return json!({"status":"invalid_query"});
    };
    let (label, endpoint) = match route {
        DnsRoute::Domestic => ("domestic", ir.dns.direct_nameservers.first()),
        DnsRoute::Upstream => ("upstream", ir.dns.proxy_nameservers.first()),
        DnsRoute::MagicDns => ("magic", ir.dns.magic_nameserver.as_ref()),
    };
    let transport = endpoint.map(|s| {
        if s.starts_with("https://") {
            "https"
        } else if s.starts_with("tls://") {
            "tls"
        } else {
            "udp_tcp"
        }
    });
    let outcome = match timeout(
        Duration::from_secs(5),
        resolver.resolve_ip_for_routing(name),
    )
    .await
    {
        Ok(Ok(Some(_))) => "answered",
        Ok(Ok(None)) => "no_address",
        Ok(Err(_)) => "query_failed",
        Err(_) => "timeout",
    };
    json!({"status":outcome, "selected_route":label, "configured_transport":transport,"policy":"selected_resolver_only"})
}

#[cfg(feature = "direct_edition")]
async fn engine_version(name: &str, path: &Path, flag: &str) -> Value {
    use std::process::Stdio;
    let probe = async {
        let executable = path.canonicalize().map_err(|_| "executable_unavailable")?;
        let mut child = tokio::process::Command::new(executable)
            .arg(flag)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| "spawn_failed")?;
        let mut bytes = Vec::new();
        child
            .stdout
            .take()
            .ok_or("read_failed")?
            .take(4097)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| "read_failed")?;
        if bytes.len() > 4096 {
            return Err("oversize_response");
        }
        if !child.wait().await.map_err(|_| "wait_failed")?.success() {
            return Err("unsuccessful_exit");
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| "invalid_response")?;
        let mut fields = text.lines().next().unwrap_or_default().split_whitespace();
        if !fields
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case(name))
        {
            return Err("unexpected_engine");
        }
        if name == "sing-box" && fields.next() != Some("version") {
            return Err("invalid_response");
        }
        let version = fields.next().unwrap_or_default().trim_start_matches('v');
        let parts: Vec<_> = version.split('.').collect();
        if parts.len() != 3
            || !parts
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err("invalid_version");
        }
        Ok(version.to_owned())
    };
    match timeout(Duration::from_secs(2), probe).await {
        Ok(Ok(version)) => json!({"engine":name,"status":"observed","version":version}),
        Ok(Err(reason)) => json!({"engine":name,"status":"failed","reason":reason}),
        Err(_) => json!({"engine":name,"status":"failed","reason":"timeout"}),
    }
}

async fn inspect(args: Args) -> Result<Value, String> {
    let profile = read_profile(&args.profile)?;
    let ir = load_ir(args.format, &profile).map_err(|_| "invalid profile".to_string())?;
    let fingerprint = digest(&SHA256, profile.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let roots = load_root_store(args.tls_ca_cert.as_deref())?;
    let mut fake = json!({"status":"unobserved", "enabled_in_profile":ir.dns.fake_ip_enabled});
    let controller = if let Some(addr) = args.control {
        match read_control(addr).await {
            Ok(data) => {
                if let Some(v) = data["fake_pool"]
                    .as_array()
                    .filter(|v| v.len() == 4 && v.iter().all(|x| x.as_u64().is_some()))
                {
                    fake = json!({"status":"observed", "source":"running_controller", "ipv4_used":v[0], "ipv4_capacity":v[1], "ipv6_used":v[2], "ipv6_capacity":v[3]});
                }
                json!({"status":"connected","active_connections":data["active_connections"].as_u64()})
            }
            Err(reason) => json!({"status":"unavailable","reason":reason}),
        }
    } else {
        json!({"status":"not_requested"})
    };
    let dns = dns_check(&ir, &roots, args.dns_name.as_deref()).await;
    let clock = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|v| v.as_secs());
    let mut results = Vec::new();
    let mut status = "not_requested";
    if let Some(url) = args.probe_url.as_deref() {
        if let Ok(runtime) = ProxyRuntime::from_profile_with_roots(&ir, roots.clone()) {
            let names: Vec<&str> = match args.node.as_deref() {
                Some(name) => vec![name],
                None => ir.nodes.iter().map(|n| n.name.as_str()).collect(),
            };
            if names.len() > 32 {
                return Err("more than 32 probes; choose one with --node".into());
            }
            status = "probed";
            for (index, name) in names.into_iter().enumerate() {
                let started = runtime.probe_delay(name, url, Duration::from_secs(3)).await;
                results.push(match started {
                    Ok(ms) => json!({"index":index,"status":"success","elapsed_ms":ms}),
                    Err(error) => {
                        use cn_dataplane::prober::ProbeError::*;
                        let reason = match error {
                            UnknownTarget(_) => "unknown_target",
                            InvalidUrl(_) => "invalid_url",
                            Rejected => "policy_rejected",
                            TimedOut => "timed_out",
                            ConnectFailed => "connection_failed",
                            TlsFailed => "tls_handshake_failed",
                            BadHttpResponse => "invalid_http_response",
                        };
                        json!({"index":index,"status":"failed","reason":reason})
                    }
                });
            }
        } else {
            status = "runtime_unavailable";
        }
    }
    #[cfg(feature = "direct_edition")]
    let engines = {
        let mut reports = Vec::new();
        for (name, path, flag) in [
            ("mihomo", &args.bridge_mihomo, "-v"),
            ("sing-box", &args.bridge_singbox, "version"),
            ("Xray", &args.bridge_xray, "version"),
        ] {
            if let Some(path) = path {
                reports.push(engine_version(name, path, flag).await);
            }
        }
        reports
    };
    #[cfg(not(feature = "direct_edition"))]
    let engines: Vec<Value> = Vec::new();
    Ok(json!({"schema_version":1,"checks":{
        "integrity":{"profile_sha256":fingerprint,"profile":"parsed","cnrb":artifact(args.cnrb.as_deref())},
        "fake_ip":fake,"dns":dns,"tls_clock":{"trusted_roots":roots.len(),"custom_root":args.tls_ca_cert.is_some(),"unix_seconds":clock,"clock_after_epoch":clock.is_some()},
        "outbounds":{"status":status,"results":results,"engines":engines,"external_processes_allowed":cfg!(feature="direct_edition")},"controller":controller
    }}))
}

pub(crate) fn run(args: Args) -> Result<Value, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot start diagnostics runtime".to_string())?
        .block_on(inspect(args))
}
