use clap::Args as ClapArgs;
use cn_dataplane::runtime::ProxyRuntime;
use cn_updater::{parse_public_key, update_rules, Source};
use serde_json::Value;
use std::{path::PathBuf, sync::Arc, time::Duration};

pub(crate) async fn follow(dir: PathBuf, runtime: Arc<ProxyRuntime>) {
    let mut last_error = None;
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let dir = dir.clone();
        let runtime = Arc::clone(&runtime);
        // Keep disk I/O and CNRB validation off the proxy's single-threaded reactor.
        let result = tokio::task::spawn_blocking(move || -> Result<(), String> {
            if cn_updater::committed_rules_changed(&dir, &runtime.rules())
                .map_err(|e| format!("{e:#}"))?
            {
                let rules = cn_updater::read_committed_rules(&dir).map_err(|e| format!("{e:#}"))?;
                runtime.reload_rules(rules).map_err(|e| e.to_string())?;
            }
            Ok(())
        })
        .await;
        let error = result.unwrap_or_else(|e| Err(e.to_string())).err();
        if error != last_error {
            if let Some(message) = &error {
                eprintln!("cn: rule update retained previous rules: {message}");
            }
            last_error = error;
        }
    }
}

#[derive(ClapArgs)]
pub(crate) struct Args {
    /// Local signed manifest. Its CNRB must be in the same directory.
    #[arg(
        long,
        conflicts_with = "manifest_url",
        required_unless_present = "manifest_url"
    )]
    manifest: Option<PathBuf>,
    /// Signed manifest URL. The CNRB is retrieved from the same origin and directory.
    #[arg(long)]
    manifest_url: Option<String>,
    /// Permit plain HTTP to a numeric loopback endpoint for controlled testing.
    #[arg(long, requires = "manifest_url")]
    allow_loopback_http: bool,
    /// Trusted Ed25519 public key (64 hex digits), supplied out of band.
    #[arg(long)]
    public_key: String,
    /// App-private directory containing the active-slot marker and the two CNRB slots.
    #[arg(long)]
    state_dir: PathBuf,
}

pub(crate) fn run(args: Args) -> Result<Value, String> {
    let key = parse_public_key(&args.public_key).map_err(|e| format!("{e:#}"))?;
    let source = match (args.manifest.as_deref(), args.manifest_url.as_deref()) {
        (Some(path), None) => Source::Offline(path),
        (None, Some(url)) => Source::Remote {
            manifest_url: url,
            allow_loopback_http: args.allow_loopback_http,
        },
        _ => return Err("choose one of --manifest or --manifest-url".into()),
    };
    let report = update_rules(source, &key, &args.state_dir).map_err(|e| format!("{e:#}"))?;
    serde_json::to_value(report).map_err(|e| e.to_string())
}
