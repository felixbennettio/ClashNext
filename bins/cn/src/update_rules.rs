use clap::Args as ClapArgs;
use cn_updater::{parse_public_key, update_rules, Source};
use serde_json::Value;
use std::path::PathBuf;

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
