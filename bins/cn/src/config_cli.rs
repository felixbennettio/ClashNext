use clap::{Args, Subcommand, ValueEnum};
use cn_client::managed_config::{Appearance, ManagedConfigStore};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Subcommand)]
pub(crate) enum Action {
    /// Create the offline example only when settings.json is absent.
    Init {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Validate settings.json and print its revision without printing credentials.
    Check {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Edit settings atomically; reject a stale file revision.
    Set(SetArgs),
}

#[derive(Args)]
pub(crate) struct SetArgs {
    #[arg(long)]
    dir: PathBuf,
    /// Exact SHA-256 returned by config init or check.
    #[arg(long)]
    revision: String,
    #[arg(long, value_enum)]
    appearance: Option<AppearanceArg>,
    /// Use rule, global, direct, or inherit (profile default).
    #[arg(long)]
    mode: Option<String>,
    /// Desired VPN state for clients that implement it; does not request permission.
    #[arg(long, value_parser = clap::value_parser!(bool))]
    tunnel_running: Option<bool>,
    #[arg(long, requires = "member")]
    group: Option<String>,
    #[arg(long, requires = "group")]
    member: Option<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum AppearanceArg {
    Light,
    Dark,
    System,
}

pub(crate) fn run(action: Action) -> Result<Value, String> {
    let store = match action {
        Action::Init { dir } => ManagedConfigStore::open_or_initialize(dir),
        Action::Check { dir } => ManagedConfigStore::open(dir),
        Action::Set(args) => {
            let mut store = ManagedConfigStore::open(args.dir).map_err(|e| e.to_string())?;
            let mut settings = store.snapshot().settings().clone();
            if args.appearance.is_none()
                && args.mode.is_none()
                && args.tunnel_running.is_none()
                && args.group.is_none()
            {
                return Err("config set requires at least one setting".into());
            }
            if let Some(value) = args.appearance {
                settings.appearance = match value {
                    AppearanceArg::Light => Appearance::Light,
                    AppearanceArg::Dark => Appearance::Dark,
                    AppearanceArg::System => Appearance::System,
                };
            }
            if let Some(value) = args.mode {
                settings.routing_mode = if value == "inherit" {
                    None
                } else {
                    Some(super::parse_routing_mode(&value).ok_or("unknown routing mode")?)
                };
            }
            if let Some(value) = args.tunnel_running {
                settings.desired_tunnel_running = value;
            }
            if let (Some(group), Some(member)) = (args.group, args.member) {
                settings.manual_group_picks.insert(group, member);
            }
            store
                .save(&args.revision, settings)
                .map_err(|e| e.to_string())?;
            Ok(store)
        }
    }
    .map_err(|e| e.to_string())?;
    let snapshot = store.snapshot();
    Ok(json!({
        "ok": true,
        "file": store.path(),
        "revision": snapshot.revision(),
        "appearance": snapshot.settings().appearance,
        "desired_tunnel_running": snapshot.settings().desired_tunnel_running,
        "mode": snapshot.effective_profile().mode,
    }))
}
