use std::time::Duration;
use tokio::{process::Command, time::timeout};

pub const UNIT: &str = "clashnext.service";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Status,
    Start,
    Stop,
}

async fn systemctl(args: &[&str]) -> Option<std::process::Output> {
    let mut command = Command::new("systemctl");
    command.args(["--user", "--no-pager", "--no-ask-password"]);
    command.args(args).arg(UNIT).kill_on_drop(true);
    timeout(Duration::from_secs(12), command.output())
        .await
        .ok()?
        .ok()
}

pub async fn control(action: Action) -> String {
    if action != Action::Status {
        let verb = if action == Action::Start {
            "start"
        } else {
            "stop"
        };
        if !systemctl(&[verb])
            .await
            .is_some_and(|out| out.status.success())
        {
            return format!("{verb} failed · check journalctl --user -u {UNIT}");
        }
    }
    let Some(out) = systemctl(&["show", "--property=LoadState,ActiveState"]).await else {
        return "User manager unavailable".into();
    };
    let state = String::from_utf8_lossy(&out.stdout);
    if state.lines().any(|s| s == "LoadState=not-found") {
        return "Unit not installed".into();
    }
    if out.status.success() {
        if let Some(active) = state.lines().find_map(|s| s.strip_prefix("ActiveState=")) {
            return active.to_owned();
        }
    }
    "User manager unavailable".into()
}
