use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
};

pub struct Tray {
    pub actions: Receiver<String>,
    status: SyncSender<String>,
}

impl Tray {
    pub fn start() -> Self {
        let (actions_tx, actions) = mpsc::channel();
        let (status, lines) = mpsc::sync_channel::<String>(1);
        thread::spawn(move || {
            let icon = std::env::current_exe()
                .ok()
                .map(|path| path.with_file_name("clashnext.png"));
            let Ok(mut child) = Command::new("/usr/bin/python3")
                .args(["-I", "-u", "-c", include_str!("tray.py")])
                .args(icon)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
            else {
                return;
            };
            let mut input = child.stdin.take().unwrap();
            let output = child.stdout.take().unwrap();
            thread::spawn(move || {
                for line in lines {
                    if writeln!(input, "{line}").is_err() {
                        break;
                    }
                }
            });
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                if actions_tx.send(line).is_err() {
                    break;
                }
            }
            let _ = child.wait();
        });
        Self { actions, status }
    }
    pub fn publish(&self, state: String) {
        let _ = self.status.try_send(state);
    }
}

pub async fn system_dark() -> bool {
    let out = tokio::process::Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--timeout",
            "2",
            "--dest",
            "org.freedesktop.portal.Desktop",
            "--object-path",
            "/org/freedesktop/portal/desktop",
            "--method",
            "org.freedesktop.portal.Settings.Read",
            "org.freedesktop.appearance",
            "color-scheme",
        ])
        .output()
        .await;
    out.is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("uint32 1"))
}
