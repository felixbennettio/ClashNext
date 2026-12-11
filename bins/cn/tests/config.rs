use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn config(dir: &Path, subcommand: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["config", subcommand, "--dir"])
        .arg(dir)
        .args(args)
        .output()
        .expect("run cn config")
}

fn success(output: std::process::Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

#[test]
fn default_and_external_edits_share_a_revision_checked_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let before = success(config(dir, "init", &[]));
    assert_eq!(before["appearance"], "system");
    assert_eq!(before["desired_tunnel_running"], false);
    let file = dir.join("settings.json");
    let mut settings: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert!(settings["profile"]["source_utf8"]
        .as_str()
        .unwrap()
        .contains("192.0.2."));
    settings["appearance"] = "dark".into();
    fs::write(&file, serde_json::to_vec_pretty(&settings).unwrap()).unwrap();
    let observed = success(config(dir, "check", &[]));
    assert_eq!(observed["appearance"], "dark");
    assert_ne!(observed["revision"], before["revision"]);
    assert_eq!(
        success(config(dir, "init", &[]))["revision"],
        observed["revision"]
    );

    let rejected = config(
        dir,
        "set",
        &[
            "--revision",
            before["revision"].as_str().unwrap(),
            "--appearance",
            "light",
        ],
    );
    assert!(!rejected.status.success());
    assert_eq!(
        success(config(dir, "check", &[]))["revision"],
        observed["revision"]
    );
    let saved = success(config(
        dir,
        "set",
        &[
            "--revision",
            observed["revision"].as_str().unwrap(),
            "--appearance",
            "light",
        ],
    ));
    assert_eq!(saved["appearance"], "light");
    assert_eq!(
        success(config(dir, "check", &[]))["revision"],
        saved["revision"]
    );
    let persisted: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(persisted["appearance"], "light");
    assert_eq!(persisted["profile"], settings["profile"]);
}
