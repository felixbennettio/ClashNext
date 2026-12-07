use cn_ir::{clash::import_clash_yaml, model::IrProfile, singbox, surge};
use cn_rules::Query;
use std::{fs::File, io::Read, path::Path};

pub const DEFAULT: &[u8] = include_bytes!("../default.yaml");

pub fn read(path: &Path) -> Result<Vec<u8>, &'static str> {
    let file = File::open(path).map_err(|_| "Cannot open profile")?;
    if !file
        .metadata()
        .map_err(|_| "Cannot stat profile")?
        .is_file()
    {
        return Err("Expected a regular profile file");
    }
    let mut bytes = Vec::new();
    file.take(cn_client::MAX_PROFILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Cannot read profile")?;
    Ok(bytes)
}

pub fn format(path: &Path) -> &'static str {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("json") => "singbox",
        Some("conf") => "surge",
        _ => "clash",
    }
}

pub fn parse(format: &str, bytes: &[u8]) -> Result<IrProfile, &'static str> {
    if bytes.len() > cn_client::MAX_PROFILE_BYTES {
        return Err("Profile exceeds 8 MiB");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "Invalid profile encoding")?;
    match format {
        "clash" => import_clash_yaml(text),
        "surge" => surge::import_surge_conf(text),
        "singbox" => singbox::import_singbox_json(text),
        _ => return Err("Unsupported profile format"),
    }
    .map_err(|_| "Invalid profile")
}

pub fn inspect(path: &Path, target: &str) -> Result<String, &'static str> {
    let bytes = read(path)?;
    let ip = target.parse().ok();
    let query = Query {
        domain: ip.is_none().then_some(target),
        destination: ip,
        network: Some("tcp"),
        ..Query::default()
    };
    let report = cn_client::inspect(format(path), &bytes, (!target.is_empty()).then_some(&query));
    serde_json::to_string_pretty(&report).map_err(|_| "Cannot display profile report")
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_dataplane::runtime::ProxyRuntime;
    use cn_ir::model::RoutingMode;
    use serde_json::Value;

    #[tokio::test]
    async fn checking_disk_profile_does_not_change_live_selection_or_mode() {
        let runtime = ProxyRuntime::from_profile(&parse("clash", DEFAULT).unwrap()).unwrap();
        runtime.select_group("Local policy", "DIRECT").unwrap();
        runtime.set_routing_mode(RoutingMode::Direct);
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("default.yaml");
        let report: Value = serde_json::from_str(&inspect(&path, "example.test").unwrap()).unwrap();
        assert_eq!(report["origin"], "offline_profile");
        assert_eq!(report["decision"]["target"], "Local policy");
        let live = runtime.snapshot_v2_typed(false);
        assert_eq!(live.origin, "live_runtime");
        assert_eq!(live.mode, "direct");
        assert_eq!(live.groups["Local policy"].now, "DIRECT");
        assert!(live.connections.is_empty());
        let trace = runtime.trace_live("example.test", None, None, Some("tcp"), None, None);
        assert_eq!(trace["final_action"], "direct");
    }
}
