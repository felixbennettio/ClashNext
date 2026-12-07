//! Offline compile-time catalog for `RULE-SET`, `GEOIP`, and `GEOSITE` expansion into `CNRB` v1.

use crate::cnrb::port_range;
use cn_ir::model::{IrProfile, RuleSetBehavior};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use regex::Regex;
use serde::Deserialize;
use std::{
    borrow::Cow,
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Component, Path, PathBuf},
};
use thiserror::Error;

pub const MAX_RULESET_FILE_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_GEO_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeositeRule {
    Exact(String),
    Suffix(String),
    Keyword(String),
    Regex(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSetEntry {
    ExactDomain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(String),
    Ipv4Cidr { net: Ipv4Net, no_resolve: bool },
    Ipv6Cidr { net: Ipv6Net, no_resolve: bool },
    DstPort { lo: u16, hi: u16 },
    SrcPort { lo: u16, hi: u16 },
    ProcessName(String),
    ProcessPath(String),
    Network(String),
}

pub type RuleSetEntries = Vec<RuleSetEntry>;

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("rule-set path '{0}' escapes rule-set directory")]
    PathTraversal(String),
    #[error("cannot read asset '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("asset '{path}' exceeds {limit_mib} MiB limit")]
    TooLarge { path: String, limit_mib: u64 },
    #[error("asset '{path}' is not valid UTF-8")]
    InvalidUtf8 { path: String },
    #[error("rule-set '{name}': {reason}")]
    InvalidRuleSet { name: String, reason: &'static str },
    #[error("geoip dataset: {0}")]
    InvalidGeoip(&'static str),
    #[error("geosite dataset: {0}")]
    InvalidGeosite(&'static str),
}

/// Built-in private and special-use networks for `GEOIP,LAN` and `GEOIP,PRIVATE`.
/// Deliberately excludes Fake-IPv4 (`198.18.0.0/15`) and Fake-IPv6 (`fc00::/18`).
pub fn builtin_private_nets() -> Vec<IpNet> {
    vec![
        IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()),
        IpNet::V4(Ipv4Net::new(Ipv4Addr::new(100, 64, 0, 0), 10).unwrap()),
        IpNet::V4(Ipv4Net::new(Ipv4Addr::new(127, 0, 0, 0), 8).unwrap()),
        IpNet::V4(Ipv4Net::new(Ipv4Addr::new(169, 254, 0, 0), 16).unwrap()),
        IpNet::V4(Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 0), 12).unwrap()),
        IpNet::V4(Ipv4Net::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap()),
        IpNet::V6(Ipv6Net::new(Ipv6Addr::LOCALHOST, 128).unwrap()),
        IpNet::V6(Ipv6Net::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 8).unwrap()),
        IpNet::V6(Ipv6Net::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10).unwrap()),
    ]
}

#[derive(Debug, Clone, Default)]
pub struct RuleCatalog {
    pub rule_sets: BTreeMap<String, RuleSetEntries>,
    pub geoip: BTreeMap<String, Vec<IpNet>>,
    pub geosite: BTreeMap<String, Vec<GeositeRule>>,
}

impl RuleCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a compile-time `RuleCatalog` from inline `profile.rule_providers` and optional
    /// local asset paths (`rule_set_dir`, `geoip_path`, `geosite_path`).
    ///
    /// Providers with neither inline `payload` nor a present file under `rule_set_dir` are
    /// omitted from `rule_sets` so compilation only fails if a `RULE-SET` rule references them.
    pub fn from_profile(
        profile: &IrProfile,
        rule_set_dir: Option<&Path>,
        geoip_path: Option<&Path>,
        geosite_path: Option<&Path>,
    ) -> Result<Self, CatalogError> {
        let mut catalog = Self::new();

        for (name, provider) in &profile.rule_providers {
            if !provider.payload.is_empty() {
                let entries =
                    Self::parse_rule_set_payload(name, provider.behavior, &provider.payload)?;
                catalog.rule_sets.insert(name.clone(), entries);
                continue;
            }
            if let (Some(base_dir), Some(rel)) = (rule_set_dir, provider.path.as_deref()) {
                let resolved = resolve_safe_relative_path(base_dir, rel)?;
                if let Some(text) = read_optional_utf8(&resolved, MAX_RULESET_FILE_BYTES, 8)? {
                    let entries = Self::parse_rule_set_file_str(
                        name,
                        provider.behavior,
                        &provider.format,
                        Some(&resolved),
                        &text,
                    )?;
                    catalog.rule_sets.insert(name.clone(), entries);
                }
            }
        }

        if let Some(path) = geoip_path {
            let text = read_required_utf8(path, MAX_GEO_FILE_BYTES, 16)?;
            catalog.geoip = Self::parse_geoip_str(&text)?;
        }

        if let Some(path) = geosite_path {
            let text = read_required_utf8(path, MAX_GEO_FILE_BYTES, 16)?;
            catalog.geosite = Self::parse_geosite_str(&text)?;
        }

        Ok(catalog)
    }

    pub fn parse_rule_set_payload(
        name: &str,
        behavior: RuleSetBehavior,
        payload: &[String],
    ) -> Result<RuleSetEntries, CatalogError> {
        let mut out = Vec::with_capacity(payload.len());
        for raw in payload {
            out.push(parse_entry_for_behavior(name, behavior, raw)?);
        }
        Ok(out)
    }

    pub fn parse_rule_set_str(
        name: &str,
        behavior: RuleSetBehavior,
        format: &str,
        text: &str,
    ) -> Result<RuleSetEntries, CatalogError> {
        Self::parse_rule_set_file_str(name, behavior, format, None, text)
    }

    fn parse_rule_set_file_str(
        name: &str,
        behavior: RuleSetBehavior,
        format: &str,
        file_path: Option<&Path>,
        text: &str,
    ) -> Result<RuleSetEntries, CatalogError> {
        let ext = file_path
            .and_then(Path::extension)
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if matches!(ext.as_deref(), Some("mrs" | "srs")) {
            return Err(CatalogError::InvalidRuleSet {
                name: name.to_owned(),
                reason: "binary rule-set files are unsupported",
            });
        }
        let fmt = format.trim().to_ascii_lowercase();
        let is_text =
            fmt == "text" || (fmt.is_empty() && matches!(ext.as_deref(), Some("txt" | "list")));
        if is_text {
            let mut out = Vec::new();
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                out.push(parse_entry_for_behavior(name, behavior, trimmed)?);
            }
            return Ok(out);
        }

        if (fmt.is_empty() || fmt == "json" || fmt == "source")
            && behavior == RuleSetBehavior::Classical
            && (ext.as_deref() == Some("json") || text.trim_start().starts_with('{'))
        {
            if let Ok(sb_lines) = try_parse_singbox_source_rules(name, text) {
                return Self::parse_rule_set_payload(name, RuleSetBehavior::Classical, &sb_lines);
            }
        }

        if !matches!(fmt.as_str(), "" | "yaml" | "json" | "source") {
            return Err(CatalogError::InvalidRuleSet {
                name: name.to_owned(),
                reason: "unsupported rule-set format",
            });
        }

        #[derive(Deserialize)]
        struct ClashRuleSetDoc {
            payload: Vec<String>,
        }

        let doc: ClashRuleSetDoc =
            serde_yaml::from_str(text).map_err(|_| CatalogError::InvalidRuleSet {
                name: name.to_owned(),
                reason: "invalid YAML rule-set payload",
            })?;
        Self::parse_rule_set_payload(name, behavior, &doc.payload)
    }

    pub fn parse_geoip_str(text: &str) -> Result<BTreeMap<String, Vec<IpNet>>, CatalogError> {
        let raw_map: BTreeMap<String, Vec<String>> = serde_json::from_str(text)
            .or_else(|_| serde_yaml::from_str(text))
            .map_err(|_| CatalogError::InvalidGeoip("expected JSON or YAML code-to-CIDRs map"))?;
        let mut out: BTreeMap<String, Vec<IpNet>> = BTreeMap::new();
        for (raw_code, cidrs) in raw_map {
            let code = raw_code.trim().to_ascii_lowercase();
            if code.is_empty() {
                return Err(CatalogError::InvalidGeoip("geoip tag must not be blank"));
            }
            let slot = out.entry(code).or_default();
            slot.reserve(cidrs.len());
            for c in cidrs {
                let trimmed = c.trim();
                let net = parse_ip_or_net(trimmed)
                    .ok_or(CatalogError::InvalidGeoip("invalid CIDR in geoip dataset"))?;
                slot.push(net);
            }
        }
        Ok(out)
    }

    pub fn parse_geosite_str(
        text: &str,
    ) -> Result<BTreeMap<String, Vec<GeositeRule>>, CatalogError> {
        let raw_map: BTreeMap<String, Vec<String>> = serde_json::from_str(text)
            .or_else(|_| serde_yaml::from_str(text))
            .map_err(|_| {
                CatalogError::InvalidGeosite("expected JSON or YAML tag-to-domains map")
            })?;
        let mut out: BTreeMap<String, Vec<GeositeRule>> = BTreeMap::new();
        for (raw_tag, entries) in raw_map {
            let tag = raw_tag.trim().to_ascii_lowercase();
            if tag.is_empty() {
                return Err(CatalogError::InvalidGeosite(
                    "geosite tag must not be blank",
                ));
            }
            let slot = out.entry(tag).or_default();
            slot.reserve(entries.len());
            for raw_entry in entries {
                slot.push(parse_geosite_entry(&raw_entry)?);
            }
        }
        Ok(out)
    }

    pub(crate) fn resolve_geoip(&self, code: &str) -> Option<Cow<'_, [IpNet]>> {
        let lower = code.trim().to_ascii_lowercase();
        if let Some(nets) = self.geoip.get(&lower) {
            return Some(Cow::Borrowed(nets.as_slice()));
        }
        if matches!(lower.as_str(), "lan" | "private") {
            return Some(Cow::Owned(builtin_private_nets()));
        }
        None
    }

    pub(crate) fn resolve_geosite(&self, tag: &str) -> Option<&[GeositeRule]> {
        self.geosite
            .get(&tag.trim().to_ascii_lowercase())
            .map(Vec::as_slice)
    }

    pub(crate) fn resolve_rule_set(&self, name: &str) -> Option<&[RuleSetEntry]> {
        self.rule_sets.get(name.trim()).map(Vec::as_slice)
    }
}

fn resolve_safe_relative_path(base_dir: &Path, rel: &str) -> Result<PathBuf, CatalogError> {
    let trimmed = rel.trim();
    if trimmed.is_empty() {
        return Err(CatalogError::InvalidRuleSet {
            name: String::new(),
            reason: "rule-set path must not be blank",
        });
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') || trimmed.contains(':') {
        return Err(CatalogError::PathTraversal(trimmed.to_owned()));
    }
    let mut out = base_dir.to_path_buf();
    let mut pushed_any = false;
    for part in trimmed.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => return Err(CatalogError::PathTraversal(trimmed.to_owned())),
            seg => {
                if Path::new(seg)
                    .components()
                    .any(|c| !matches!(c, Component::Normal(_)))
                {
                    return Err(CatalogError::PathTraversal(trimmed.to_owned()));
                }
                out.push(seg);
                pushed_any = true;
            }
        }
    }
    if !pushed_any {
        return Err(CatalogError::PathTraversal(trimmed.to_owned()));
    }
    Ok(out)
}

fn read_optional_utf8(
    path: &Path,
    limit: u64,
    limit_mib: u64,
) -> Result<Option<String>, CatalogError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(CatalogError::Io {
                path: path.display().to_string(),
                source,
            })
        }
    };
    read_file_utf8(file, path, limit, limit_mib).map(Some)
}

fn read_required_utf8(path: &Path, limit: u64, limit_mib: u64) -> Result<String, CatalogError> {
    let file = File::open(path).map_err(|source| CatalogError::Io {
        path: path.display().to_string(),
        source,
    })?;
    read_file_utf8(file, path, limit, limit_mib)
}

fn read_file_utf8(
    file: File,
    path: &Path,
    limit: u64,
    limit_mib: u64,
) -> Result<String, CatalogError> {
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| CatalogError::Io {
            path: path.display().to_string(),
            source,
        })?;
    if bytes.len() as u64 > limit {
        return Err(CatalogError::TooLarge {
            path: path.display().to_string(),
            limit_mib,
        });
    }
    String::from_utf8(bytes).map_err(|_| CatalogError::InvalidUtf8 {
        path: path.display().to_string(),
    })
}

fn clean_domain_token(raw: &str) -> Option<String> {
    let key = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if key.is_empty()
        || key.starts_with('.')
        || key
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | ',' | ':'))
    {
        return None;
    }
    Some(key)
}

fn parse_ip_or_net(raw: &str) -> Option<IpNet> {
    raw.parse::<IpNet>()
        .ok()
        .or_else(|| raw.parse::<IpAddr>().ok().map(IpNet::from))
}

fn parse_entry_for_behavior(
    name: &str,
    behavior: RuleSetBehavior,
    raw: &str,
) -> Result<RuleSetEntry, CatalogError> {
    match behavior {
        RuleSetBehavior::Domain => parse_domain_entry(name, raw),
        RuleSetBehavior::Ipcidr => parse_ipcidr_entry(name, raw),
        RuleSetBehavior::Classical => parse_classical_entry(name, raw),
    }
}

fn parse_domain_entry(name: &str, raw: &str) -> Result<RuleSetEntry, CatalogError> {
    let s = raw.trim();
    let bad = || CatalogError::InvalidRuleSet {
        name: name.to_owned(),
        reason: "invalid domain rule-set entry",
    };
    if let Some(rest) = s.strip_prefix("+.").or_else(|| s.strip_prefix('.')) {
        let suffix = clean_domain_token(rest).ok_or_else(bad)?;
        return Ok(RuleSetEntry::DomainSuffix(suffix));
    }
    if let Some(rest) = s.strip_prefix("*.") {
        let suffix = clean_domain_token(rest).ok_or_else(bad)?;
        return Ok(RuleSetEntry::DomainRegex(format!(
            "^[^.]+\\.{}$",
            regex::escape(&suffix)
        )));
    }
    let exact = clean_domain_token(s).ok_or_else(bad)?;
    Ok(RuleSetEntry::ExactDomain(exact))
}

fn parse_ipcidr_entry(name: &str, raw: &str) -> Result<RuleSetEntry, CatalogError> {
    let s = raw.trim();
    let bad = || CatalogError::InvalidRuleSet {
        name: name.to_owned(),
        reason: "invalid CIDR in ipcidr rule-set",
    };
    let (cidr_str, no_resolve) = match s.split_once(',') {
        None => (s, false),
        Some((c, flag)) if flag.trim() == "no-resolve" => (c.trim(), true),
        Some(_) => return Err(bad()),
    };
    match parse_ip_or_net(cidr_str).ok_or_else(bad)? {
        IpNet::V4(net) => Ok(RuleSetEntry::Ipv4Cidr { net, no_resolve }),
        IpNet::V6(net) => Ok(RuleSetEntry::Ipv6Cidr { net, no_resolve }),
    }
}

fn parse_classical_entry(name: &str, raw: &str) -> Result<RuleSetEntry, CatalogError> {
    let bad = |reason| CatalogError::InvalidRuleSet {
        name: name.to_owned(),
        reason,
    };
    let s = raw.trim();
    let Some((kind_raw, rest_raw)) = s.split_once(',') else {
        return Err(bad("expected KIND,PAYLOAD in classical rule-set"));
    };
    let kind = kind_raw.trim().to_ascii_uppercase();
    let rest = rest_raw.trim();
    if rest.is_empty() {
        return Err(bad("empty payload in classical rule-set"));
    }
    match kind.as_str() {
        "DOMAIN" => {
            if rest.contains(',') {
                return Err(bad("unexpected extra fields in DOMAIN entry"));
            }
            let key = clean_domain_token(rest).ok_or_else(|| bad("invalid DOMAIN entry"))?;
            Ok(RuleSetEntry::ExactDomain(key))
        }
        "DOMAIN-SUFFIX" => {
            if rest.contains(',') {
                return Err(bad("unexpected extra fields in DOMAIN-SUFFIX entry"));
            }
            let stripped = rest
                .strip_prefix("+.")
                .or_else(|| rest.strip_prefix('.'))
                .unwrap_or(rest);
            let key =
                clean_domain_token(stripped).ok_or_else(|| bad("invalid DOMAIN-SUFFIX entry"))?;
            Ok(RuleSetEntry::DomainSuffix(key))
        }
        "DOMAIN-KEYWORD" => {
            if rest.contains(',') || rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(bad("invalid DOMAIN-KEYWORD entry"));
            }
            let key = rest.trim_end_matches('.').to_ascii_lowercase();
            if key.is_empty() {
                return Err(bad("empty DOMAIN-KEYWORD entry"));
            }
            Ok(RuleSetEntry::DomainKeyword(key))
        }
        "DOMAIN-REGEX" => {
            Regex::new(rest).map_err(|_| bad("invalid DOMAIN-REGEX pattern"))?;
            Ok(RuleSetEntry::DomainRegex(rest.to_owned()))
        }
        "IP-CIDR" | "IP-CIDR6" => {
            let (cidr_str, no_resolve) = match rest.split_once(',') {
                None => (rest, false),
                Some((c, flag)) if flag.trim() == "no-resolve" => (c.trim(), true),
                Some(_) => return Err(bad("invalid IP-CIDR option in classical rule-set")),
            };
            let net: IpNet = cidr_str
                .parse()
                .map_err(|_| bad("invalid CIDR in classical rule-set"))?;
            if net.addr().is_ipv6() != (kind == "IP-CIDR6") {
                return Err(bad("CIDR family mismatch in classical rule-set"));
            }
            match net {
                IpNet::V4(v4) => Ok(RuleSetEntry::Ipv4Cidr {
                    net: v4,
                    no_resolve,
                }),
                IpNet::V6(v6) => Ok(RuleSetEntry::Ipv6Cidr {
                    net: v6,
                    no_resolve,
                }),
            }
        }
        "DST-PORT" => {
            if rest.contains(',') {
                return Err(bad("unexpected extra fields in DST-PORT entry"));
            }
            let (lo, hi) = port_range(rest).ok_or_else(|| bad("invalid DST-PORT range"))?;
            Ok(RuleSetEntry::DstPort { lo, hi })
        }
        "SRC-PORT" => {
            if rest.contains(',') {
                return Err(bad("unexpected extra fields in SRC-PORT entry"));
            }
            let (lo, hi) = port_range(rest).ok_or_else(|| bad("invalid SRC-PORT range"))?;
            Ok(RuleSetEntry::SrcPort { lo, hi })
        }
        "PROCESS-NAME" => {
            if rest.contains(',') {
                return Err(bad("unexpected extra fields in PROCESS-NAME entry"));
            }
            Ok(RuleSetEntry::ProcessName(rest.to_owned()))
        }
        "PROCESS-PATH" => {
            if rest.contains(',') {
                return Err(bad("unexpected extra fields in PROCESS-PATH entry"));
            }
            Ok(RuleSetEntry::ProcessPath(rest.to_owned()))
        }
        "NETWORK" => {
            if rest.contains(',')
                || !(rest.eq_ignore_ascii_case("tcp") || rest.eq_ignore_ascii_case("udp"))
            {
                return Err(bad("NETWORK entry must be tcp or udp"));
            }
            Ok(RuleSetEntry::Network(rest.to_ascii_lowercase()))
        }
        _ => Err(bad("unsupported predicate in classical rule-set")),
    }
}

fn parse_geosite_entry(raw: &str) -> Result<GeositeRule, CatalogError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(CatalogError::InvalidGeosite(
            "geosite entry must not be blank",
        ));
    }
    if let Some(rest) = s.strip_prefix("full:") {
        let d = clean_domain_token(rest).ok_or(CatalogError::InvalidGeosite(
            "invalid full: domain in geosite",
        ))?;
        return Ok(GeositeRule::Exact(d));
    }
    if let Some(rest) = s.strip_prefix("domain:") {
        let stripped = rest.trim().strip_prefix('.').unwrap_or(rest.trim());
        let d = clean_domain_token(stripped).ok_or(CatalogError::InvalidGeosite(
            "invalid domain: suffix in geosite",
        ))?;
        return Ok(GeositeRule::Suffix(d));
    }
    if let Some(rest) = s.strip_prefix("keyword:") {
        let kw = rest.trim().trim_end_matches('.').to_ascii_lowercase();
        if kw.is_empty() || kw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(CatalogError::InvalidGeosite(
                "invalid keyword: entry in geosite",
            ));
        }
        return Ok(GeositeRule::Keyword(kw));
    }
    if let Some(rest) = s.strip_prefix("regexp:") {
        let pat = rest.trim();
        if pat.is_empty() || Regex::new(pat).is_err() {
            return Err(CatalogError::InvalidGeosite(
                "invalid regexp: pattern in geosite",
            ));
        }
        return Ok(GeositeRule::Regex(pat.to_owned()));
    }
    if s.contains(':') {
        return Err(CatalogError::InvalidGeosite(
            "unsupported geosite entry prefix",
        ));
    }
    let stripped = s
        .strip_prefix("+.")
        .or_else(|| s.strip_prefix('.'))
        .unwrap_or(s);
    let d = clean_domain_token(stripped).ok_or(CatalogError::InvalidGeosite(
        "invalid domain suffix in geosite",
    ))?;
    Ok(GeositeRule::Suffix(d))
}

fn try_parse_singbox_source_rules(name: &str, text: &str) -> Result<Vec<String>, CatalogError> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    impl OneOrMany {
        fn into_vec(self) -> Vec<String> {
            match self {
                Self::One(v) => vec![v],
                Self::Many(v) => v,
            }
        }
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct HeadlessRule {
        domain: Option<OneOrMany>,
        domain_suffix: Option<OneOrMany>,
        domain_keyword: Option<OneOrMany>,
        domain_regex: Option<OneOrMany>,
        ip_cidr: Option<OneOrMany>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SourceDoc {
        #[allow(dead_code)]
        version: Option<u8>,
        rules: Vec<HeadlessRule>,
    }

    let doc: SourceDoc = serde_json::from_str(text).map_err(|_| CatalogError::InvalidRuleSet {
        name: name.to_owned(),
        reason: "not a Sing-box source rule-set",
    })?;
    let mut out = Vec::new();
    for rule in doc.rules {
        if let Some(vals) = rule.domain {
            for v in vals.into_vec() {
                out.push(format!("DOMAIN,{}", v.trim()));
            }
        }
        if let Some(vals) = rule.domain_suffix {
            for v in vals.into_vec() {
                let s = v.trim().strip_prefix('.').unwrap_or(v.trim());
                out.push(format!("DOMAIN-SUFFIX,{s}"));
            }
        }
        if let Some(vals) = rule.domain_keyword {
            for v in vals.into_vec() {
                out.push(format!("DOMAIN-KEYWORD,{}", v.trim()));
            }
        }
        if let Some(vals) = rule.domain_regex {
            for v in vals.into_vec() {
                out.push(format!("DOMAIN-REGEX,{}", v.trim()));
            }
        }
        if let Some(vals) = rule.ip_cidr {
            for v in vals.into_vec() {
                let c = v.trim();
                let prefix = if c.contains(':') {
                    "IP-CIDR6"
                } else {
                    "IP-CIDR"
                };
                out.push(format!("{prefix},{c}"));
            }
        }
    }
    Ok(out)
}
