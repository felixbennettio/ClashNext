//! Ordered evaluation of statically representable routing predicates, without network I/O.
use cn_ir::model::{RuleSpec, RuleType};
use ipnet::IpNet;
use regex::Regex;
use std::net::IpAddr;
use thiserror::Error;

#[derive(Default)]
pub struct Query<'a> {
    pub domain: Option<&'a str>,
    pub destination: Option<IpAddr>,
    pub dst_port: Option<u16>,
    pub src_port: Option<u16>,
    pub process_name: Option<&'a str>,
    pub process_path: Option<&'a str>,
    pub network: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision<'a> {
    Matched {
        index: usize,
        kind: RuleType,
        target: &'a str,
    },
    NeedsAddress {
        index: usize,
    },
    NoMatch,
}

#[derive(Debug, Error)]
#[error("rules[{index}]: {reason}")]
pub struct CompileError {
    pub index: usize,
    pub reason: &'static str,
}

enum Predicate {
    Text(String),
    Regex(Regex),
    Net(IpNet),
    Port(u16, u16),
    Any,
}
struct Entry {
    kind: RuleType,
    target: String,
    predicate: Predicate,
    no_resolve: bool,
}
pub struct RuleTable(Vec<Entry>);

fn port_range(value: &str) -> Option<(u16, u16)> {
    let (lo, hi) = value.split_once('-').unwrap_or((value, value));
    let (lo, hi) = (lo.parse().ok()?, hi.parse().ok()?);
    (lo <= hi).then_some((lo, hi))
}

impl RuleTable {
    pub fn compile(rules: &[RuleSpec]) -> Result<Self, CompileError> {
        use RuleType::*;
        let mut entries = Vec::with_capacity(rules.len());
        for (index, r) in rules.iter().enumerate() {
            let bad = |reason| CompileError { index, reason };
            let v = r.payload.as_str();
            if r.target.trim().is_empty() || (r.rule_type != Match && v.is_empty()) {
                return Err(bad("empty target or payload"));
            }
            let predicate = match r.rule_type {
                Domain | DomainSuffix | DomainKeyword => {
                    let key = v.trim_end_matches('.').to_ascii_lowercase();
                    if key.is_empty() {
                        return Err(bad("empty domain predicate"));
                    }
                    Predicate::Text(key)
                }
                DomainRegex => {
                    Predicate::Regex(Regex::new(v).map_err(|_| bad("invalid domain regex"))?)
                }
                ProcessName | ProcessPath => Predicate::Text(v.into()),
                Network if v.eq_ignore_ascii_case("tcp") || v.eq_ignore_ascii_case("udp") => {
                    Predicate::Text(v.to_ascii_lowercase())
                }
                IpCidr | IpCidr6 => {
                    let net: IpNet = v.parse().map_err(|_| bad("invalid CIDR"))?;
                    if net.addr().is_ipv6() != (r.rule_type == IpCidr6) {
                        return Err(bad("CIDR family mismatch"));
                    }
                    Predicate::Net(net)
                }
                DstPort | SrcPort => {
                    let (lo, hi) = port_range(v).ok_or_else(|| bad("invalid port range"))?;
                    Predicate::Port(lo, hi)
                }
                Match if v.is_empty() => Predicate::Any,
                _ => return Err(bad("unsupported rule predicate")),
            };
            entries.push(Entry {
                kind: r.rule_type,
                target: r.target.clone(),
                predicate,
                no_resolve: r.no_resolve,
            });
        }
        Ok(Self(entries))
    }

    pub fn evaluate(&self, q: &Query<'_>) -> Decision<'_> {
        use RuleType::*;
        let domain = q
            .domain
            .map(|s| s.trim_end_matches('.').to_ascii_lowercase());
        for (index, e) in self.0.iter().enumerate() {
            let matched = match &e.predicate {
                Predicate::Any => true,
                Predicate::Text(t) => match e.kind {
                    Domain => domain.as_deref() == Some(t.as_str()),
                    DomainSuffix => domain.as_ref().is_some_and(|d| {
                        d.strip_suffix(t.as_str())
                            .is_some_and(|s| s.is_empty() || s.ends_with('.'))
                    }),
                    DomainKeyword => domain.as_ref().is_some_and(|d| d.contains(t.as_str())),
                    Network => q.network.is_some_and(|n| n.eq_ignore_ascii_case(t)),
                    ProcessName => q.process_name == Some(t.as_str()),
                    ProcessPath => q.process_path == Some(t.as_str()),
                    _ => unreachable!(),
                },
                Predicate::Regex(re) => domain.as_ref().is_some_and(|d| re.is_match(d)),
                Predicate::Net(net) => match q.destination {
                    Some(ip) => net.contains(&ip),
                    None if !e.no_resolve && q.domain.is_some() => {
                        return Decision::NeedsAddress { index }
                    }
                    None => false,
                },
                Predicate::Port(lo, hi) => (if e.kind == SrcPort {
                    q.src_port
                } else {
                    q.dst_port
                })
                .is_some_and(|p| (*lo..=*hi).contains(&p)),
            };
            if matched {
                return Decision::Matched {
                    index,
                    kind: e.kind,
                    target: &e.target,
                };
            }
        }
        Decision::NoMatch
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_ir::clash::import_clash_yaml;
    fn table(yaml: &str) -> RuleTable {
        RuleTable::compile(&import_clash_yaml(yaml).unwrap().rules).unwrap()
    }
    #[test]
    fn suffix_is_label_bounded_and_ordered() {
        let t = table("rules: ['DOMAIN-SUFFIX,example.org,REJECT', 'MATCH,DIRECT']");
        for (host, i) in [
            ("Example.ORG.", 0),
            ("a.example.org", 0),
            ("notexample.org", 1),
        ] {
            assert!(
                matches!(t.evaluate(&Query{domain:Some(host),..Query::default()}),Decision::Matched{index,..} if index==i)
            );
        }
    }
    #[test]
    fn no_resolve_does_not_suspend_lookup() {
        let t = table("rules: ['IP-CIDR,10.0.0.0/8,REJECT,no-resolve','IP-CIDR6,::1/128,DIRECT']");
        let mut q = Query {
            domain: Some("host.example"),
            ..Query::default()
        };
        assert_eq!(t.evaluate(&q), Decision::NeedsAddress { index: 1 });
        q.destination = Some("10.0.0.1".parse().unwrap());
        assert!(matches!(t.evaluate(&q), Decision::Matched { index: 0, .. }));
    }
    #[test]
    fn invalid_or_unavailable_predicates_are_not_skipped() {
        for rule in [
            "IP-CIDR6,10.1.0.0/16,DIRECT",
            "DST-PORT,80-10,DIRECT",
            "GEOSITE,private,REJECT",
        ] {
            let p = import_clash_yaml(&format!("rules: ['{rule}']")).unwrap();
            assert_eq!(RuleTable::compile(&p.rules).err().unwrap().index, 0);
        }
    }
}
