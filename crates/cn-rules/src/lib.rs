//! Ordered evaluation and zero-copy `CNRB` v1 binary indexing of routing predicates,
//! without network I/O.

pub mod cnrb;

use cn_ir::model::{RuleSpec, RuleType};
use cnrb::{compile_cnrb_bytes, CnrbHeader, CnrbView, LoadError};
use std::{net::IpAddr, path::Path};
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

pub struct RuleTable(CnrbView);

impl RuleTable {
    /// Compiles `rules` into a deterministic in-memory `CNRB` v1 indexed table.
    pub fn compile(rules: &[RuleSpec]) -> Result<Self, CompileError> {
        let bytes = compile_cnrb_bytes(rules)?;
        let view = CnrbView::from_owned(bytes, false).expect("freshly compiled CNRB is valid");
        Ok(Self(view))
    }

    /// Loads an existing `CNRB` v1 binary image from memory.
    pub fn from_cnrb_bytes(bytes: Vec<u8>, verify_sha256: bool) -> Result<Self, LoadError> {
        Ok(Self(CnrbView::from_owned(bytes, verify_sha256)?))
    }

    /// Memory-maps a `CNRB` v1 file via `memmap2` without copying rule tables onto the heap.
    pub fn mmap_cnrb(path: &Path, verify_sha256: bool) -> Result<Self, LoadError> {
        Ok(Self(CnrbView::from_file_mmap(path, verify_sha256)?))
    }

    pub fn header(&self) -> &CnrbHeader {
        self.0.header()
    }

    pub fn as_cnrb_bytes(&self) -> &[u8] {
        self.0.raw_bytes()
    }

    /// Ordered route targets, including those loaded from an external CNRB.
    pub fn rule_targets(&self) -> impl Iterator<Item = (RuleType, &str)> {
        self.0.rule_targets()
    }

    pub fn evaluate(&self, q: &Query<'_>) -> Decision<'_> {
        self.0.evaluate(q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_ir::clash::import_clash_yaml;
    use ipnet::IpNet;
    use regex::Regex;
    use std::{fs, time::Instant};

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

    #[test]
    fn cnrb_indexed_evaluation_matches_reference_linear_semantics_and_rejects_tampering() {
        let yaml = "\
proxies:
  - {name: p1, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: p2, type: socks5, server: 127.0.0.1, port: 1081}
rules:
  - DOMAIN,exact.alpha.test,p1
  - DOMAIN-SUFFIX,alpha.test,p2
  - DOMAIN,exact.alpha.test,REJECT
  - DOMAIN-KEYWORD,telemetry,REJECT
  - DOMAIN-REGEX,^edge-[0-9]+\\.beta\\.test$,p1
  - PROCESS-NAME,curl,DIRECT
  - DST-PORT,8000-8010,p2
  - IP-CIDR,10.20.0.0/16,p1,no-resolve
  - IP-CIDR,198.51.100.0/24,p2
  - IP-CIDR6,2001:db8::/32,p1
  - NETWORK,udp,REJECT
  - MATCH,DIRECT
";
        let ir = import_clash_yaml(yaml).unwrap();
        let compiled = RuleTable::compile(&ir.rules).unwrap();
        let bytes = compiled.as_cnrb_bytes().to_vec();
        assert_eq!(&bytes[0..4], b"CNRB");
        assert_eq!(compiled.header().rule_count, ir.rules.len() as u32);
        // Deterministic compilation produces byte-identical output.
        assert_eq!(bytes, compile_cnrb_bytes(&ir.rules).unwrap());

        let path = std::env::temp_dir().join(format!("clashnext-cnrb-{}.bin", std::process::id()));
        fs::write(&path, &bytes).unwrap();
        let mapped = RuleTable::mmap_cnrb(&path, true).unwrap();

        let queries = [
            Query {
                domain: Some("exact.alpha.test"),
                network: Some("tcp"),
                ..Query::default()
            },
            Query {
                domain: Some("sub.alpha.test"),
                network: Some("tcp"),
                ..Query::default()
            },
            Query {
                domain: Some("app-telemetry.org"),
                ..Query::default()
            },
            Query {
                domain: Some("edge-42.beta.test"),
                ..Query::default()
            },
            Query {
                domain: Some("unknown.gamma.test"),
                process_name: Some("curl"),
                ..Query::default()
            },
            Query {
                domain: Some("unknown.gamma.test"),
                dst_port: Some(8005),
                ..Query::default()
            },
            Query {
                domain: Some("needs-dns.gamma.test"),
                ..Query::default()
            },
            Query {
                domain: Some("needs-dns.gamma.test"),
                destination: Some("198.51.100.7".parse().unwrap()),
                ..Query::default()
            },
            Query {
                destination: Some("10.20.3.4".parse().unwrap()),
                ..Query::default()
            },
            Query {
                destination: Some("2001:db8::9".parse().unwrap()),
                ..Query::default()
            },
            Query {
                destination: Some("192.0.2.1".parse().unwrap()),
                network: Some("udp"),
                ..Query::default()
            },
            Query {
                destination: Some("192.0.2.1".parse().unwrap()),
                network: Some("tcp"),
                ..Query::default()
            },
        ];

        for q in &queries {
            let expected = reference_linear_evaluate(&ir.rules, q);
            assert_eq!(mapped.evaluate(q), expected);
        }
        drop(mapped);
        let _ = fs::remove_file(&path);

        // Bit flip in payload must fail SHA-256 verification.
        let mut tampered = bytes;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            RuleTable::from_cnrb_bytes(tampered, true),
            Err(LoadError::DigestMismatch)
        ));
    }

    #[test]
    fn hundred_thousand_rules_compile_mmap_and_evaluate_in_microseconds() {
        let mut rules = Vec::with_capacity(100_005);
        for i in 0..50_000 {
            rules.push(RuleSpec {
                rule_type: RuleType::Domain,
                payload: format!("host-{i:05}.bench.example.org"),
                target: if i % 2 == 0 { "PROXY" } else { "DIRECT" }.to_string(),
                no_resolve: false,
            });
        }
        for i in 0..49_000 {
            rules.push(RuleSpec {
                rule_type: RuleType::DomainSuffix,
                payload: format!("zone-{i:05}.cdn.example.net"),
                target: "PROXY".to_string(),
                no_resolve: false,
            });
        }
        for i in 0..1_000u32 {
            let b1 = ((i >> 8) & 0xff) as u8;
            let b2 = (i & 0xff) as u8;
            rules.push(RuleSpec {
                rule_type: RuleType::IpCidr,
                payload: format!("10.{b1}.{b2}.0/24"),
                target: "DIRECT".to_string(),
                no_resolve: true,
            });
        }
        rules.push(RuleSpec {
            rule_type: RuleType::Match,
            payload: String::new(),
            target: "REJECT".to_string(),
            no_resolve: false,
        });

        let blob = compile_cnrb_bytes(&rules).unwrap();
        let path =
            std::env::temp_dir().join(format!("clashnext-100k-{}.cnrb", std::process::id()));
        fs::write(&path, &blob).unwrap();
        let mapped = RuleTable::mmap_cnrb(&path, true).unwrap();
        assert_eq!(mapped.header().rule_count, 100_001);

        let start = Instant::now();
        for i in [0usize, 24_999, 49_999] {
            let host = format!("host-{i:05}.bench.example.org");
            assert_eq!(
                mapped.evaluate(&Query {
                    domain: Some(&host),
                    ..Query::default()
                }),
                Decision::Matched {
                    index: i,
                    kind: RuleType::Domain,
                    target: if i % 2 == 0 { "PROXY" } else { "DIRECT" },
                }
            );
        }
        assert_eq!(
            mapped.evaluate(&Query {
                domain: Some("edge.sub.zone-48999.cdn.example.net"),
                ..Query::default()
            }),
            Decision::Matched {
                index: 98_999,
                kind: RuleType::DomainSuffix,
                target: "PROXY",
            }
        );
        assert_eq!(
            mapped.evaluate(&Query {
                domain: Some("unmatched.invalid"),
                ..Query::default()
            }),
            Decision::Matched {
                index: 100_000,
                kind: RuleType::Match,
                target: "REJECT",
            }
        );
        assert!(
            start.elapsed().as_millis() < 50,
            "indexed 100k lookup took {:?}",
            start.elapsed()
        );
        drop(mapped);
        let _ = fs::remove_file(&path);
    }

    fn reference_linear_evaluate<'a>(rules: &'a [RuleSpec], q: &Query<'_>) -> Decision<'a> {
        let domain = q
            .domain
            .map(|s| s.trim_end_matches('.').to_ascii_lowercase());
        for (index, r) in rules.iter().enumerate() {
            let v = r.payload.as_str();
            let matched = match r.rule_type {
                RuleType::Match => true,
                RuleType::Domain => {
                    domain.as_deref() == Some(v.trim_end_matches('.').to_ascii_lowercase().as_str())
                }
                RuleType::DomainSuffix => {
                    let sfx = v.trim_end_matches('.').to_ascii_lowercase();
                    domain.as_ref().is_some_and(|d| {
                        d.strip_suffix(sfx.as_str())
                            .is_some_and(|p| p.is_empty() || p.ends_with('.'))
                    })
                }
                RuleType::DomainKeyword => {
                    let kw = v.trim_end_matches('.').to_ascii_lowercase();
                    domain.as_ref().is_some_and(|d| d.contains(kw.as_str()))
                }
                RuleType::DomainRegex => {
                    let re = Regex::new(v).unwrap();
                    domain.as_ref().is_some_and(|d| re.is_match(d))
                }
                RuleType::ProcessName => q.process_name == Some(v),
                RuleType::ProcessPath => q.process_path == Some(v),
                RuleType::Network => q.network.is_some_and(|n| n.eq_ignore_ascii_case(v)),
                RuleType::IpCidr | RuleType::IpCidr6 => {
                    let net: IpNet = v.parse().unwrap();
                    match q.destination {
                        Some(ip) => net.contains(&ip),
                        None if !r.no_resolve && q.domain.is_some() => {
                            return Decision::NeedsAddress { index }
                        }
                        None => false,
                    }
                }
                RuleType::DstPort => {
                    let (lo, hi) = cnrb::port_range(v).unwrap();
                    q.dst_port.is_some_and(|p| (lo..=hi).contains(&p))
                }
                RuleType::SrcPort => {
                    let (lo, hi) = cnrb::port_range(v).unwrap();
                    q.src_port.is_some_and(|p| (lo..=hi).contains(&p))
                }
                _ => false,
            };
            if matched {
                return Decision::Matched {
                    index,
                    kind: r.rule_type,
                    target: &r.target,
                };
            }
        }
        Decision::NoMatch
    }
}
