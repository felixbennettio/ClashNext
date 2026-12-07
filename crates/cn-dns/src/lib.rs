//! In-memory Fake-IP mappings and hostname-based split DNS classification.
//!
//! Callers supply CIDRs, capacity, routing suffixes, and the upstream transport.

#![forbid(unsafe_code)]

pub mod configured;
pub mod resolver;
#[doc(hidden)]
pub mod test_pki;
pub mod wire;

use ipnet::{Ipv4Net, Ipv6Net};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// Address family to allocate or look up for a hostname.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

/// A Fake-IP allocator requires a positive per-family capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZeroCapacity;

impl fmt::Display for ZeroCapacity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Fake-IP capacity per family must be positive")
    }
}

impl Error for ZeroCapacity {}

/// The supplied hostname or suffix violates the ASCII hostname rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidDomain;

impl fmt::Display for InvalidDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected an ASCII DNS hostname or suffix")
    }
}

impl Error for InvalidDomain {}

/// Bidirectional, least-recently-used Fake-IP mappings with independent pools.
///
/// Each pool grows on demand up to the smaller of its configured capacity and
/// usable CIDR size. New mappings receive consecutive addresses until the pool
/// fills. After that, a new hostname immediately takes the least recently used
/// mapping's address. Successful allocation and lookup both refresh recency.
/// A client holding an old address may therefore reach a different mapping
/// after eviction. The caller controls the lifetime of any returned DNS answer.
#[derive(Debug)]
pub struct FakeIpAllocator {
    v4: FamilyPool,
    v6: FamilyPool,
}

impl FakeIpAllocator {
    /// Creates empty pools from typed IPv4 and IPv6 CIDRs.
    ///
    /// IPv4 excludes the network and broadcast addresses through /30. Both
    /// /31 addresses and the sole /32 address are usable. IPv6 uses the entire
    /// supplied range, including the sole address of a /128.
    pub fn new(
        ipv4: Ipv4Net,
        ipv6: Ipv6Net,
        capacity_per_family: usize,
    ) -> Result<Self, ZeroCapacity> {
        if capacity_per_family == 0 {
            return Err(ZeroCapacity);
        }

        let reserved = if ipv4.prefix_len() <= 30 { 1 } else { 0 };
        let v4_first = u128::from(u32::from(ipv4.network())) + reserved;
        let v4_last = u128::from(u32::from(ipv4.broadcast())) - reserved;
        Ok(Self {
            v4: FamilyPool::new(v4_first, v4_last, capacity_per_family),
            v6: FamilyPool::new(
                u128::from(ipv6.network()),
                u128::from(ipv6.broadcast()),
                capacity_per_family,
            ),
        })
    }

    /// Returns the effective mapping limit for this family.
    pub fn capacity(&self, family: IpFamily) -> usize {
        match family {
            IpFamily::V4 => self.v4.capacity,
            IpFamily::V6 => self.v6.capacity,
        }
    }

    /// Returns the existing address or assigns one in the requested family.
    ///
    /// Names use the same ASCII hostname rules as [`DnsClassifier::classify`].
    pub fn allocate(&mut self, domain: &str, family: IpFamily) -> Result<IpAddr, InvalidDomain> {
        let domain = normalize_domain(domain)?;
        Ok(match family {
            IpFamily::V4 => Ipv4Addr::from(self.v4.allocate(&domain) as u32).into(),
            IpFamily::V6 => Ipv6Addr::from(self.v6.allocate(&domain)).into(),
        })
    }

    /// Finds a mapping by hostname without creating a new one.
    pub fn lookup_ip(
        &mut self,
        domain: &str,
        family: IpFamily,
    ) -> Result<Option<IpAddr>, InvalidDomain> {
        let domain = normalize_domain(domain)?;
        Ok(match family {
            IpFamily::V4 => self
                .v4
                .lookup_ip(&domain)
                .map(|address| Ipv4Addr::from(address as u32).into()),
            IpFamily::V6 => self
                .v6
                .lookup_ip(&domain)
                .map(|address| Ipv6Addr::from(address).into()),
        })
    }

    /// Finds the canonical hostname currently assigned to an address.
    pub fn lookup_domain(&mut self, address: IpAddr) -> Option<&str> {
        match address {
            IpAddr::V4(address) => self.v4.lookup_domain(u128::from(u32::from(address))),
            IpAddr::V6(address) => self.v6.lookup_domain(u128::from(address)),
        }
    }

    /// Inspects a hostname mapping without allocating or updating LRU recency.
    pub fn peek_ip(&self, domain: &str, family: IpFamily) -> Result<Option<IpAddr>, InvalidDomain> {
        let domain = normalize_domain(domain)?;
        Ok(match family {
            IpFamily::V4 => self
                .v4
                .peek_ip(&domain)
                .map(|address| Ipv4Addr::from(address as u32).into()),
            IpFamily::V6 => self
                .v6
                .peek_ip(&domain)
                .map(|address| Ipv6Addr::from(address).into()),
        })
    }

    /// Inspects the canonical hostname assigned to `address` without updating LRU recency.
    pub fn peek_domain(&self, address: IpAddr) -> Option<&str> {
        match address {
            IpAddr::V4(address) => self.v4.peek_domain(u128::from(u32::from(address))),
            IpAddr::V6(address) => self.v6.peek_domain(u128::from(address)),
        }
    }

    /// Returns the number of active Fake-IP mappings in `family`.
    pub fn len(&self, family: IpFamily) -> usize {
        match family {
            IpFamily::V4 => self.v4.slots.len(),
            IpFamily::V6 => self.v6.slots.len(),
        }
    }

    /// Returns `true` if `family` currently holds zero Fake-IP mappings.
    pub fn is_empty(&self, family: IpFamily) -> bool {
        self.len(family) == 0
    }

    /// Evicts all Fake-IPv4 and Fake-IPv6 mappings and shrinks internal hash tables
    /// and vectors to release heap pages under OS memory pressure (`on_memory_warning`).
    /// Returns the total number of evicted mappings across both address families.
    pub fn shrink_on_memory_warning(&mut self) -> usize {
        self.v4.shrink_clear() + self.v6.shrink_clear()
    }
}

#[derive(Debug)]
struct FamilyPool {
    first: u128,
    capacity: usize,
    by_domain: HashMap<Arc<str>, usize>,
    // A slot's index is its address offset. The slots also form a circular
    // doubly linked list from oldest to newest, with one node per mapping.
    slots: Vec<Slot>,
    oldest: usize,
}

#[derive(Debug)]
struct Slot {
    domain: Arc<str>,
    prev: usize,
    next: usize,
}

impl FamilyPool {
    fn new(first: u128, last: u128, limit: usize) -> Self {
        // A full IPv6 /0 has one more address than u128 can represent.
        let capacity = (last - first).saturating_add(1).min(limit as u128) as usize;
        Self {
            first,
            capacity,
            by_domain: HashMap::new(),
            slots: Vec::new(),
            oldest: 0,
        }
    }

    fn shrink_clear(&mut self) -> usize {
        let evicted = self.slots.len();
        self.by_domain.clear();
        self.by_domain.shrink_to_fit();
        self.slots.clear();
        self.slots.shrink_to_fit();
        self.oldest = 0;
        evicted
    }

    fn allocate(&mut self, domain: &str) -> u128 {
        if let Some(address) = self.lookup_ip(domain) {
            return address;
        }

        let domain = Arc::<str>::from(domain);
        let index = if self.slots.len() == self.capacity {
            let index = self.oldest;
            let slot = &mut self.slots[index];
            self.by_domain.remove(slot.domain.as_ref());
            slot.domain = Arc::clone(&domain);
            // Advancing the head makes the recycled slot the newest.
            self.oldest = slot.next;
            index
        } else {
            let index = self.slots.len();
            let newest = self.slots.get(self.oldest).map_or(index, |slot| slot.prev);
            self.slots.push(Slot {
                domain: Arc::clone(&domain),
                prev: newest,
                next: self.oldest,
            });
            self.slots[newest].next = index;
            self.slots[self.oldest].prev = index;
            index
        };
        self.by_domain.insert(domain, index);
        self.first + index as u128
    }

    fn lookup_ip(&mut self, domain: &str) -> Option<u128> {
        let index = *self.by_domain.get(domain)?;
        self.promote(index);
        Some(self.first + index as u128)
    }

    fn lookup_domain(&mut self, address: u128) -> Option<&str> {
        let index = usize::try_from(address.checked_sub(self.first)?).ok()?;
        self.slots.get(index)?;
        self.promote(index);
        Some(self.slots[index].domain.as_ref())
    }

    fn peek_ip(&self, domain: &str) -> Option<u128> {
        let index = *self.by_domain.get(domain)?;
        Some(self.first + index as u128)
    }

    fn peek_domain(&self, address: u128) -> Option<&str> {
        let index = usize::try_from(address.checked_sub(self.first)?).ok()?;
        self.slots.get(index).map(|slot| slot.domain.as_ref())
    }

    fn promote(&mut self, index: usize) {
        let oldest = self.oldest;
        let newest = self.slots[oldest].prev;
        if index == newest {
            return;
        }

        let next = self.slots[index].next;
        if index == oldest {
            self.oldest = next;
            return;
        }

        let prev = self.slots[index].prev;
        self.slots[prev].next = next;
        self.slots[next].prev = prev;
        self.slots[newest].next = index;
        self.slots[oldest].prev = index;
        self.slots[index].prev = newest;
        self.slots[index].next = oldest;
    }
}

/// Resolver category selected by the configured suffixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsRoute {
    MagicDns,
    Domestic,
    Upstream,
}

/// Classifies hostnames for MagicDNS, direct domestic/LAN DNS, or upstream DNS.
#[derive(Debug)]
pub struct DnsClassifier {
    magic_suffix: String,
    domestic_suffixes: HashSet<String>,
}

impl DnsClassifier {
    /// Configures a MagicDNS suffix (such as `ts.net`) and domestic/LAN suffixes.
    ///
    /// Suffixes are bare hostnames such as `example.cn` or `lan`, with an
    /// optional final root dot. Each matches its apex and all subdomains.
    pub fn new<S: AsRef<str>>(
        magic_suffix: &str,
        domestic_suffixes: impl IntoIterator<Item = S>,
    ) -> Result<Self, InvalidDomain> {
        let magic_suffix = normalize_domain(magic_suffix)?.into_owned();
        let domestic_suffixes = domestic_suffixes
            .into_iter()
            .map(|suffix| normalize_domain(suffix.as_ref()).map(Cow::into_owned))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            magic_suffix,
            domestic_suffixes,
        })
    }

    /// Classifies an ASCII hostname, giving MagicDNS precedence over domestic.
    ///
    /// Names are case-insensitive and may end in one root dot. Labels use
    /// letters, digits, and interior hyphens, with up to 63 bytes per label
    /// and 253 bytes overall before the optional dot. Pass internationalized
    /// names in ASCII form. IP literals, whitespace, and wildcards are invalid.
    pub fn classify(&self, domain: &str) -> Result<DnsRoute, InvalidDomain> {
        Ok(self.classify_suffix(&normalize_domain(domain)?))
    }

    pub(crate) fn classify_suffix(&self, domain: &str) -> DnsRoute {
        if domain == self.magic_suffix.as_str()
            || domain
                .strip_suffix(self.magic_suffix.as_str())
                .is_some_and(|prefix| prefix.ends_with('.'))
        {
            return DnsRoute::MagicDns;
        }

        let parent_domains = domain.match_indices('.').map(|(dot, _)| &domain[dot + 1..]);
        let mut suffixes = std::iter::once(domain).chain(parent_domains);
        if suffixes.any(|suffix| self.domestic_suffixes.contains(suffix)) {
            return DnsRoute::Domestic;
        }
        DnsRoute::Upstream
    }
}

fn normalize_domain(domain: &str) -> Result<Cow<'_, str>, InvalidDomain> {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if domain.len() > 253
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        || domain.parse::<Ipv4Addr>().is_ok()
    {
        return Err(InvalidDomain);
    }

    if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Ok(Cow::Owned(domain.to_ascii_lowercase()))
    } else {
        Ok(Cow::Borrowed(domain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allocator(v4: &str, v6: &str, capacity: usize) -> FakeIpAllocator {
        FakeIpAllocator::new(v4.parse().unwrap(), v6.parse().unwrap(), capacity).unwrap()
    }

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    #[test]
    fn normalizes_names_and_keeps_families_independent() {
        let mut pool = allocator("198.18.0.0/15", "fc00::/18", 1);
        assert_eq!(pool.lookup_ip("host.example", IpFamily::V4), Ok(None));
        assert_eq!(pool.lookup_domain(ip("fc00::")), None);

        let v4 = pool.allocate("Host.Example.", IpFamily::V4).unwrap();
        let v6 = pool.allocate("HOST.EXAMPLE", IpFamily::V6).unwrap();
        assert_eq!(v4, ip("198.18.0.1"));
        assert_eq!(v6, ip("fc00::"));
        assert_eq!(pool.allocate("host.example", IpFamily::V4), Ok(v4));
        assert_eq!(pool.lookup_ip("HOST.example.", IpFamily::V6), Ok(Some(v6)));
        assert_eq!(pool.lookup_domain(v4), Some("host.example"));
        assert_eq!(pool.lookup_domain(v6), Some("host.example"));
        assert_eq!(pool.lookup_domain(ip("::ffff:198.18.0.1")), None);

        assert_eq!(pool.allocate("new.example", IpFamily::V4), Ok(v4));
        assert_eq!(pool.lookup_ip("host.example", IpFamily::V4), Ok(None));
        assert_eq!(pool.lookup_domain(v4), Some("new.example"));
        assert_eq!(pool.lookup_domain(v6), Some("host.example"));

        assert_eq!(pool.allocate("other.example", IpFamily::V6), Ok(v6));
        assert_eq!(pool.lookup_ip("host.example", IpFamily::V6), Ok(None));
        assert_eq!(pool.lookup_domain(v6), Some("other.example"));
        assert_eq!(pool.lookup_domain(v4), Some("new.example"));
    }

    #[test]
    fn existing_allocation_and_both_lookups_refresh_lru() {
        let mut pool = allocator("198.18.0.0/24", "fc00::/18", 4);
        let family = IpFamily::V4;
        let a = pool.allocate("a.test", family).unwrap();
        let b = pool.allocate("b.test", family).unwrap();
        let c = pool.allocate("c.test", family).unwrap();
        let d = pool.allocate("d.test", family).unwrap();

        assert_eq!(pool.lookup_ip("b.test", family), Ok(Some(b)));
        assert_eq!(pool.lookup_domain(a), Some("a.test"));
        assert_eq!(pool.allocate("d.test", family), Ok(d));

        // Recency is now c, b, a, d, from oldest to newest. Each new
        // mapping reuses precisely the address of the next eviction.
        assert_eq!(pool.allocate("e.test", family), Ok(c));
        assert_eq!(pool.lookup_ip("c.test", family), Ok(None));
        assert_eq!(pool.allocate("f.test", family), Ok(b));
        assert_eq!(pool.lookup_ip("b.test", family), Ok(None));
        assert_eq!(pool.allocate("g.test", family), Ok(a));
        assert_eq!(pool.lookup_ip("a.test", family), Ok(None));
        assert_eq!(pool.lookup_domain(a), Some("g.test"));
        assert_eq!(pool.lookup_domain(b), Some("f.test"));
        assert_eq!(pool.lookup_domain(c), Some("e.test"));
        assert_eq!(pool.lookup_domain(d), Some("d.test"));
    }

    #[test]
    fn wraps_both_cidrs_without_colliding_with_live_mappings() {
        let mut pool = allocator("198.18.4.7/30", "fc00::7/126", 50);
        let cases = [
            (IpFamily::V4, &["198.18.4.5", "198.18.4.6"][..]),
            (
                IpFamily::V6,
                &["fc00::4", "fc00::5", "fc00::6", "fc00::7"][..],
            ),
        ];
        for (family, addresses) in cases {
            let capacity = addresses.len();
            assert_eq!(pool.capacity(family), capacity);
            for i in 0usize..32 {
                let name = format!("host-{i}.test");
                assert_eq!(
                    pool.allocate(&name, family),
                    Ok(ip(addresses[i % capacity]))
                );
                if i >= capacity {
                    let evicted = format!("host-{}.test", i - capacity);
                    assert_eq!(pool.lookup_ip(&evicted, family), Ok(None));
                }
                // Visit live mappings in insertion order, preserving that
                // order for the next eviction while checking both directions.
                for live in (i + 1).saturating_sub(capacity)..=i {
                    let name = format!("host-{live}.test");
                    let address = ip(addresses[live % capacity]);
                    assert_eq!(pool.lookup_ip(&name, family), Ok(Some(address)));
                    assert_eq!(pool.lookup_domain(address), Some(name.as_str()));
                }
            }
        }
    }

    #[test]
    fn reverse_lookup_requires_an_assigned_address_inside_the_family_limit() {
        let mut pool = allocator("198.18.0.0/29", "fc00::/125", 1);
        assert_eq!(pool.allocate("a.test", IpFamily::V4), Ok(ip("198.18.0.1")));
        assert_eq!(pool.allocate("a.test", IpFamily::V6), Ok(ip("fc00::")));
        for address in [
            "198.18.0.0",
            "198.18.0.2",
            "198.18.0.7",
            "198.18.0.8",
            "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fc00::1",
            "fc00::8",
            "fc00:0:0:1::",
        ] {
            assert_eq!(pool.lookup_domain(ip(address)), None, "{address}");
        }
        assert_eq!(pool.lookup_domain(ip("198.18.0.1")), Some("a.test"));
        assert_eq!(pool.lookup_domain(ip("fc00::")), Some("a.test"));
    }

    #[test]
    fn handles_singletons_point_to_point_and_zero_capacity() {
        let mut pool = allocator(
            "255.255.255.255/32",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
            20,
        );
        for (family, address) in [
            (IpFamily::V4, ip("255.255.255.255")),
            (IpFamily::V6, ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")),
        ] {
            assert_eq!(pool.capacity(family), 1);
            assert_eq!(pool.allocate("one.test", family), Ok(address));
            assert_eq!(pool.allocate("two.test", family), Ok(address));
            assert_eq!(pool.lookup_ip("one.test", family), Ok(None));
            assert_eq!(pool.lookup_domain(address), Some("two.test"));
        }

        let mut point_to_point = allocator("255.255.255.254/31", "fc00::/128", 20);
        assert_eq!(point_to_point.capacity(IpFamily::V4), 2);
        assert_eq!(
            point_to_point.allocate("one.test", IpFamily::V4),
            Ok(ip("255.255.255.254"))
        );
        assert_eq!(
            point_to_point.allocate("two.test", IpFamily::V4),
            Ok(ip("255.255.255.255"))
        );
        assert!(matches!(
            FakeIpAllocator::new(
                "198.18.0.0/15".parse().unwrap(),
                "fc00::/18".parse().unwrap(),
                0
            ),
            Err(ZeroCapacity)
        ));
    }

    #[test]
    fn full_ipv6_space_can_be_used_with_a_large_limit_and_lazy_storage() {
        let mut pool = allocator("0.0.0.0/0", "::/0", usize::MAX);
        assert_eq!(pool.capacity(IpFamily::V6), usize::MAX);
        assert_eq!(pool.allocate("a.test", IpFamily::V6), Ok(ip("::")));
        assert_eq!(pool.allocate("b.test", IpFamily::V6), Ok(ip("::1")));
        assert_eq!(pool.lookup_domain(ip("::2")), None);
        assert_eq!(
            pool.lookup_domain(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")),
            None
        );
        assert_eq!(pool.allocate("a.test", IpFamily::V4), Ok(ip("0.0.0.1")));
    }

    #[test]
    fn classifies_only_complete_suffix_labels_with_magic_dns_precedence() {
        let classifier = DnsClassifier::new(
            "TS.Net.",
            ["Net", "nested.ts.net", "Example.CN.", "lan", "local"],
        )
        .unwrap();

        for (name, route) in [
            ("ts.net", DnsRoute::MagicDns),
            ("Host.Nested.TS.NET.", DnsRoute::MagicDns),
            ("notts.net", DnsRoute::Domestic),
            ("host.ts.net.example", DnsRoute::Upstream),
            ("example.cn", DnsRoute::Domestic),
            ("www.example.cn.", DnsRoute::Domestic),
            ("printer.lan", DnsRoute::Domestic),
            ("printer.local", DnsRoute::Domestic),
            ("notexample.cn", DnsRoute::Upstream),
            ("printer.notlan", DnsRoute::Upstream),
            ("example.cn.example", DnsRoute::Upstream),
            ("www.example.com", DnsRoute::Upstream),
        ] {
            assert_eq!(classifier.classify(name), Ok(route), "{name}");
        }
    }

    #[test]
    fn rejects_malformed_names_before_allocating_or_classifying() {
        let mut pool = allocator("198.18.0.0/24", "fc00::/18", 1);
        let address = pool.allocate("stable.test", IpFamily::V4).unwrap();
        let classifier = DnsClassifier::new("ts.net", ["cn"]).unwrap();
        let too_long = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(62));
        let long_label = "a".repeat(64);

        for name in [
            "",
            ".",
            ".ts.net",
            "host..ts.net",
            "host.ts.net..",
            "host.ts.net ",
            " host.ts.net",
            "-host.ts.net",
            "host-.ts.net",
            "*.ts.net",
            "+.ts.net",
            "_service.ts.net",
            "host/ts.net",
            "主机.ts.net",
            "192.0.2.1.",
            "2001:db8::1",
            &too_long,
            &long_label,
        ] {
            assert_eq!(
                pool.allocate(name, IpFamily::V4),
                Err(InvalidDomain),
                "{name:?}"
            );
            assert_eq!(
                pool.lookup_ip(name, IpFamily::V4),
                Err(InvalidDomain),
                "{name:?}"
            );
            assert_eq!(classifier.classify(name), Err(InvalidDomain), "{name:?}");
        }
        assert_eq!(pool.lookup_domain(address), Some("stable.test"));
        assert!(matches!(
            DnsClassifier::new("*.ts.net", ["cn"]),
            Err(InvalidDomain)
        ));
        assert!(matches!(
            DnsClassifier::new("ts.net", ["cn.."]),
            Err(InvalidDomain)
        ));
    }

    #[test]
    fn accepts_maximum_length_ascii_and_preencoded_internationalized_names() {
        let name = format!("{0}.{0}.{0}.{1}.", "a".repeat(63), "b".repeat(61));
        let mut pool = allocator("198.18.0.0/24", "fc00::/18", 2);
        let classifier = DnsClassifier::new("ts.net", std::iter::empty::<&str>()).unwrap();
        let address = pool.allocate(&name, IpFamily::V6).unwrap();
        assert_eq!(pool.lookup_domain(address), name.strip_suffix('.'));
        assert_eq!(classifier.classify(&name), Ok(DnsRoute::Upstream));

        let address = pool
            .allocate("XN--BCHER-KVA.example.", IpFamily::V6)
            .unwrap();
        assert_eq!(pool.lookup_domain(address), Some("xn--bcher-kva.example"));
    }

    #[test]
    fn shrink_on_memory_warning_evicts_mappings_and_permits_fresh_allocations() {
        let mut pool = allocator("198.18.0.0/24", "fc00::/18", 16);
        let v4_a = pool.allocate("alpha.test", IpFamily::V4).unwrap();
        let _v4_b = pool.allocate("beta.test", IpFamily::V4).unwrap();
        let v6_a = pool.allocate("alpha.test", IpFamily::V6).unwrap();
        assert_eq!(pool.len(IpFamily::V4), 2);
        assert_eq!(pool.len(IpFamily::V6), 1);

        let evicted = pool.shrink_on_memory_warning();
        assert_eq!(evicted, 3);
        assert!(pool.is_empty(IpFamily::V4));
        assert!(pool.is_empty(IpFamily::V6));
        assert_eq!(pool.lookup_domain(v4_a), None);
        assert_eq!(pool.lookup_domain(v6_a), None);

        // Fresh allocation restarts cleanly from the beginning of each pool.
        assert_eq!(pool.allocate("gamma.test", IpFamily::V4), Ok(v4_a));
        assert_eq!(pool.lookup_domain(v4_a), Some("gamma.test"));
    }
}
