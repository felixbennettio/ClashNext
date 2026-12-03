use crate::{DnsClassifier, DnsRoute, FakeIpAllocator, IpFamily};
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{
        rdata::{A, AAAA},
        DNSClass, RData, Record, RecordType,
    },
    serialize::binary::{BinDecodable, BinDecoder},
};
use std::net::IpAddr;

#[derive(Debug, PartialEq, Eq)]
pub enum Action<'a> {
    Reply(Vec<u8>),
    Forward(DnsRoute, &'a [u8]),
}

#[derive(Debug, PartialEq, Eq)]
pub enum QueryError {
    InvalidMessage,
    InvalidName,
    UnsupportedQuery,
    Encoding,
}

/// Handles a single UDP question; forwarding never re-encodes the client's packet.
pub fn handle<'a>(
    wire: &'a [u8],
    classifier: &DnsClassifier,
    pool: &mut FakeIpAllocator,
    synthesize: bool,
) -> Result<Action<'a>, QueryError> {
    let request = parse_request(wire)?;
    handle_policy(wire, &request, classifier, pool, true, |_| synthesize)
}

pub(crate) fn parse_request(wire: &[u8]) -> Result<Message, QueryError> {
    if !(12..=65507).contains(&wire.len()) {
        return Err(QueryError::InvalidMessage);
    }
    // Bound parsing and reject response-only sections before allocating records.
    if wire[4..10] != [0, 1, 0, 0, 0, 0] {
        return Err(QueryError::UnsupportedQuery);
    }
    let mut decoder = BinDecoder::new(wire);
    let request = Message::read(&mut decoder).map_err(|_| QueryError::InvalidMessage)?;
    if decoder.index() != wire.len() {
        return Err(QueryError::InvalidMessage);
    }
    if request.message_type() != MessageType::Query
        || request.op_code() != OpCode::Query
        || request.truncated()
        || request.response_code() != ResponseCode::NoError
    {
        return Err(QueryError::UnsupportedQuery);
    }
    Ok(request)
}

pub(crate) fn handle_policy<'a>(wire: &'a [u8], request: &Message, classifier: &DnsClassifier, pool: &mut FakeIpAllocator, ipv6: bool, synthesize: impl FnOnce(&str) -> bool) -> Result<Action<'a>, QueryError> {
    let question = request
        .queries()
        .first()
        .ok_or(QueryError::InvalidMessage)?;
    let name = question.name().to_ascii();
    let route = classifier.classify_suffix(&name.trim_end_matches('.').to_ascii_lowercase());
    let forward = Action::Forward(route, wire);
    if !ipv6 && question.query_type() == RecordType::AAAA && question.query_class() == DNSClass::IN
    {
        let mut response = Message::new();
        response
            .set_id(request.id())
            .set_message_type(MessageType::Response)
            .set_recursion_desired(request.recursion_desired())
            .set_recursion_available(true)
            .add_query(question.clone());
        return response
            .to_vec()
            .map(Action::Reply)
            .map_err(|_| QueryError::Encoding);
    }
    if !synthesize(&name)
        || route != DnsRoute::Upstream
        || question.query_class() != DNSClass::IN
        || wire[10..12] != [0, 0]
        || wire[2] & !1 != 0
        || wire[3] != 0
    {
        return Ok(forward);
    }
    let family = match question.query_type() {
        RecordType::A => IpFamily::V4,
        RecordType::AAAA => IpFamily::V6,
        _ => return Ok(forward),
    };
    if crate::normalize_domain(&name).is_err() { return Ok(forward); }
    let ip = pool
        .allocate(&name, family)
        .map_err(|_| QueryError::InvalidName)?;
    let data = match ip {
        IpAddr::V4(v) => RData::A(A(v)),
        IpAddr::V6(v) => RData::AAAA(AAAA(v)),
    };
    let mut reply = Message::new();
    reply
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(true)
        .add_query(question.clone());
    // The allocator can recycle on eviction, so recipients must not cache these answers.
    reply.add_answer(Record::from_rdata(question.name().clone(), 0, data));
    reply
        .to_vec()
        .map(Action::Reply)
        .map_err(|_| QueryError::Encoding)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn query(name: &str, kind: u8) -> Vec<u8> {
        let mut bytes = vec![0xfa, 0xce, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.extend_from_slice(&[0, 0, kind, 0, 1]);
        bytes
    }
    fn fixtures() -> (DnsClassifier, FakeIpAllocator) {
        (
            DnsClassifier::new("ts.net", ["lan"]).unwrap(),
            FakeIpAllocator::new(
                "198.18.0.0/24".parse().unwrap(),
                "fc00::/120".parse().unwrap(),
                4,
            )
            .unwrap(),
        )
    }
    #[test]
    fn answers_a_and_aaaa_with_reversible_zero_ttl_addresses() {
        let (c, mut pool) = fixtures();
        for (kind, ip) in [(1, "198.18.0.1"), (28, "fc00::")] {
            let packet = query("WWW.Example.org", kind);
            let Action::Reply(bytes) = handle(&packet, &c, &mut pool, true).unwrap() else {
                panic!("expected answer")
            };
            let reply = Message::from_vec(&bytes).unwrap();
            let request = Message::from_vec(&packet).unwrap();
            assert_eq!(reply.id(), 0xface);
            assert_eq!(reply.message_type(), MessageType::Response);
            assert!(reply.recursion_desired());
            assert_eq!(reply.queries(), request.queries());
            assert_eq!(reply.answers().len(), 1);
            let answer = &reply.answers()[0];
            assert_eq!(answer.ttl(), 0);
            assert_eq!(answer.record_type(), request.queries()[0].query_type());
            assert_eq!(answer.data().unwrap().to_string(), ip);
            assert_eq!(
                pool.lookup_domain(ip.parse().unwrap()),
                Some("www.example.org")
            );
        }
    }
    #[test]
    fn forwards_original_wire_without_consuming_pool_slots() {
        let (c, mut pool) = fixtures();
        for (name, kind, enabled, route) in [
            ("nas.ts.net", 1, true, DnsRoute::MagicDns),
            ("printer.lan", 28, true, DnsRoute::Domestic),
            ("public.example", 16, true, DnsRoute::Upstream),
            ("public.example", 1, false, DnsRoute::Upstream),
        ] {
            let bytes = query(name, kind);
            assert_eq!(
                handle(&bytes, &c, &mut pool, enabled),
                Ok(Action::Forward(route, &bytes))
            );
            assert_eq!(pool.lookup_ip(name, IpFamily::V4).unwrap(), None);
            assert_eq!(pool.lookup_ip(name, IpFamily::V6).unwrap(), None);
        }
        let mut edns = query("public.example", 1);
        edns[11] = 1;
        edns.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
        assert_eq!(
            handle(&edns, &c, &mut pool, true),
            Ok(Action::Forward(DnsRoute::Upstream, &edns))
        );
    }
    #[test]
    fn service_record_names_route_without_hostname_validation() {
        let (c, mut pool) = fixtures();
        for enabled in [false, true] {
            for (name, kind, route) in [("_sip._tcp.example.org", 33, DnsRoute::Upstream), ("_service._tcp.Printer.LAN", 16, DnsRoute::Domestic), ("_sip._tcp.ts.net", 33, DnsRoute::MagicDns)] {
                let bytes = query(name, kind);
                assert_eq!(handle(&bytes, &c, &mut pool, enabled), Ok(Action::Forward(route, &bytes)));
            }
        }
    }

    #[test]
    fn rejects_invalid_queries_before_allocation() {
        let (c, mut pool) = fixtures();
        let normal = query("x.example", 1);
        for end in 0..normal.len() {
            assert!(handle(&normal[..end], &c, &mut pool, true).is_err());
        }
        for (index, val) in [(2, 0x81), (2, 3), (5, 2), (7, 1)] {
            let mut bytes = normal.clone();
            bytes[index] = val;
            assert!(handle(&bytes, &c, &mut pool, true).is_err());
        }
        let mut trailing = normal;
        trailing.push(0);
        assert!(handle(&trailing, &c, &mut pool, true).is_err());
        assert_eq!(pool.lookup_ip("x.example", IpFamily::V4).unwrap(), None);
    }
}
