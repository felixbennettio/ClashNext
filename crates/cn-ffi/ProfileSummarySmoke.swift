import CNProfile
import Foundation

func splitRoute(_ profile: String, _ name: String, _ route: inout CNSplitRoute) -> UInt32 {
    Array(profile.utf8).withUnsafeBufferPointer { bytes in
        Array(name.utf8).withUnsafeBufferPointer { node in
            cn_split_route(bytes.baseAddress, bytes.count, node.baseAddress, node.count, &route)
        }
    }
}

let splitProfile = """
proxies:
  - name: office
    type: wireguard
    server: 192.0.2.9
    port: 51820
    ip: 10.2.3.4
    allowed-ips: [10.9.8.7/32]
    mtu: 1380
    private-key: \(Data(repeating: 11, count: 32).base64EncodedString())
    public-key: \(Data(repeating: 29, count: 32).base64EncodedString())
"""
func checkOffice(_ route: CNSplitRoute) {
    precondition(route.endpoint == (192, 0, 2, 9))
    precondition(route.interface_addr == (10, 2, 3, 4))
    precondition(route.routed_host == (10, 9, 8, 7))
    precondition(route.port == 51820 && route.mtu == 1380)
}
var route = CNSplitRoute()
precondition(splitRoute(splitProfile, "office", &route) == 0)
checkOffice(route)
precondition(splitRoute(splitProfile, "missing", &route) != 0)
checkOffice(route)
precondition(splitRoute(splitProfile.replacingOccurrences(of: "10.9.8.7/32", with: "0.0.0.0/0"), "office", &route) != 0)
checkOffice(route)

func openSession(_ profile: String, _ name: String) -> OpaquePointer? {
    Array(profile.utf8).withUnsafeBufferPointer { bytes in
        Array(name.utf8).withUnsafeBufferPointer { node in
            var opened = CNSplitRoute()
            let handle = cn_session_open_with_route(bytes.baseAddress, bytes.count, node.baseAddress, node.count, &opened)
            if handle != nil {
                precondition(opened.endpoint == (127, 0, 0, 1) && opened.interface_addr == (10, 2, 3, 4))
                precondition(opened.routed_host == (10, 9, 8, 7) && opened.port == 51820 && opened.mtu == 1380)
            }
            return handle
        }
    }
}
let loopback = splitProfile.replacingOccurrences(of: "192.0.2.9", with: "127.0.0.1")
precondition(openSession(loopback, "missing") == nil)
for _ in 0..<2 {
    var session = openSession(loopback, "office")
    precondition(session != nil)
    var buffer = [UInt8](repeating: 0xaa, count: 1380)
    var length = 99
    buffer.withUnsafeMutableBufferPointer { b in
        precondition(cn_session_recv(session, b.baseAddress, b.count - 1, &length) == 1)
        precondition(cn_session_recv(session, b.baseAddress, b.count, &length) == 3)
        precondition(cn_session_send(session, b.baseAddress, b.count) == 1)
    }
    precondition(length == 99 && buffer.allSatisfy { $0 == 0xaa })
    precondition(cn_session_stop(&session) == 0 && session == nil)
    precondition(cn_session_stop(&session) == 0)
}

func summary(_ bytes: [UInt8], _ nodes: inout UInt32, _ groups: inout UInt32, _ rules: inout UInt32) -> UInt32 {
    bytes.withUnsafeBufferPointer { buffer in
        cn_profile_summary(buffer.baseAddress, buffer.count, &nodes, &groups, &rules)
    }
}

var nodes: UInt32 = 99
var groups: UInt32 = 99
var rules: UInt32 = 99
let valid = Array("proxies: [{type: http, name: edge, server: example.org, port: 443}]\nproxy-groups: [{name: Main, type: select, proxies: [edge]}]\nrules: ['DOMAIN,example.org,Main', 'MATCH,DIRECT']".utf8)
precondition(summary(valid, &nodes, &groups, &rules) == 0)
precondition(nodes == 1 && groups == 1 && rules == 2)
for invalid in [[UInt8](), [0xff], Array("rules: ['MATCH,missing']".utf8)] {
    precondition(summary(invalid, &nodes, &groups, &rules) != 0)
    precondition(nodes == 1 && groups == 1 && rules == 2)
}
