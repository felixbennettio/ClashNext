import CNProfile
import CryptoKit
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

func readJSON(_ owned: UnsafeMutablePointer<CChar>?) -> [String: Any] {
    guard let owned else { fatalError("Missing ABI response") }
    defer { cn_json_free(owned) }
    return try! JSONSerialization.jsonObject(with: Data(bytes: owned, count: strlen(owned))) as! [String: Any]
}

func inspect(_ profile: [UInt8], _ host: String? = nil, format: UInt32 = CN_FORMAT_CLASH) -> [String: Any] {
    profile.withUnsafeBufferPointer { bytes in
        guard let host else {
            return readJSON(cn_profile_inspect_json(format, bytes.baseAddress, bytes.count, nil, 0))
        }
        return (Array(host.utf8) + [0]).withUnsafeBufferPointer { destination in
            readJSON(cn_profile_inspect_json(format, bytes.baseAddress, bytes.count,
                                             destination.baseAddress, destination.count - 1))
        }
    }
}

let fixturePath = CommandLine.arguments.dropFirst().first ?? "fixtures/client-contract/cases.json"
let fixture = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: fixturePath))) as! [String: Any]
let source = Array((fixture["profile_utf8"] as! String).utf8)
let expectedID = SHA256.hash(data: Data(source)).map { String(format: "%02x", $0) }.joined()
let summary = inspect(source)
precondition(summary["profile_id"] as? String == expectedID && summary["decision"] is NSNull)
precondition(summary["counts"] as? [String: Int] == ["nodes": 0, "groups": 1, "rules": 2])

// Query both the imported profile and its independently loadable compiled table.
let fixtureURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
defer { try? FileManager.default.removeItem(at: fixtureURL) }
let fixturePathBytes = Array(fixtureURL.path.utf8)
precondition(source.withUnsafeBufferPointer { bytes in
    fixturePathBytes.withUnsafeBufferPointer { path in
        cn_compile_cnrb_file(CN_FORMAT_CLASH, bytes.baseAddress, bytes.count, path.baseAddress, path.count, nil)
    }
} == 0)
var sawLongTarget = false
for item in fixture["cases"] as! [[String: Any]] {
    let host = item["destination"] as! String
    let expected = item["expected"] as! [String: Any]
    let report = inspect(source, host)
    precondition(report["profile_id"] as? String == expectedID && report["status"] as? String == "ok")
    precondition(report["schema_version"] as? Int == 1 && report["origin"] as? String == "offline_profile")
    precondition(report["error"] is NSNull && (report["decision"] as! NSDictionary).isEqual(to: expected))
    let compiled = fixturePathBytes.withUnsafeBufferPointer { path in
        Array(host.utf8).withUnsafeBufferPointer { h in
            readJSON(cn_cnrb_query_json(path.baseAddress, path.count, h.baseAddress, h.count, 0, 0))
        }
    }
    precondition((compiled as NSDictionary).isEqual(to: expected))
    if let target = expected["target"] as? String, target.utf8.count > 64 { sawLongTarget = true }
}
precondition(sawLongTarget)
for (bytes, category) in [([UInt8](), "empty_profile"), ([0xff], "invalid_encoding"),
                          (Array("rules: ['MATCH,missing']".utf8), "invalid_profile")] {
    let report = inspect(bytes)
    precondition(report["status"] as? String == "error" && report["counts"] is NSNull)
    precondition(report["error"] as? [String: String] == ["category": category])
}
for host in ["", "bad host", String(repeating: "x", count: 256)] {
    precondition(inspect(source, host)["error"] as? [String: String] == ["category": "invalid_query"])
}
precondition(cn_profile_inspect_json(CN_FORMAT_CLASH, nil, 1, nil, 0) == nil)
precondition(cn_profile_inspect_json(CN_FORMAT_CLASH, nil, 0, nil, 1) == nil)
cn_json_free(nil)
let maxProfile = Int(CN_MAX_PROFILE_BYTES)
var atLimit = Array("rules: ['MATCH,DIRECT']\n#".utf8)
atLimit += Array(repeating: 0x78, count: maxProfile - atLimit.count)
precondition(inspect(atLimit)["status"] as? String == "ok")
atLimit.append(0x78)
let oversized = inspect(atLimit)
precondition(oversized["profile_id"] is NSNull && oversized["error"] as? [String: String] == ["category": "input_too_large"])
precondition(inspect(source, format: UInt32.max)["error"] as? [String: String] == ["category": "unsupported_format"])

// Multi-format profile and runtime controller smoke checks.
let singboxJson = Array("""
{"outbounds":[{"type":"direct","tag":"DIRECT"},{"type":"block","tag":"REJECT"},{"type":"socks","tag":"s1","server":"127.0.0.1","server_port":1080},{"type":"selector","tag":"Main","outbounds":["s1","DIRECT"]}],"route":{"rules":[{"domain_suffix":["corp.example"],"outbound":"Main"}],"final":"REJECT"}}
""".utf8)
precondition(inspect(singboxJson, format: CN_FORMAT_SINGBOX)["counts"] as? [String: Int] == ["nodes": 1, "groups": 1, "rules": 2])

let cnrbPath = NSTemporaryDirectory() + "clashnext-smoke-\(ProcessInfo.processInfo.processIdentifier).cnrb"
let cnrbPathBytes = Array(cnrbPath.utf8)
var compiledRules: UInt32 = 0
precondition(
    singboxJson.withUnsafeBufferPointer { pBuf in
        cnrbPathBytes.withUnsafeBufferPointer { pathBuf in
            cn_compile_cnrb_file(UInt32(CN_FORMAT_SINGBOX), pBuf.baseAddress, pBuf.count, pathBuf.baseAddress, pathBuf.count, &compiledRules)
        }
    } == 0
)
precondition(compiledRules == 2)


var boundPort: UInt16 = 0
var runtimeHandle: OpaquePointer? = singboxJson.withUnsafeBufferPointer { pBuf in
    cnrbPathBytes.withUnsafeBufferPointer { pathBuf in
        cn_runtime_open(UInt32(CN_FORMAT_SINGBOX), pBuf.baseAddress, pBuf.count, pathBuf.baseAddress, pathBuf.count, 0, 0, &boundPort)
    }
}
precondition(runtimeHandle != nil && boundPort > 0)
let groupBytes = Array("Main".utf8)
let directBytes = Array("DIRECT".utf8)
precondition(
    groupBytes.withUnsafeBufferPointer { gBuf in
        directBytes.withUnsafeBufferPointer { mBuf in
            cn_runtime_select_group(runtimeHandle, gBuf.baseAddress, gBuf.count, mBuf.baseAddress, mBuf.count)
        }
    } == 0
)
var rtMode: UInt32 = 99
precondition(cn_runtime_get_mode(runtimeHandle, &rtMode) == 0 && rtMode == CN_MODE_RULE)
precondition(cn_runtime_set_mode(runtimeHandle, CN_MODE_GLOBAL) == 0)
precondition(cn_runtime_get_mode(runtimeHandle, &rtMode) == 0 && rtMode == CN_MODE_GLOBAL)
precondition(cn_runtime_set_mode(runtimeHandle, CN_MODE_DIRECT) == 0)
precondition(cn_runtime_get_mode(runtimeHandle, &rtMode) == 0 && rtMode == CN_MODE_DIRECT)
precondition(cn_runtime_set_mode(runtimeHandle, 99) == 1)
precondition(cn_runtime_get_mode(nil, &rtMode) == 1)
precondition(cn_runtime_get_mode(runtimeHandle, nil) == 1)
precondition(cn_runtime_set_mode(nil, CN_MODE_RULE) == 1)
precondition(cn_runtime_set_mode(runtimeHandle, CN_MODE_RULE) == 0)
precondition(cn_runtime_get_mode(runtimeHandle, &rtMode) == 0 && rtMode == CN_MODE_RULE)
var rtStats = CNRuntimeStats()
precondition(cn_runtime_stats(runtimeHandle, &rtStats) == 0)
precondition(rtStats.rule_count == 2 && rtStats.active_connections == 0)
var evicted: Int = 99
precondition(cn_runtime_memory_warning(runtimeHandle, &evicted) == 0 && evicted == 0)
precondition(cn_runtime_snapshot_json(nil) == nil)
let rtSnapshot = readJSON(cn_runtime_snapshot_json(runtimeHandle))
precondition(rtSnapshot["schema_version"] as? Int == 2 && rtSnapshot["origin"] as? String == "live_runtime")
precondition((rtSnapshot["takeover"] as? [String: Any])?["proxy_listening"] as? Bool == true)
precondition((rtSnapshot["takeover"] as? [String: Any])?["tun_active"] as? Bool == false)
let traceHost = Array("api.corp.example".utf8)
let rtTrace = traceHost.withUnsafeBufferPointer { h in
    readJSON(cn_runtime_trace_json(runtimeHandle, h.baseAddress, h.count, 443))
}
precondition(rtTrace["schema_version"] as? Int == 2 && rtTrace["origin"] as? String == "live_runtime")
precondition(rtTrace["final_action"] as? String == "direct")
precondition(traceHost.withUnsafeBufferPointer { h in cn_runtime_trace_json(nil, h.baseAddress, h.count, 443) } == nil)
precondition(cn_runtime_close(&runtimeHandle) == 0 && runtimeHandle == nil)
try? FileManager.default.removeItem(atPath: cnrbPath)

let tunProfile = Array("""
dns:
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
rules: ['MATCH,REJECT']
""".utf8)
var tunHandle = tunProfile.withUnsafeBufferPointer {
    cn_tun_open($0.baseAddress, $0.count, nil, 0, 1500, 0)
}
precondition(tunHandle != 0)
var tunPacket = [UInt8](repeating: 0, count: 1500)
var tunPacketLength = 19
let tunReceiveStatus = tunPacket.withUnsafeMutableBufferPointer {
    cn_tun_recv_packet(tunHandle, $0.baseAddress, $0.count, &tunPacketLength)
}
precondition(tunReceiveStatus == 1 && tunPacketLength == 19)
precondition(cn_tun_memory_warning(tunHandle) == 0)
precondition(cn_tun_snapshot_json(0) == nil)
let tunSnapshot = readJSON(cn_tun_snapshot_json(tunHandle))
precondition(tunSnapshot["schema_version"] as? Int == 2 && tunSnapshot["origin"] as? String == "live_runtime")
precondition((tunSnapshot["takeover"] as? [String: Any])?["tun_active"] as? Bool == true)
let closedTunHandle = tunHandle
precondition(cn_tun_close(&tunHandle) == 0 && tunHandle == 0)
precondition(cn_tun_snapshot_json(closedTunHandle) == nil)
