import CNProfile
import CryptoKit
import Foundation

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

// Exercise Contract v2 offline route trace and profile diff FFI exports.
let diffOldProfile = Array("""
proxies:
  - { name: hk-edge, type: socks5, server: 127.0.0.1, port: 1080, username: op, password: redacted-old-secret }
proxy-groups:
  - { name: Primary, type: select, proxies: [hk-edge, DIRECT] }
rules:
  - DOMAIN-SUFFIX,anthropic.com,Primary
  - MATCH,DIRECT
""".utf8)
let diffNewProfile = Array("""
proxies:
  - { name: jp-edge, type: socks5, server: 127.0.0.1, port: 2080, username: op, password: redacted-new-secret }
proxy-groups:
  - { name: Primary, type: select, proxies: [DIRECT, jp-edge] }
rules:
  - DOMAIN-SUFFIX,anthropic.com,Primary
  - DOMAIN-SUFFIX,github.com,REJECT
  - MATCH,DIRECT
""".utf8)
let anthropicHost = Array("api.anthropic.com".utf8)
precondition(diffOldProfile.withUnsafeBufferPointer { p in
    cn_profile_trace_json(CN_FORMAT_CLASH, p.baseAddress, p.count, nil, 0, 443, 0)
} == nil)
let offlineTrace = diffOldProfile.withUnsafeBufferPointer { p in
    anthropicHost.withUnsafeBufferPointer { h in
        readJSON(cn_profile_trace_json(CN_FORMAT_CLASH, p.baseAddress, p.count, h.baseAddress, h.count, 443, 0))
    }
}
precondition(offlineTrace["schema_version"] as? Int == 2 && offlineTrace["origin"] as? String == "offline_profile")
precondition(offlineTrace["status"] as? String == "ok" && offlineTrace["final_action"] as? String == "proxy")
precondition((offlineTrace["rule_step"] as? [String: Any])?["target"] as? String == "Primary")

let profileDiff = diffOldProfile.withUnsafeBufferPointer { oldBuf in
    diffNewProfile.withUnsafeBufferPointer { newBuf in
        readJSON(cn_profile_diff_json(CN_FORMAT_CLASH, oldBuf.baseAddress, oldBuf.count,
                                      CN_FORMAT_CLASH, newBuf.baseAddress, newBuf.count))
    }
}
precondition(profileDiff["schema_version"] as? Int == 2 && profileDiff["origin"] as? String == "offline_profile")
precondition(profileDiff["status"] as? String == "ok" && profileDiff["evaluated_targets"] as? Int == 5)
precondition(!((profileDiff["target_changes"] as? [[String: Any]]) ?? []).isEmpty)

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
var evicted: Int = -1
precondition(cn_runtime_memory_warning(runtimeHandle, &evicted) == 0 && evicted >= 0)
precondition(cn_runtime_snapshot_json(nil) == nil)
let rtSnapshot = readJSON(cn_runtime_snapshot_json(runtimeHandle))
let rtEvents = rtSnapshot["events"] as? [[String: Any]] ?? []
precondition(rtEvents.contains { event in
    event["subject"] as? String == "memory_pressure" && event["detail"] as? String == "evicted=\(evicted)"
})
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

// Exercise unified UserspaceTunEngine FFI exports (`cn_tun_open_with_protect`, mode, group, trace, snapshot).
let tunProfile = Array("""
proxies:
  - {name: s1, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: Main, type: select, proxies: [s1, DIRECT]}
dns:
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
rules:
  - DOMAIN-SUFFIX,corp.example,Main
  - MATCH,REJECT
""".utf8)
let protectCallback: @convention(c) (UnsafeMutableRawPointer?, Int32) -> Bool = { _, fd in
    fd >= 0
}
var tunHandle = tunProfile.withUnsafeBufferPointer {
    cn_tun_open_with_protect($0.baseAddress, $0.count, nil, 0, 1500, 1, protectCallback, nil)
}
precondition(tunHandle != 0)
var tunPacket = [UInt8](repeating: 0, count: 1500)
var tunPacketLength = 19
let tunReceiveStatus = tunPacket.withUnsafeMutableBufferPointer {
    cn_tun_recv_packet(tunHandle, $0.baseAddress, $0.count, &tunPacketLength)
}
precondition(tunReceiveStatus == 1 && tunPacketLength == 19)
precondition(cn_tun_set_mode(tunHandle, CN_MODE_GLOBAL) == 0)
precondition(cn_tun_set_mode(tunHandle, CN_MODE_RULE) == 0)
precondition(
    groupBytes.withUnsafeBufferPointer { gBuf in
        directBytes.withUnsafeBufferPointer { mBuf in
            cn_tun_select_group(tunHandle, gBuf.baseAddress, gBuf.count, mBuf.baseAddress, mBuf.count)
        }
    } == 0
)
let tunTrace = traceHost.withUnsafeBufferPointer { h in
    readJSON(cn_tun_trace_json(tunHandle, h.baseAddress, h.count, 443, 0))
}
precondition(tunTrace["schema_version"] as? Int == 2 && tunTrace["origin"] as? String == "live_runtime")
precondition(tunTrace["final_action"] as? String == "direct")
let tunMissingConn = readJSON(cn_tun_trace_json(tunHandle, nil, 0, 0, 424_242))
precondition(tunMissingConn["status"] as? String == "error")
precondition(cn_tun_memory_warning(tunHandle) == 0)
precondition(cn_tun_snapshot_json(0) == nil)
let tunSnapshot = readJSON(cn_tun_snapshot_json(tunHandle))
precondition(tunSnapshot["schema_version"] as? Int == 2 && tunSnapshot["origin"] as? String == "live_runtime")
precondition((tunSnapshot["takeover"] as? [String: Any])?["tun_active"] as? Bool == true)
let closedTunHandle = tunHandle
precondition(cn_tun_close(&tunHandle) == 0 && tunHandle == 0)
precondition(cn_tun_snapshot_json(closedTunHandle) == nil)
