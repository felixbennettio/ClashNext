import CNProfile
import Darwin
import Dispatch
import Foundation
import NetworkExtension
import OSLog
import Security

private enum Failure: LocalizedError {
    case configuration(String)
    case credential(OSStatus)
    case session
    case stopped
    case packetFlow

    var errorDescription: String? {
        switch self {
        case .configuration(let reason): return "Tunnel configuration error: \(reason)"
        case .credential(let status): return "Tunnel could not read profile from Keychain (OSStatus \(status))"
        case .session: return "Rust UserspaceTunEngine failed to open profile"
        case .stopped: return "Tunnel stopped during startup"
        case .packetFlow: return "Packet flow terminated"
        }
    }
}
private enum PacketResult {
    case ok
    case again
    case failed

    init(tunStatus: Int32) {
        switch tunStatus {
        case 0: self = .ok
        case 1: self = .again
        default: self = .failed
        }
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: "io.routeforge.clashnext.tunnel", category: "PacketTunnel")
    private let queue = DispatchQueue(label: "zone.routeforge.clashnext.packet-flow")
    private var tunHandle: CNTunHandle = 0
    private var compiledCnrbURL: URL?
    private var timer: DispatchSourceTimer?
    private var memoryPressure: DispatchSourceMemoryPressure?
    private var pollDelay = 10
    private var generation = UUID()
    private var buffer = [UInt8]()

    #if !(os(macOS) && CN_MACOS_DIRECT)
    private func loadProfile(_ reference: Data) throws -> Data {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "CNKeychainGroup") as? String,
              !group.isEmpty else {
            throw Failure.configuration("missing CNKeychainGroup")
        }
        var strictQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessGroup as String: group,
            kSecAttrService as String: "zone.routeforge.clashnext.tunnel.profile",
            kSecValuePersistentRef as String: reference,
            kSecReturnData as String: true
        ]
        #if os(macOS)
        strictQuery[kSecUseDataProtectionKeychain as String] = true
        #endif
        var item: CFTypeRef?
        var status = SecItemCopyMatching(strictQuery as CFDictionary, &item)
        if status != errSecSuccess {
            // Fallback: persistent references uniquely identify the keychain item on iOS.
            var minimalQuery: [String: Any] = [
                kSecValuePersistentRef as String: reference,
                kSecReturnData as String: true
            ]
            #if os(macOS)
            minimalQuery[kSecUseDataProtectionKeychain as String] = true
            #endif
            item = nil
            status = SecItemCopyMatching(minimalQuery as CFDictionary, &item)
        }
        guard status == errSecSuccess,
              let bytes = item as? Data,
              !bytes.isEmpty,
              bytes.count <= Int(CN_MAX_PROFILE_BYTES) else {
            logger.error("Keychain profile lookup failed with OSStatus \(status, privacy: .public)")
            throw Failure.credential(status)
        }
        return bytes
    }
    #endif

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        queue.async {
            guard self.tunHandle == 0 else {
                completionHandler(Failure.configuration("tunnel already running"))
                return
            }
            do {
                guard let proto = self.protocolConfiguration as? NETunnelProviderProtocol else {
                    throw Failure.configuration("missing packet tunnel protocol configuration")
                }
                #if os(macOS) && CN_MACOS_DIRECT
                guard let data = options?["CNProfileData"] as? Data, !data.isEmpty,
                      data.count <= Int(CN_MAX_PROFILE_BYTES) else {
                    throw Failure.configuration("start ClashNext from the app with a valid profile")
                }
                #else
                guard let reference = proto.passwordReference else {
                    throw Failure.configuration("missing profile reference")
                }
                let data = try self.loadProfile(reference)
                #endif
                let token = UUID()
                let settings = try self.openUserspaceEngine(
                    data,
                    config: proto.providerConfiguration,
                    options: options,
                    token: token
                )
                self.generation = token
                self.setTunnelNetworkSettings(settings) { error in
                    self.queue.async {
                        guard self.generation == token else {
                            completionHandler(Failure.stopped)
                            return
                        }
                        if let error {
                            self.closeSession()
                            completionHandler(error)
                            return
                        }
                        let timer = DispatchSource.makeTimerSource(queue: self.queue)
                        self.pollDelay = 10
                        timer.schedule(deadline: .now())
                        timer.setEventHandler { [weak self] in self?.drain(token) }
                        self.timer = timer
                        timer.resume()
                        self.watchMemoryPressure(token, handle: self.tunHandle)
                        self.readPackets(token)
                        completionHandler(nil)
                    }
                }
            } catch {
                self.logger.error("startTunnel failed: \(error.localizedDescription, privacy: .public)")
                self.closeSession()
                completionHandler(error)
            }
        }
    }

    private func resolveCnrbPath(
        for data: Data,
        format: UInt32,
        configuredPath: String?,
        token: UUID
    ) -> String? {
        #if os(macOS) && CN_MACOS_DIRECT
        let baseDir = FileManager.default.temporaryDirectory
        #else
        if let configuredPath, !configuredPath.isEmpty,
           FileManager.default.isReadableFile(atPath: configuredPath) {
            return configuredPath
        }
        let appGroup = (Bundle.main.object(forInfoDictionaryKey: "CNAppGroup") as? String)
            ?? "group.zone.routeforge.clashnext"
        let baseDir = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
            ?? FileManager.default.temporaryDirectory
        #endif
        let targetURL = baseDir.appendingPathComponent("tunnel-\(token.uuidString).cnrb")
        let destBytes = Array(targetURL.path.utf8)
        var ruleCount: UInt32 = 0
        let status = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> UInt32 in
            let profilePtr = raw.bindMemory(to: UInt8.self).baseAddress
            return destBytes.withUnsafeBufferPointer { pathBuf in
                cn_compile_cnrb_file(
                    format,
                    profilePtr,
                    raw.count,
                    pathBuf.baseAddress,
                    pathBuf.count,
                    &ruleCount
                )
            }
        }
        if status == 0 {
            compiledCnrbURL = targetURL
            return targetURL.path
        }
        try? FileManager.default.removeItem(at: targetURL)
        return nil
    }

    private func openUserspaceEngine(
        _ data: Data,
        config: [String: Any]?,
        options: [String: NSObject]?,
        token: UUID
    ) throws -> NEPacketTunnelNetworkSettings {
        let mtuNumber = (options?["mtu"] as? NSNumber) ?? (config?["mtu"] as? NSNumber)
        let mtuInt = mtuNumber?.intValue ?? 1500
        guard (1280...9000).contains(mtuInt) else {
            throw Failure.configuration("invalid MTU")
        }
        let mtu = UInt16(mtuInt)

        let sniffNumber = (options?["sniff"] as? NSNumber) ?? (config?["sniff"] as? NSNumber)
        let sniffInt = sniffNumber?.intValue ?? 1
        guard sniffInt == 0 || sniffInt == 1 else {
            throw Failure.configuration("invalid sniff flag")
        }
        let sniff = UInt8(sniffInt)

        let formatRaw = (config?["format"] as? NSNumber)?.uint32Value ?? CN_FORMAT_CLASH
        let format = formatRaw <= CN_FORMAT_SINGBOX ? formatRaw : CN_FORMAT_CLASH

        let configuredCnrb = config?["cnrbPath"] as? String
        let activeCnrbPath = resolveCnrbPath(
            for: data,
            format: format,
            configuredPath: configuredCnrb,
            token: token
        )

        let openedHandle: CNTunHandle = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            let profilePtr = raw.bindMemory(to: UInt8.self).baseAddress
            if let activeCnrbPath {
                let pathBytes = Array(activeCnrbPath.utf8)
                let withMmap = pathBytes.withUnsafeBufferPointer { pathBuf in
                    cn_tun_open_with_protect(
                        profilePtr,
                        raw.count,
                        pathBuf.baseAddress,
                        pathBuf.count,
                        mtu,
                        sniff,
                        nil,
                        nil
                    )
                }
                if withMmap != 0 {
                    return withMmap
                }
            }
            return cn_tun_open_with_protect(
                profilePtr,
                raw.count,
                nil,
                0,
                mtu,
                sniff,
                nil,
                nil
            )
        }

        guard openedHandle != 0 else {
            throw Failure.session
        }
        if let initialMode = (config?["routingMode"] as? NSNumber)?.uint32Value,
           initialMode <= CN_MODE_DIRECT {
            _ = cn_tun_set_mode(openedHandle, initialMode)
        }

        tunHandle = openedHandle
        buffer = Array(repeating: 0, count: Int(mtu))

        // TEST-NET-1 and the IPv6 benchmarking block are outside the default Fake-IP pools
        // (198.18.0.0/15 and fc00::/18). The remote address is a synthetic tunnel peer.
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "192.0.2.1")
        let dns4 = "192.0.2.53"
        let dns6 = "2001:2:0:1::53"
        let ipv4 = NEIPv4Settings(addresses: ["192.0.2.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [
            .default(),
            NEIPv4Route(destinationAddress: dns4, subnetMask: "255.255.255.255")
        ]
        settings.ipv4Settings = ipv4
        let ipv6 = NEIPv6Settings(addresses: ["2001:2:0:1::2"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [
            .default(),
            NEIPv6Route(destinationAddress: dns6, networkPrefixLength: 128)
        ]
        settings.ipv6Settings = ipv6
        // Rust intercepts port 53 on the TUN. Host routes keep these resolvers on packetFlow.
        let dns = NEDNSSettings(servers: [dns4, dns6])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: mtu)
        return settings
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        queue.async {
            guard let completionHandler else { return }
            let response = self.dispatchIPC(messageData)
            completionHandler(response)
        }
    }

    private func dispatchIPC(_ messageData: Data) -> Data {
        guard let payload = (try? JSONSerialization.jsonObject(with: messageData)) as? [String: Any],
              let op = payload["op"] as? String else {
            return Self.jsonBytes(["status": "error", "error": ["category": "invalid_ipc_request"]])
        }
        let handle = tunHandle
        guard handle != 0 else {
            return Self.jsonBytes(["status": "error", "error": ["category": "tunnel_not_running"]])
        }

        switch op {
        case "snapshot":
            guard let raw = cn_tun_snapshot_json(handle) else {
                return Self.jsonBytes(["status": "error", "error": ["category": "snapshot_unavailable"]])
            }
            defer { cn_json_free(raw) }
            return Data(bytes: raw, count: strlen(raw))

        case "set_mode":
            let parsedMode: UInt32?
            if let num = payload["mode"] as? NSNumber {
                parsedMode = num.uint32Value
            } else if let text = payload["mode"] as? String {
                switch text.lowercased() {
                case "rule": parsedMode = CN_MODE_RULE
                case "global": parsedMode = CN_MODE_GLOBAL
                case "direct": parsedMode = CN_MODE_DIRECT
                default: parsedMode = nil
                }
            } else {
                parsedMode = nil
            }
            guard let mode = parsedMode else {
                return Self.jsonBytes(["status": "error", "error": ["category": "invalid_mode"]])
            }
            let rc = cn_tun_set_mode(handle, mode)
            if rc == 0 {
                return Self.jsonBytes(["status": "ok", "mode": mode])
            }
            return Self.jsonBytes(["status": "error", "code": rc, "error": ["category": "set_mode_failed"]])

        case "select_group":
            guard let group = payload["group"] as? String, !group.isEmpty,
                  let member = payload["member"] as? String, !member.isEmpty else {
                return Self.jsonBytes(["status": "error", "error": ["category": "invalid_selection"]])
            }
            let rc = Array(group.utf8).withUnsafeBufferPointer { gBuf in
                Array(member.utf8).withUnsafeBufferPointer { mBuf in
                    cn_tun_select_group(handle, gBuf.baseAddress, gBuf.count, mBuf.baseAddress, mBuf.count)
                }
            }
            if rc == 0 {
                return Self.jsonBytes(["status": "ok", "group": group, "member": member])
            }
            return Self.jsonBytes(["status": "error", "code": rc, "error": ["category": "select_group_failed"]])

        case "trace":
            let target = (payload["target"] as? String) ?? ""
            let port = (payload["port"] as? NSNumber)?.uint16Value ?? 0
            let udp: UInt8 = (payload["udp"] as? Bool) == true ? 1 : 0
            let connID = (payload["conn_id"] as? NSNumber)?.uint64Value ?? 0
            let owned: UnsafeMutablePointer<CChar>? = {
                if target.isEmpty {
                    return cn_tun_trace_query_json(handle, nil, 0, port, udp, connID)
                }
                return Array(target.utf8).withUnsafeBufferPointer { tBuf in
                    cn_tun_trace_query_json(handle, tBuf.baseAddress, tBuf.count, port, udp, connID)
                }
            }()
            guard let owned else {
                return Self.jsonBytes([
                    "schema_version": 2,
                    "origin": "live_runtime",
                    "status": "error",
                    "error": ["category": "invalid_query"]
                ])
            }
            defer { cn_json_free(owned) }
            return Data(bytes: owned, count: strlen(owned))

        case "memory_warning":
            let rc = cn_tun_memory_warning(handle)
            return Self.jsonBytes(["status": rc == 0 ? "ok" : "error", "code": rc])

        default:
            return Self.jsonBytes(["status": "error", "error": ["category": "unsupported_op"]])
        }
    }

    private static func jsonBytes(_ object: [String: Any]) -> Data {
        (try? JSONSerialization.data(withJSONObject: object)) ?? Data("{}".utf8)
    }

    private func watchMemoryPressure(_ token: UUID, handle: CNTunHandle) {
        guard handle != 0 else { return }
        let source = DispatchSource.makeMemoryPressureSource(eventMask: [.warning, .critical], queue: queue)
        source.setEventHandler { [weak self] in
            guard let self, self.generation == token, self.tunHandle == handle else { return }
            _ = cn_tun_memory_warning(handle)
        }
        memoryPressure = source
        source.resume()
    }

    private func readPackets(_ token: UUID) {
        packetFlow.readPackets { [weak self] packets, families in
            guard let self else { return }
            self.queue.async {
                guard self.generation == token, self.tunHandle != 0 else { return }
                let handle = self.tunHandle
                for (data, family) in zip(packets, families) {
                    let protoFamily = family.int32Value
                    guard protoFamily == AF_INET || protoFamily == AF_INET6 else { continue }
                    let result = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> PacketResult in
                        let bytes = raw.bindMemory(to: UInt8.self)
                        return PacketResult(tunStatus: cn_tun_send_packet(handle, bytes.baseAddress, bytes.count))
                    }
                    switch result {
                    case .failed:
                        self.fail()
                        return
                    case .again:
                        continue
                    case .ok:
                        if self.pollDelay > 10 {
                            self.pollDelay = 10
                            self.timer?.schedule(deadline: .now() + .milliseconds(10))
                        }
                    }
                }
                self.readPackets(token)
            }
        }
    }

    private func drain(_ token: UUID) {
        guard generation == token, tunHandle != 0 else { return }
        let handle = tunHandle
        var packets = [Data]()
        var families = [NSNumber]()
        for _ in 0..<32 {
            var length = 0
            let result = buffer.withUnsafeMutableBufferPointer { output -> PacketResult in
                PacketResult(tunStatus: cn_tun_recv_packet(handle, output.baseAddress, output.count, &length))
            }
            if result == .again { break }
            guard result == .ok, length > 0, length <= buffer.count else {
                fail()
                return
            }
            let family: Int32
            switch buffer[0] >> 4 {
            case 4: family = AF_INET
            case 6: family = AF_INET6
            default:
                fail()
                return
            }
            packets.append(Data(buffer.prefix(length)))
            families.append(NSNumber(value: family))
        }
        if !packets.isEmpty && !packetFlow.writePackets(packets, withProtocols: families) {
            fail()
            return
        }
        pollDelay = packets.isEmpty ? min(160, pollDelay * 2) : 10
        timer?.schedule(deadline: .now() + .milliseconds(packets.count == 32 ? 0 : pollDelay))
    }

    private func fail() {
        closeSession()
        cancelTunnelWithError(Failure.packetFlow)
    }

    private func closeSession() {
        generation = UUID()
        timer?.cancel()
        timer = nil
        memoryPressure?.cancel()
        memoryPressure = nil
        if tunHandle != 0 {
            _ = cn_tun_close(&tunHandle)
        }
        if let compiledCnrbURL {
            self.compiledCnrbURL = nil
            try? FileManager.default.removeItem(at: compiledCnrbURL)
        }
        buffer.removeAll()
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            self.closeSession()
            completionHandler()
        }
    }
}
