import CNProfile
import Darwin
import Dispatch
import Foundation
import NetworkExtension
import Security

private enum Failure: Error { case configuration, credential, session, stopped, packetFlow }

private enum Session {
    case splitWireGuard(OpaquePointer)
    case userspaceL3(UInt64)
}

private enum PacketResult {
    case ok, again, failed

    init(tunStatus: Int32) {
        switch tunStatus {
        case 0: self = .ok
        case 1: self = .again
        default: self = .failed  // INVALID, FAILED, or an unexpected status.
        }
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let queue = DispatchQueue(label: "zone.routeforge.clashnext.packet-flow")
    private var session: Session?
    private var timer: DispatchSourceTimer?
    private var memoryPressure: DispatchSourceMemoryPressure?
    private var pollDelay = 10
    private var generation = UUID()
    private var buffer = [UInt8]()

    private func profile(_ reference: Data) throws -> Data {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "CNKeychainGroup") as? String, !group.isEmpty else { throw Failure.configuration }
        var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessGroup as String: group, kSecAttrService as String: "zone.routeforge.clashnext.tunnel.profile",
            kSecValuePersistentRef as String: reference, kSecReturnData as String: true,
            kSecUseAuthenticationUI as String: kSecUseAuthenticationUIFail]
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let bytes = item as? Data, !bytes.isEmpty, bytes.count <= Int(CN_MAX_PROFILE_BYTES) else { throw Failure.credential }
        return bytes
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        queue.async {
            guard self.session == nil, let proto = self.protocolConfiguration as? NETunnelProviderProtocol,
                  let reference = proto.passwordReference else {
                completionHandler(Failure.configuration)
                return
            }
            do {
                let config = proto.providerConfiguration
                let settings: NEPacketTunnelNetworkSettings
                // Manually opt in with providerConfiguration["mode"] = "userspace-l3".
                // Both modes read YAML from passwordReference. Omitting mode selects split WireGuard and requires node.
                switch config?["mode"] {
                case nil:
                    guard let node = config?["node"] as? String else { throw Failure.configuration }
                    settings = try self.openSplitWireGuard(self.profile(reference), node: node)
                case let mode as String where mode == "userspace-l3":
                    settings = try self.openUserspaceL3(self.profile(reference))
                default:
                    throw Failure.configuration
                }
                let token = UUID()
                self.generation = token
                self.setTunnelNetworkSettings(settings) { error in
                    self.queue.async {
                        guard self.generation == token else { completionHandler(Failure.stopped); return }
                        if let error { self.closeSession(); completionHandler(error); return }
                        let timer = DispatchSource.makeTimerSource(queue: self.queue)
                        self.pollDelay = 10
                        timer.schedule(deadline: .now())
                        timer.setEventHandler { [weak self] in self?.drain(token) }
                        self.timer = timer
                        timer.resume()
                        if let session = self.session, case .userspaceL3(let handle) = session {
                            self.watchMemoryPressure(token, handle: handle)
                        }
                        self.readPackets(token)
                        completionHandler(nil)
                    }
                }
            } catch {
                self.closeSession()
                completionHandler(error)
            }
        }
    }

    private func openSplitWireGuard(_ data: Data, node: String) throws -> NEPacketTunnelNetworkSettings {
        var route = CNSplitRoute()
        let handle = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            Array(node.utf8).withUnsafeBufferPointer { name in
                cn_session_open_with_route(raw.bindMemory(to: UInt8.self).baseAddress, raw.count, name.baseAddress, name.count, &route)
            }
        }
        guard let handle else { throw Failure.session }
        session = .splitWireGuard(handle)
        func address(_ octets: (UInt8, UInt8, UInt8, UInt8)) -> String { "\(octets.0).\(octets.1).\(octets.2).\(octets.3)" }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: address(route.endpoint))
        let mask = "255.255.255.255"
        let ipv4 = NEIPv4Settings(addresses: [address(route.interface_addr)], subnetMasks: [mask])
        ipv4.includedRoutes = [NEIPv4Route(destinationAddress: address(route.routed_host), subnetMask: mask)]
        settings.ipv4Settings = ipv4
        settings.mtu = NSNumber(value: route.mtu)
        buffer = Array(repeating: 0, count: Int(route.mtu))
        return settings
    }

    private func openUserspaceL3(_ data: Data) throws -> NEPacketTunnelNetworkSettings {
        let mtu: UInt16 = 1500
        let handle = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            cn_tun_open(raw.bindMemory(to: UInt8.self).baseAddress, raw.count, nil, 0, mtu, 0)
        }
        guard handle != 0 else { throw Failure.session }
        session = .userspaceL3(handle)
        buffer = Array(repeating: 0, count: Int(mtu))

        // TEST-NET-1 and the IPv6 benchmarking block are outside the default Fake-IP pools
        // (198.18.0.0/15 and fc00::/18). The remote address is a synthetic tunnel peer.
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "192.0.2.1")
        let dns4 = "192.0.2.53"
        let dns6 = "2001:2:0:1::53"
        let ipv4 = NEIPv4Settings(addresses: ["192.0.2.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [.default(), NEIPv4Route(destinationAddress: dns4, subnetMask: "255.255.255.255")]
        settings.ipv4Settings = ipv4
        let ipv6 = NEIPv6Settings(addresses: ["2001:2:0:1::2"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [.default(), NEIPv6Route(destinationAddress: dns6, networkPrefixLength: 128)]
        settings.ipv6Settings = ipv6
        // Rust intercepts port 53 on the TUN. Host routes keep these resolvers on packetFlow.
        let dns = NEDNSSettings(servers: [dns4, dns6])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: mtu)
        return settings
    }

    private func watchMemoryPressure(_ token: UUID, handle: UInt64) {
        let source = DispatchSource.makeMemoryPressureSource(eventMask: [.warning, .critical], queue: queue)
        source.setEventHandler { [weak self] in
            guard let self, self.generation == token else { return }
            // Cache trimming is best effort. Packet I/O reports transport failures.
            _ = cn_tun_memory_warning(handle)
        }
        memoryPressure = source
        source.resume()
    }

    private func readPackets(_ token: UUID) {
        packetFlow.readPackets { [weak self] packets, families in
            guard let self else { return }
            self.queue.async {
                guard self.generation == token, let session = self.session else { return }
                for (data, family) in zip(packets, families) {
                    let result = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> PacketResult in
                        let bytes = raw.bindMemory(to: UInt8.self)
                        switch session {
                        case .splitWireGuard(let handle):
                            guard family.int32Value == AF_INET else { return .again }
                            switch cn_session_send(handle, bytes.baseAddress, bytes.count) {
                            case 0: return .ok
                            case 2: return .failed
                            default: return .again
                            }
                        case .userspaceL3(let handle):
                            guard family.int32Value == AF_INET || family.int32Value == AF_INET6 else { return .again }
                            return PacketResult(tunStatus: cn_tun_send_packet(handle, bytes.baseAddress, bytes.count))
                        }
                    }
                    switch result {
                    case .failed: self.fail(); return
                    case .again: continue  // Drop the packet if the send queue is full.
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
        guard generation == token, let session else { return }
        var packets = [Data]()
        var families = [NSNumber]()
        for _ in 0..<32 {
            var length = 0
            let result = buffer.withUnsafeMutableBufferPointer { output -> PacketResult in
                switch session {
                case .splitWireGuard(let handle):
                    switch cn_session_recv(handle, output.baseAddress, output.count, &length) {
                    case 0: return .ok
                    case 3: return .again
                    default: return .failed
                    }
                case .userspaceL3(let handle):
                    return PacketResult(tunStatus: cn_tun_recv_packet(handle, output.baseAddress, output.count, &length))
                }
            }
            if result == .again { break }
            guard result == .ok, length > 0, length <= buffer.count else { fail(); return }
            let family: Int32
            switch session {
            case .splitWireGuard:
                family = AF_INET
            case .userspaceL3:
                switch buffer[0] >> 4 {
                case 4: family = AF_INET
                case 6: family = AF_INET6
                default: fail(); return
                }
            }
            packets.append(Data(buffer.prefix(length)))
            families.append(NSNumber(value: family))
        }
        if !packets.isEmpty && !packetFlow.writePackets(packets, withProtocols: families) { fail(); return }
        pollDelay = packets.isEmpty ? min(160, pollDelay * 2) : 10
        timer?.schedule(deadline: .now() + .milliseconds(packets.count == 32 ? 0 : pollDelay))
    }

    private func fail() { closeSession(); cancelTunnelWithError(Failure.packetFlow) }

    private func closeSession() {
        generation = UUID()
        timer?.cancel()
        timer = nil
        memoryPressure?.cancel()
        memoryPressure = nil
        if let session {
            self.session = nil
            switch session {
            case .splitWireGuard(let pointer):
                var handle: OpaquePointer? = pointer
                _ = cn_session_stop(&handle)
            case .userspaceL3(var handle):
                _ = cn_tun_close(&handle)
            }
        }
        buffer.removeAll()
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async { self.closeSession(); completionHandler() }
    }
}
