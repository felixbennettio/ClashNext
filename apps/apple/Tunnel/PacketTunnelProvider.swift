import CNProfile
import Darwin
import Foundation
import NetworkExtension
import Security

private enum Failure: Error { case configuration, credential, session, stopped, packetFlow }

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let queue = DispatchQueue(label: "zone.routeforge.clashnext.packet-flow")
    private var handle: OpaquePointer?
    private var timer: DispatchSourceTimer?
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
              let bytes = item as? Data, !bytes.isEmpty, bytes.count <= 4 * 1024 * 1024 else { throw Failure.credential }
        return bytes
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        queue.async {
            guard self.handle == nil, let proto = self.protocolConfiguration as? NETunnelProviderProtocol,
                  let ref = proto.passwordReference, let node = proto.providerConfiguration?["node"] as? String else {
                completionHandler(Failure.configuration); return
            }
            do {
                let data = try self.profile(ref)
                var route = CNSplitRoute()
                try data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
                    try Array(node.utf8).withUnsafeBufferPointer { name in
                        let bytes = raw.bindMemory(to: UInt8.self)
                        self.handle = cn_session_open_with_route(bytes.baseAddress, bytes.count, name.baseAddress, name.count, &route)
                        guard self.handle != nil else { throw Failure.session }
                    }
                }
                let token = UUID(); self.generation = token
                func address(_ octets: (UInt8, UInt8, UInt8, UInt8)) -> String { "\(octets.0).\(octets.1).\(octets.2).\(octets.3)" }
                let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: address(route.endpoint))
                let mask = "255.255.255.255"
                let ipv4 = NEIPv4Settings(addresses: [address(route.interface_addr)], subnetMasks: [mask])
                ipv4.includedRoutes = [NEIPv4Route(destinationAddress: address(route.routed_host), subnetMask: mask)]
                settings.ipv4Settings = ipv4
                settings.mtu = NSNumber(value: route.mtu)
                self.buffer = Array(repeating: 0, count: Int(route.mtu))
                self.setTunnelNetworkSettings(settings) { error in self.queue.async {
                    guard self.generation == token else { completionHandler(Failure.stopped); return }
                    if let error { self.closeSession(); completionHandler(error); return }
                    self.readPackets(token)
                    let timer = DispatchSource.makeTimerSource(queue: self.queue)
                    self.pollDelay = 10
                    timer.schedule(deadline: .now())
                    timer.setEventHandler { [weak self] in self?.drain(token) }
                    self.timer = timer; timer.resume()
                    completionHandler(nil)
                } }
            } catch { self.closeSession(); completionHandler(error) }
        }
    }

    private func readPackets(_ token: UUID) {
        packetFlow.readPackets { [weak self] packets, families in
            guard let self else { return }
            self.queue.async {
                guard self.generation == token, let handle = self.handle else { return }
                for (data, family) in zip(packets, families) where family.int32Value == AF_INET {
                    let status = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in cn_session_send(handle, raw.bindMemory(to: UInt8.self).baseAddress, raw.count) }
                    if status == 2 { self.fail(); return }
                    if status == 0 && self.pollDelay > 10 {
                        self.pollDelay = 10
                        self.timer?.schedule(deadline: .now() + .milliseconds(10))
                    }
                }
                self.readPackets(token)
            }
        }
    }

    private func drain(_ token: UUID) {
        guard generation == token, let handle else { return }
        var packets = [Data]()
        for _ in 0..<32 {
            var length = 0
            let status = buffer.withUnsafeMutableBufferPointer { cn_session_recv(handle, $0.baseAddress, $0.count, &length) }
            if status == 3 { break }
            guard status == 0, length > 0, length <= buffer.count else { fail(); return }
            packets.append(Data(buffer.prefix(length)))
        }
        if !packets.isEmpty && !packetFlow.writePackets(packets, withProtocols: Array(repeating: NSNumber(value: AF_INET), count: packets.count)) { fail(); return }
        pollDelay = packets.isEmpty ? min(160, pollDelay * 2) : 10
        timer?.schedule(deadline: .now() + .milliseconds(packets.count == 32 ? 0 : pollDelay))
    }

    private func fail() { closeSession(); cancelTunnelWithError(Failure.packetFlow) }
    private func closeSession() {
        generation = UUID(); timer?.cancel(); timer = nil
        _ = cn_session_stop(&handle); buffer.removeAll()
    }
    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async { self.closeSession(); completionHandler() }
    }
}
