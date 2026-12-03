import Foundation
import NetworkExtension
import Observation

@MainActor
@Observable
final class SplitTunnelController {
    private enum Preferences {
        case unknown
        case empty
        case installed(NETunnelProviderManager)
        case multiple
    }

    private enum Request: Equatable {
        case start
        case stop
    }

    // The SDK documents NETunnelProviderManager instances as thread-safe.
    private struct LoadedManagers: @unchecked Sendable {
        let values: [NETunnelProviderManager]
    }

    private let providerID = Bundle.main.bundleIdentifier.map { $0 + ".tunnel" }
    private let keychain: TunnelProfileKeychain? = {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "CNKeychainGroup") as? String,
              !group.isEmpty else { return nil }
        return TunnelProfileKeychain(accessGroup: group)
    }()

    private var preferences = Preferences.unknown
    private var status: NEVPNStatus?
    private var request: Request?
    @ObservationIgnored private var requestTimeout: Task<Void, Never>?
    private(set) var isBusy = false
    private(set) var message: String?

    var isAvailable: Bool { providerID != nil && keychain != nil }

    var canConnect: Bool {
        guard isAvailable, !isBusy, request == nil else { return false }
        switch preferences {
        case .empty: return true
        case .installed: return Self.isIdle(status)
        case .unknown, .multiple: return false
        }
    }

    var canDisconnect: Bool {
        !isBusy && request != .stop && Self.canStop(status)
    }

    var canRetryPreferences: Bool {
        if case .unknown = preferences { return isAvailable && !isBusy }
        return false
    }

    var statusText: String {
        switch preferences {
        case .unknown: return "VPN status unavailable"
        case .empty: return "VPN profile not installed"
        case .multiple: return "Multiple ClashNext VPN configurations found"
        case .installed: break
        }
        switch status {
        case .invalid: return "System VPN unavailable or disabled"
        case .disconnected: return "System VPN disconnected"
        case .connecting: return "System VPN connecting"
        case .connected: return "System VPN connected"
        case .reasserting: return "System VPN reconnecting"
        case .disconnecting: return "System VPN disconnecting"
        default: return "VPN status unavailable"
        }
    }

    var requestText: String? {
        switch request {
        case .start: return "Start requested…"
        case .stop: return "Stop requested…"
        case nil: return nil
        }
    }

    private var manager: NETunnelProviderManager? {
        if case let .installed(manager) = preferences { return manager }
        return nil
    }

    func refresh() async {
        updateStatus()
        guard isAvailable, let providerID, !isBusy, request == nil else { return }
        isBusy = true
        defer { isBusy = false }
        _ = await reloadPreferences(providerID: providerID)
    }

    func connect(profileURL: URL, nodeName: String) async {
        guard canConnect, let providerID, let keychain, !nodeName.isEmpty else { return }
        isBusy = true
        message = nil
        defer { isBusy = false }

        let profile: Data
        do {
            profile = try await ProfileInspector.validatedTunnelProfile(at: profileURL, nodeName: nodeName)
        } catch ProfileInspectionError.tooLarge {
            message = "The selected file exceeds \(ProfileInspector.maximumSizeMiB) MiB."
            return
        } catch ProfileInspectionError.rejected {
            message = "The profile and exact node name must select a WireGuard node with one private IPv4 /32 route."
            return
        } catch {
            message = "Couldn’t read the selected file."
            return
        }

        let item: TunnelProfileKeychain.Item
        do {
            item = try await Task.detached(priority: .userInitiated) { try keychain.add(profile) }.value
        } catch {
            message = "Couldn’t store the profile in the shared Keychain."
            return
        }

        // Check for an existing or newly active configuration immediately before saving.
        _ = await reloadPreferences(providerID: providerID)
        let target: NETunnelProviderManager?
        switch preferences {
        case .empty:
            target = NETunnelProviderManager()
        case .installed(let existing) where Self.isIdle(existing.connection.status):
            target = existing
        case .installed:
            target = nil
            message = "Disconnect the system VPN before changing its profile."
        case .unknown, .multiple:
            target = nil
        }
        guard let target else {
            // This item has yet to be passed to Network Extension.
            if !(await removeUnreferenced(item, from: keychain)) {
                message = "The unused Keychain item couldn’t be removed."
            }
            return
        }

        let previousReference = target.protocolConfiguration?.passwordReference
        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = providerID
        configuration.serverAddress = "ClashNext"
        configuration.passwordReference = item.reference
        configuration.providerConfiguration = ["node": nodeName]
        configuration.includeAllNetworks = false
        target.protocolConfiguration = configuration
        target.localizedDescription = "ClashNext WireGuard"
        target.isOnDemandEnabled = false
        target.onDemandRules = nil
        target.isEnabled = true

        let saved = await save(target)
        let reloaded = await reloadPreferences(providerID: providerID)
        guard saved else {
            // A failed save can leave its outcome uncertain. Delete only this new item,
            // and only after a fresh snapshot confirms that no configuration uses it.
            if let reloaded, !reloaded.values.contains(where: {
                $0.protocolConfiguration?.passwordReference == item.reference
            }), await removeUnreferenced(item, from: keychain) {
                message = "Couldn’t save the VPN configuration."
            } else {
                message = "Couldn’t save the VPN configuration. The new Keychain item was retained."
            }
            return
        }

        guard let manager, let installed = manager.protocolConfiguration as? NETunnelProviderProtocol,
              installed.passwordReference == item.reference,
              let installedName = installed.providerConfiguration?["node"] as? String,
              installedName.utf8.elementsEqual(nodeName.utf8),
              manager.isEnabled, !manager.isOnDemandEnabled,
              manager.onDemandRules?.isEmpty != false, !installed.includeAllNetworks else {
            message = "Couldn’t verify the saved VPN configuration."
            return
        }
        if let previousReference, previousReference != item.reference, let reloaded,
           reloaded.values.allSatisfy({ manager in
               guard let proto = manager.protocolConfiguration else { return false }
               return proto.passwordReference != previousReference
           }) {
            let removed = await Task.detached { keychain.removeReplaced(reference: previousReference) }.value
            if !removed { message = "The previous Keychain item couldn’t be removed." }
        }
        guard Self.isIdle(manager.connection.status) else {
            message = "The system VPN changed state before it could be started."
            return
        }

        do {
            try manager.connection.startVPNTunnel()
            track(.start)
        } catch {
            updateStatus()
            message = "The system couldn’t start the VPN."
        }
    }

    func disconnect() {
        updateStatus()
        guard canDisconnect, let manager else { return }
        message = nil
        manager.connection.stopVPNTunnel()
        track(.stop)
    }

    func updateStatus() {
        // A notification is only a prompt to read the currently loaded connection.
        status = manager?.connection.status
        switch request {
        case .start where Self.canStop(status) || status == .disconnecting:
            endRequest()
        case .stop where Self.isIdle(status) || status == .disconnecting:
            endRequest()
        default:
            break
        }
    }

    private static func isIdle(_ status: NEVPNStatus?) -> Bool {
        status == .disconnected || status == .invalid
    }

    private static func canStop(_ status: NEVPNStatus?) -> Bool {
        status == .connecting || status == .connected || status == .reasserting
    }

    private func track(_ command: Request) {
        endRequest()
        request = command
        updateStatus()
        guard request != nil else { return }
        requestTimeout = Task { [weak self] in
            do {
                try await Task.sleep(for: .seconds(10))
            } catch {
                return
            }
            guard let self, !Task.isCancelled else { return }
            updateStatus()
            guard request == command else { return }
            message = command == .start ? "The system hasn’t reported a VPN start."
                : "The system hasn’t reported a VPN stop."
            endRequest()
        }
    }

    private func endRequest() {
        requestTimeout?.cancel()
        requestTimeout = nil
        request = nil
    }

    private func reloadPreferences(providerID: String) async -> LoadedManagers? {
        let loaded: LoadedManagers? = await withCheckedContinuation { continuation in
            NETunnelProviderManager.loadAllFromPreferences { @Sendable managers, error in
                continuation.resume(returning: error == nil ? LoadedManagers(values: managers ?? []) : nil)
            }
        }
        if let loaded {
            let matches = loaded.values.filter {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerID
            }
            switch matches.count {
            case 0: preferences = .empty
            case 1: preferences = .installed(matches[0])
            default: preferences = .multiple
            }
        } else {
            preferences = .unknown
        }
        updateStatus()
        return loaded
    }

    private func save(_ manager: NETunnelProviderManager) async -> Bool {
        await withCheckedContinuation { continuation in
            manager.saveToPreferences { @Sendable error in
                continuation.resume(returning: error == nil)
            }
        }
    }

    private func removeUnreferenced(_ item: TunnelProfileKeychain.Item, from keychain: TunnelProfileKeychain) async -> Bool {
        await Task.detached(priority: .userInitiated) { keychain.removeUnreferenced(item) }.value
    }
}
