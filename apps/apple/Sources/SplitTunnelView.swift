import Combine
import Foundation
import NetworkExtension
import SwiftUI

@MainActor
struct SplitTunnelView: View {
    let tunnel: SplitTunnelController

    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var showingImporter = false
    @State private var profileURL: URL?
    @State private var nodeName = ""
    @State private var importFailed = false

    init(tunnel: SplitTunnelController) {
        self.tunnel = tunnel
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    Text("WireGuard tunnel")
                        .font(.title2.weight(.semibold))
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                    Button("Done") { dismiss() }
                }

                if tunnel.isAvailable {
                    controls
                } else {
                    Text("VPN requires a build with tunnel permissions and a shared Keychain access group.")
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: 520, alignment: .leading)
            .padding(24)
            .frame(maxWidth: .infinity)
        }
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 360)
        #endif
        .fileImporter(isPresented: $showingImporter, allowedContentTypes: ProfileInspectorView.yamlTypes) { result in
            switch result {
            case .success(let url):
                profileURL = url
                importFailed = false
            case .failure:
                profileURL = nil
                importFailed = true
            }
        }
        .task { await tunnel.refresh() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active {
                Task { await tunnel.refresh() }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange).receive(on: RunLoop.main)) { _ in
            tunnel.updateStatus()
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNConfigurationChange).receive(on: RunLoop.main)) { _ in
            Task { await tunnel.refresh() }
        }
    }

    private var controls: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(tunnel.statusText).font(.headline)
            if tunnel.isBusy {
                ProgressView()
                    .accessibilityLabel("Working with the VPN")
            } else if let request = tunnel.requestText {
                ProgressView(request)
            }
            if let message = tunnel.message {
                Text(message).foregroundStyle(.secondary)
            }
            if tunnel.canRetryPreferences {
                Button("Reload VPN preferences") { Task { await tunnel.refresh() } }
            }

            Divider()

            Text("Choose a YAML profile up to \(ProfileInspector.maximumSizeMiB) MiB with a WireGuard node that routes to one private IPv4 host.")
                .foregroundStyle(.secondary)
            Button("Choose VPN Profile…") { showingImporter = true }
                .disabled(tunnel.isBusy)
            if let profileURL {
                Text(profileURL.lastPathComponent).lineLimit(1)
            }
            if importFailed {
                Text("Couldn’t open the selected file.").foregroundStyle(.secondary)
            }

            TextField("Exact WireGuard node name", text: $nodeName)
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .disabled(tunnel.isBusy)

            HStack(spacing: 12) {
                Button("Connect") {
                    guard let profileURL else { return }
                    let selectedName = nodeName
                    Task { await tunnel.connect(profileURL: profileURL, nodeName: selectedName) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!tunnel.canConnect || profileURL == nil || nodeName.isEmpty)

                Button("Disconnect") { tunnel.disconnect() }
                    .buttonStyle(.bordered)
                    .disabled(!tunnel.canDisconnect)
            }
        }
    }
}
