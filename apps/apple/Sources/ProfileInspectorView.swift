import Foundation
import SwiftUI
import UniformTypeIdentifiers

@MainActor
struct ProfileInspectorView: View {
    let tunnel: SplitTunnelController

    @State private var showingImporter = false
    @State private var showingTunnel = false
    @State private var isChecking = false
    @State private var profile: InspectedProfile?
    @State private var failure: ProfileInspectionError?
    @State private var destination = ""
    @State private var evaluatedDestination: String?

    static let yamlTypes = ["yaml", "yml"].compactMap { UTType(filenameExtension: $0) }

    init(tunnel: SplitTunnelController) {
        self.tunnel = tunnel
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("Profile inspector")
                    .font(.largeTitle.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                Text("Choose a .yaml or .yml profile up to \(ProfileInspector.maximumSizeMiB) MiB. Inspection uses only the selected file and requires no VPN permission.")
                    .foregroundStyle(.secondary)
                Button { showingImporter = true } label: {
                    Label("Open YAML…", systemImage: "folder")
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut("o", modifiers: .command)
                .disabled(isChecking)

                Divider()
                if isChecking { ProgressView("Checking profile…") }
                if let failure {
                    Label(message(for: failure), systemImage: "exclamationmark.circle")
                }
                if let profile {
                    inspectionResult(profile)
                } else if failure == nil && !isChecking {
                    Label("No profile selected", systemImage: "doc.text").foregroundStyle(.secondary)
                }

                Divider()
                Text("System VPN status and permission requests are available in the tunnel controls.")
                    .foregroundStyle(.secondary)
                Button { showingTunnel = true } label: {
                    Label("WireGuard tunnel…", systemImage: "network")
                }
                .buttonStyle(.bordered)
            }
            .frame(maxWidth: 520, alignment: .leading)
            .padding(24)
            .frame(maxWidth: .infinity)
        }
        .fileImporter(isPresented: $showingImporter, allowedContentTypes: Self.yamlTypes) { result in
            switch result {
            case .success(let url): importProfile(url)
            case .failure(let error):
                let ns = error as NSError
                if ns.domain == NSCocoaErrorDomain && ns.code == NSUserCancelledError { return }
                profile = nil
                failure = .classify(error)
            }
        }
        .sheet(isPresented: $showingTunnel) { SplitTunnelView(tunnel: tunnel) }
    }

    private func importProfile(_ url: URL) {
        isChecking = true
        profile = nil
        failure = nil
        evaluatedDestination = nil
        destination = ""
        Task {
            switch await ProfileInspector.inspect(url) {
            case .success(let loaded): profile = loaded
            case .failure(let error): failure = error
            }
            isChecking = false
        }
    }

    @ViewBuilder
    private func inspectionResult(_ profile: InspectedProfile) -> some View {
        let report = profile.report
        Text("Offline profile").font(.headline)
        if let id = report.profile_id {
            Text("Profile ID (SHA-256)").font(.caption)
            Text(verbatim: id).font(.caption.monospaced()).textSelection(.enabled)
        }
        if let counts = report.counts {
            LabeledContent("Nodes", value: counts.nodes.formatted())
            LabeledContent("Groups", value: counts.groups.formatted())
            LabeledContent("Rules", value: counts.rules.formatted())
            TextField("Host name or IP address", text: $destination)
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled()
                .disabled(isChecking)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
            Button("Evaluate rules") { evaluate(profile) }.disabled(isChecking || destination.isEmpty)
            Text("Evaluates rules against the imported bytes. No DNS lookup or traffic capture is performed.")
                .font(.caption).foregroundStyle(.secondary)
        }
        if let evaluatedDestination { Text("Result for \(evaluatedDestination)").font(.headline) }
        if let error = report.error {
            Text("Inspection error: \(error.category)").foregroundStyle(.orange)
        } else if let decision = report.decision {
            switch decision.status {
            case "matched":
                if let index = decision.rule_index, let kind = decision.kind, let target = decision.target {
                    Text("Matched rule [\(index)] · \(kind) → \(target)").textSelection(.enabled)
                }
            case "needs_address":
                if let index = decision.rule_index { Text("Rule [\(index)] needs an IP address.") }
            case "no_match": Text("No matching rule.")
            default: Text("Unrecognized rule decision.")
            }
        } else if report.status == "ok" {
            Text("Profile validated. No destination evaluated.").foregroundStyle(.secondary)
        }
    }

    private func evaluate(_ imported: InspectedProfile) {
        let host = destination
        isChecking = true
        failure = nil
        Task {
            do {
                profile = try await Task.detached(priority: .userInitiated) {
                    try ProfileInspector.evaluate(imported.bytes, destination: host)
                }.value
                evaluatedDestination = host
            } catch {
                failure = .invalidResponse
            }
            isChecking = false
        }
    }

    private func message(for error: ProfileInspectionError) -> String {
        switch error {
        case .unreadable: "Couldn’t read the selected file."
        case .permissionDenied: "Permission to read the file was denied. Choose a file you can access."
        case .tooLarge: "The selected file exceeds \(ProfileInspector.maximumSizeMiB) MiB."
        case .rejected: "The file didn’t pass profile validation."
        case .invalidResponse: "Couldn’t read the offline inspector’s response."
        }
    }
}
