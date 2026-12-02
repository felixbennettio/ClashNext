import Foundation
import SwiftUI
import UniformTypeIdentifiers

@MainActor
struct ProfileInspectorView: View {
    let tunnel: SplitTunnelController

    private enum InspectionState {
        case idle
        case checking
        case finished(Result<ProfileSummary, ProfileInspectionError>)
    }

    @State private var showingImporter = false
    @State private var showingTunnel = false
    @State private var state = InspectionState.idle

    static let yamlTypes = ["yaml", "yml"].compactMap { UTType(filenameExtension: $0) }

    init(tunnel: SplitTunnelController) {
        self.tunnel = tunnel
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Profile inspector")
                        .font(.largeTitle.weight(.semibold))
                        .accessibilityAddTraits(.isHeader)
                    Text("Choose a .yaml or .yml profile up to \(ProfileInspector.maximumSizeMiB) MiB.")
                        .foregroundStyle(.secondary)
                }

                Button {
                    showingImporter = true
                } label: {
                    Label("Open YAML…", systemImage: "folder")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .keyboardShortcut("o", modifiers: .command)
                .disabled(isChecking)

                Divider()
                inspectionResult

                Button {
                    showingTunnel = true
                } label: {
                    Label("WireGuard tunnel…", systemImage: "network")
                }
                .buttonStyle(.bordered)
            }
            .frame(maxWidth: 520, alignment: .leading)
            .padding(24)
            .frame(maxWidth: .infinity)
        }
        .fileImporter(isPresented: $showingImporter, allowedContentTypes: Self.yamlTypes) { result in
            importProfile(result)
        }
        .sheet(isPresented: $showingTunnel) {
            SplitTunnelView(tunnel: tunnel)
        }
    }

    private var isChecking: Bool {
        if case .checking = state { return true }
        return false
    }

    private func importProfile(_ result: Result<URL, any Error>) {
        guard case let .success(url) = result else {
            state = .finished(.failure(.unreadable))
            return
        }

        state = .checking
        Task {
            let result = await ProfileInspector.inspect(url)
            state = .finished(result)
        }
    }

    @ViewBuilder
    private var inspectionResult: some View {
        switch state {
        case .idle:
            Label("No profile selected", systemImage: "doc.text")
                .foregroundStyle(.secondary)
        case .checking:
            ProgressView("Checking profile…")
        case .finished(.success(let summary)):
            VStack(alignment: .leading, spacing: 12) {
                Label {
                    Text("Profile validated").font(.headline)
                } icon: {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                }

                VStack(spacing: 0) {
                    countRow("Nodes", count: summary.nodes)
                    Divider()
                    countRow("Groups", count: summary.groups)
                    Divider()
                    countRow("Rules", count: summary.rules)
                }
                .padding(.horizontal, 16)
                .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
            }
        case .finished(.failure(let error)):
            Label {
                Text(message(for: error))
            } icon: {
                Image(systemName: "exclamationmark.circle").foregroundStyle(.orange)
            }
        }
    }

    private func countRow(_ title: LocalizedStringKey, count: UInt32) -> some View {
        LabeledContent {
            Text(count.formatted())
                .font(.body.weight(.semibold).monospacedDigit())
                .foregroundStyle(.primary)
        } label: {
            Text(title)
        }
        .padding(.vertical, 12)
    }

    private func message(for error: ProfileInspectionError) -> LocalizedStringKey {
        switch error {
        case .unreadable:
            "Couldn’t read the selected file."
        case .tooLarge:
            "The selected file exceeds \(ProfileInspector.maximumSizeMiB) MiB."
        case .rejected:
            "The file didn’t pass profile validation."
        }
    }
}
