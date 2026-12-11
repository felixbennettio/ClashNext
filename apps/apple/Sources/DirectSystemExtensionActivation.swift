#if os(macOS) && CN_MACOS_DIRECT
import Foundation
import SystemExtensions

@MainActor
final class DirectSystemExtensionActivation: NSObject, @preconcurrency OSSystemExtensionRequestDelegate {
    private enum ActivationError: LocalizedError {
        case rebootRequired
        case unknownResult

        var errorDescription: String? {
            switch self {
            case .rebootRequired: "Restart your Mac to finish installing the ClashNext system extension, then try again."
            case .unknownResult: "macOS returned an unknown system extension activation result."
            }
        }
    }

    private var completion: CheckedContinuation<Void, any Error>?
    private let needsApproval: () -> Void

    private init(needsApproval: @escaping () -> Void) {
        self.needsApproval = needsApproval
    }

    static func activate(identifier: String, needsApproval: @escaping () -> Void) async throws {
        let delegate = DirectSystemExtensionActivation(needsApproval: needsApproval)
        defer { withExtendedLifetime(delegate) {} }
        try await withCheckedThrowingContinuation { continuation in
            delegate.completion = continuation
            let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: identifier, queue: .main)
            request.delegate = delegate
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        needsApproval()
    }

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension replacement: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        switch result {
        case .completed: finish(.success(()))
        case .willCompleteAfterReboot: finish(.failure(ActivationError.rebootRequired))
        @unknown default: finish(.failure(ActivationError.unknownResult))
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: any Error) {
        finish(.failure(error))
    }

    private func finish(_ result: Result<Void, any Error>) {
        let continuation = completion
        completion = nil
        continuation?.resume(with: result)
    }
}
#endif
