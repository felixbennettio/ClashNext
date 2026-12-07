import CNProfile
import Foundation

struct OfflineReport: Decodable, Sendable {
    struct Counts: Decodable, Sendable { let nodes, groups, rules: Int }
    struct Decision: Decodable, Sendable {
        let status: String
        let rule_index: Int?
        let kind, target: String?
    }
    struct Failure: Decodable, Sendable { let category: String }
    let schema_version: Int
    let status, origin: String
    let profile_id: String?
    let counts: Counts?
    let decision: Decision?
    let error: Failure?
}

struct InspectedProfile: Sendable {
    let bytes: Data
    let report: OfflineReport
}

enum ProfileInspectionError: Error {
    case unreadable
    case tooLarge
    case rejected
    case permissionDenied
    case invalidResponse

    static func classify(_ error: Error) -> Self {
        if let known = error as? Self { return known }
        let ns = error as NSError
        if ns.domain == NSCocoaErrorDomain && ns.code == NSFileReadNoPermissionError {
            return .permissionDenied
        }
        return .unreadable
    }
}

enum ProfileInspector {
    private static let maximumBytes = Int(CN_MAX_PROFILE_BYTES)
    static let maximumSizeMiB = maximumBytes / (1_024 * 1_024)

    static func inspect(_ url: URL) async -> Result<InspectedProfile, ProfileInspectionError> {
        await Task.detached(priority: .userInitiated) { () -> Result<InspectedProfile, ProfileInspectionError> in
            do {
                let bytes = try readProfile(at: url)
                return .success(try evaluate(bytes, destination: nil))
            } catch {
                return .failure(.classify(error))
            }
        }.value
    }

    static func validatedTunnelProfile(at url: URL, nodeName: String) async throws -> Data {
        try await Task.detached(priority: .userInitiated) {
            let data: Data
            do {
                data = try readProfile(at: url)
            } catch let error as ProfileInspectionError {
                throw error
            } catch {
                throw ProfileInspectionError.unreadable
            }

            let name = Array(nodeName.utf8)
            var route = CNSplitRoute()
            let status = data.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
                let bytes = buffer.bindMemory(to: UInt8.self)
                return name.withUnsafeBufferPointer { node in
                    cn_split_route(bytes.baseAddress, bytes.count, node.baseAddress, node.count, &route)
                }
            }
            guard status == 0 else { throw ProfileInspectionError.rejected }
            return data
        }.value
    }

    private static func readProfile(at url: URL) throws -> Data {
        guard url.isFileURL else { throw ProfileInspectionError.unreadable }

        let accessing = url.startAccessingSecurityScopedResource()
        defer {
            if accessing {
                url.stopAccessingSecurityScopedResource()
            }
        }

        let values = try url.resourceValues(forKeys: [.isRegularFileKey])
        guard values.isRegularFile == true else { throw ProfileInspectionError.unreadable }

        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }

        var data = Data()
        while true {
            let limit = min(64 * 1_024, maximumBytes + 1 - data.count)
            guard let chunk = try file.read(upToCount: limit), !chunk.isEmpty else { return data }
            guard chunk.count <= maximumBytes - data.count else { throw ProfileInspectionError.tooLarge }
            data.append(chunk)
        }
    }

    static func evaluate(_ data: Data, destination: String?) throws -> InspectedProfile {
        let json = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            let bytes = raw.bindMemory(to: UInt8.self)
            guard let destination else {
                return cn_profile_inspect_json(CN_FORMAT_CLASH, bytes.baseAddress, bytes.count, nil, 0)
            }
            // One excess byte is enough for Rust to detect an overlong query.
            var host = Array(destination.utf8.prefix(256))
            let length = host.count
            host.append(0) // Non-null even for an explicitly empty destination.
            return host.withUnsafeBufferPointer {
                cn_profile_inspect_json(CN_FORMAT_CLASH, bytes.baseAddress, bytes.count, $0.baseAddress, length)
            }
        }
        guard let json else { throw ProfileInspectionError.invalidResponse }
        defer { cn_json_free(json) }
        let report = try JSONDecoder().decode(OfflineReport.self, from: Data(bytes: json, count: strlen(json)))
        guard report.schema_version == 1, report.origin == "offline_profile" else {
            throw ProfileInspectionError.invalidResponse
        }
        return InspectedProfile(bytes: data, report: report)
    }
}
