import CNProfile
import Foundation

struct ProfileSummary: Sendable {
    let nodes: UInt32
    let groups: UInt32
    let rules: UInt32
}

enum ProfileInspectionError: Error {
    case unreadable
    case tooLarge
    case rejected
}

enum ProfileInspector {
    static let maximumSizeMiB = 4
    private static let maximumBytes = maximumSizeMiB * 1_024 * 1_024

    static func inspect(_ url: URL) async -> Result<ProfileSummary, ProfileInspectionError> {
        await Task.detached(priority: .userInitiated) { () -> Result<ProfileSummary, ProfileInspectionError> in
            do {
                return summarize(try readProfile(at: url))
            } catch let error as ProfileInspectionError {
                return .failure(error)
            } catch {
                return .failure(.unreadable)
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

    private static func summarize(_ data: Data) -> Result<ProfileSummary, ProfileInspectionError> {
        data.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            guard !buffer.isEmpty, let bytes = buffer.bindMemory(to: UInt8.self).baseAddress else {
                return .failure(.rejected)
            }

            var nodes: UInt32 = 0
            var groups: UInt32 = 0
            var rules: UInt32 = 0
            let status = cn_profile_summary(bytes, buffer.count, &nodes, &groups, &rules)
            guard status == 0 else { return .failure(.rejected) }

            return .success(ProfileSummary(nodes: nodes, groups: groups, rules: rules))
        }
    }
}
