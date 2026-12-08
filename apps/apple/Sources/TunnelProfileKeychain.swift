import Foundation
import Security

struct TunnelProfileKeychain: Sendable {
    struct Item: Sendable {
        let account: String
        let reference: Data
    }

    enum StorageError: Error, Sendable {
        case missingEntitlement
        case addFailed(OSStatus)
    }

    let accessGroup: String

    func add(_ profile: Data) throws -> Item {
        let account = UUID().uuidString
        var attributes = query(account: account)
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        attributes[kSecValueData as String] = profile
        attributes[kSecReturnPersistentRef as String] = true

        var result: CFTypeRef?
        let status = SecItemAdd(attributes as CFDictionary, &result)
        guard status == errSecSuccess else {
            if status == errSecMissingEntitlement {
                throw StorageError.missingEntitlement
            }
            throw StorageError.addFailed(status)
        }
        guard let reference = result as? Data, !reference.isEmpty else {
            _ = remove(account: account)
            throw StorageError.addFailed(errSecInternalError)
        }
        return Item(account: account, reference: reference)
    }

    func removeUnreferenced(_ item: Item) -> Bool {
        remove(account: item.account)
    }

    func removeReplaced(reference: Data) -> Bool {
        var attributes = query(account: nil)
        attributes[kSecValuePersistentRef as String] = reference
        let status = SecItemDelete(attributes as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    private func remove(account: String) -> Bool {
        let status = SecItemDelete(query(account: account) as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    private func query(account: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "zone.routeforge.clashnext.tunnel.profile",
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrSynchronizable as String: false
        ]
        if let account { query[kSecAttrAccount as String] = account }
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        return query
    }
}
