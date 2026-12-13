import Foundation
import Security

/// A Hive's sign-in token, kept in the Keychain on this iPad only (never synced, never in a backup), one item per address.
struct SavedToken: Codable {
    let token: String
    let exp: Double   // seconds since 1970

    /// Seconds a token must have left to be used: enough to open a board and load it.
    static let minLeft: Double = 120
    var fresh: Bool { exp > Date().timeIntervalSince1970 + SavedToken.minLeft }
}

enum Keychain {
    private static let service = "ca.hivelab.hiveboard.access"

    private static func query(_ host: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: host]
    }

    static func load(_ host: String) -> SavedToken? {
        var q = query(host)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return try? JSONDecoder().decode(SavedToken.self, from: d)
    }

    static func save(_ t: SavedToken, for host: String) {
        guard let d = try? JSONEncoder().encode(t) else { return }
        let q = query(host)
        let attrs: [String: Any] = [kSecValueData as String: d,
                                    kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        if SecItemUpdate(q as CFDictionary, attrs as CFDictionary) == errSecItemNotFound {
            SecItemAdd(q.merging(attrs) { $1 } as CFDictionary, nil)
        }
    }

    static func remove(_ host: String) {
        SecItemDelete(query(host) as CFDictionary)
    }
}
