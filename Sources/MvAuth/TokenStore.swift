import Foundation
import Security

/// What `MvAuthSession` persists between launches.
public struct MvAuthStoredSession: Codable, Sendable, Equatable {
    public let tokens: TokenSet
    public let profile: UserProfile

    public init(tokens: TokenSet, profile: UserProfile) {
        self.tokens = tokens
        self.profile = profile
    }
}

/// Where `MvAuthSession` keeps its tokens.
///
/// Calls are synchronous and come from the main actor. A store that throws
/// does not break the session: the tokens stay usable in memory and the
/// error is surfaced as `MvAuthSession.storeError`.
public protocol MvAuthTokenStore: Sendable {
    func load() throws -> MvAuthStoredSession?
    func save(_ session: MvAuthStoredSession) throws
    func clear() throws
}

/// Keeps the session for the life of the process only. Nothing survives a
/// relaunch. The default, and what tests use.
public final class InMemoryTokenStore: MvAuthTokenStore, @unchecked Sendable {
    private let lock = NSLock()
    private var stored: MvAuthStoredSession?

    public init(_ initial: MvAuthStoredSession? = nil) { stored = initial }

    public func load() throws -> MvAuthStoredSession? {
        lock.lock(); defer { lock.unlock() }
        return stored
    }

    public func save(_ session: MvAuthStoredSession) throws {
        lock.lock(); defer { lock.unlock() }
        stored = session
    }

    public func clear() throws {
        lock.lock(); defer { lock.unlock() }
        stored = nil
    }
}

/// Keeps the session in the Keychain as one generic-password item.
///
/// The item is `AfterFirstUnlockThisDeviceOnly`: readable by background
/// refreshes after the first unlock, and never restored from a backup onto
/// another phone (mvServer ties refresh tokens to a device id, so a restored
/// token would only be rejected).
///
/// Give each app its own `service` unless you mean to share a session
/// through a Keychain access group. Sharing one session between apps also
/// means sharing one server device id; see `ClientInfo` "Device ID scoping".
public struct KeychainTokenStore: MvAuthTokenStore {
    public struct KeychainError: Error, Equatable, CustomStringConvertible {
        public let status: OSStatus
        public var description: String {
            let message = SecCopyErrorMessageString(status, nil) as String? ?? "unknown"
            return "Keychain error \(status): \(message)"
        }
    }

    public let service: String
    public let account: String
    public let accessGroup: String?
    /// macOS only: use the data-protection Keychain (the iOS-style one).
    /// Needs a signed app with a Keychain entitlement; tests turn it off.
    var usesDataProtectionKeychain = true

    public init(
        service: String = (Bundle.main.bundleIdentifier ?? "MvAuth") + ".mvauth",
        account: String = "session",
        accessGroup: String? = nil
    ) {
        self.service = service
        self.account = account
        self.accessGroup = accessGroup
    }

    private func baseQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        #if os(macOS)
        if usesDataProtectionKeychain { query[kSecUseDataProtectionKeychain as String] = true }
        #endif
        return query
    }

    public func load() throws -> MvAuthStoredSession? {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainError(status: status) }
        guard let data = result as? Data else { return nil }
        return try JSONDecoder().decode(MvAuthStoredSession.self, from: data)
    }

    public func save(_ session: MvAuthStoredSession) throws {
        let data = try JSONEncoder().encode(session)
        let update: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemUpdate(baseQuery() as CFDictionary, update as CFDictionary)
        if status == errSecSuccess { return }
        guard status == errSecItemNotFound else { throw KeychainError(status: status) }
        let add = baseQuery().merging(update) { _, new in new }
        let addStatus = SecItemAdd(add as CFDictionary, nil)
        guard addStatus == errSecSuccess else { throw KeychainError(status: addStatus) }
    }

    public func clear() throws {
        let status = SecItemDelete(baseQuery() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError(status: status) }
    }
}
