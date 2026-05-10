import Foundation

/// A pair of access + refresh tokens with their expirations.
///
/// Mirrors the shape Clingy's `TokenManager` already uses — by intent, so an
/// app can pull this through `JSONEncoder` / `JSONDecoder` and pipe it into
/// the same Keychain layout if it wants cross-app sharing later.
public struct TokenSet: Codable, Sendable, Equatable {
    public let accessToken: String
    public let refreshToken: String
    public let accessTokenExpiry: Date
    public let refreshTokenExpiry: Date

    public init(
        accessToken: String,
        refreshToken: String,
        accessTokenExpiry: Date,
        refreshTokenExpiry: Date
    ) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.accessTokenExpiry = accessTokenExpiry
        self.refreshTokenExpiry = refreshTokenExpiry
    }

    /// True once the access token has expired and we should refresh.
    public var isAccessTokenExpired: Bool {
        Date() >= accessTokenExpiry
    }

    /// True once the refresh token has expired — full re-auth needed.
    public var isRefreshTokenExpired: Bool {
        Date() >= refreshTokenExpiry
    }

    /// Five-minute safety window: returns true when the access token is
    /// within 5 minutes of expiry. Use this to proactively refresh.
    public var shouldRefreshAccessToken: Bool {
        Date().addingTimeInterval(5 * 60) >= accessTokenExpiry
    }
}

/// Profile fields mvServer returns alongside the tokens on a successful login.
/// Optional — apps that just want auth can ignore them.
public struct UserProfile: Codable, Sendable, Equatable {
    public let userID: String
    public let handle: String?
    public let email: String?
    public let displayName: String?
    public let firstName: String?
    public let lastName: String?
    public let isAdmin: Bool

    public init(
        userID: String,
        handle: String? = nil,
        email: String? = nil,
        displayName: String? = nil,
        firstName: String? = nil,
        lastName: String? = nil,
        isAdmin: Bool = false
    ) {
        self.userID = userID
        self.handle = handle
        self.email = email
        self.displayName = displayName
        self.firstName = firstName
        self.lastName = lastName
        self.isAdmin = isAdmin
    }
}

/// Bundle of everything mvServer returns on a successful login.
public struct LoginResult: Sendable, Equatable {
    public let tokens: TokenSet
    public let profile: UserProfile

    public init(tokens: TokenSet, profile: UserProfile) {
        self.tokens = tokens
        self.profile = profile
    }
}

/// Lightweight summary of a user returned by `searchUsers`.
///
/// Sent for picking a partner: a single match is auto-resolved to its UUID,
/// multi-match prompts the user to disambiguate. The relay only ever sees
/// `userID`; the rest is for UI labeling.
public struct UserSummary: Codable, Sendable, Equatable, Identifiable {
    public let userID: String
    public let handle: String?
    public let displayName: String?
    public let firstName: String?
    public let lastName: String?
    public let email: String?

    public var id: String { userID }

    public init(
        userID: String,
        handle: String? = nil,
        displayName: String? = nil,
        firstName: String? = nil,
        lastName: String? = nil,
        email: String? = nil
    ) {
        self.userID = userID
        self.handle = handle
        self.displayName = displayName
        self.firstName = firstName
        self.lastName = lastName
        self.email = email
    }

    /// A reasonable display string for UI: handle if present, else email,
    /// else first+last, else the UUID.
    public var bestLabel: String {
        if let h = handle, !h.isEmpty { return "@\(h)" }
        if let d = displayName, !d.isEmpty { return d }
        let parts = [firstName, lastName].compactMap { $0 }.filter { !$0.isEmpty }
        if !parts.isEmpty { return parts.joined(separator: " ") }
        if let e = email, !e.isEmpty { return e }
        return userID
    }
}
