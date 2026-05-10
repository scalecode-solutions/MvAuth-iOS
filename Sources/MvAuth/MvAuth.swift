import Foundation

/// One-shot WebSocket login client for mvServer.
///
/// mvServer's auth surface is a single `/v0/ws` WebSocket endpoint. The login
/// flow is three messages on a fresh connection:
///
///   1. Connect (HTTP upgrade)
///   2. `hi` handshake — protocol version, device id, optional session id
///   3. `login` — basic-auth scheme with base64(`user:pass`)
///   4. Server replies with the JWT pair + profile fields
///
/// `MvAuthClient` opens the WS, runs the dance, returns the result, and
/// closes. The connection is *not* held open across calls — each `login()`
/// or `refresh()` opens its own short-lived socket.
///
/// Apps that also want the long-lived chat WS (Clingy) should not use this
/// client for that — they should keep their own WS open and use this only
/// for the initial credential exchange. For relay-only apps, that's fine:
/// you log in once, store the tokens, refresh as needed.
public actor MvAuthClient {
    public let serverURL: URL
    public let clientInfo: ClientInfo
    public var requestTimeout: TimeInterval

    private let session: URLSession

    /// - Parameters:
    ///   - serverURL: e.g. `URL(string: "wss://api.mvchat.app/v0/ws")!`
    ///   - clientInfo: identification metadata for the handshake
    ///   - requestTimeout: per-message timeout. Default 30 s.
    ///   - urlSession: customize for testing or proxying. Default uses
    ///     a shared ephemeral session so credentials don't accidentally
    ///     end up in URLCache.
    public init(
        serverURL: URL,
        clientInfo: ClientInfo,
        requestTimeout: TimeInterval = 30,
        urlSession: URLSession? = nil
    ) {
        self.serverURL = serverURL
        self.clientInfo = clientInfo
        self.requestTimeout = requestTimeout
        if let urlSession {
            self.session = urlSession
        } else {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.waitsForConnectivity = false
            self.session = URLSession(configuration: cfg)
        }
    }

    // MARK: - Public API

    /// Authenticate a username + password and return the resulting tokens
    /// + profile. Throws `MvAuthError` on failure.
    public func login(
        username: String,
        password: String,
        sessionID: String? = nil
    ) async throws -> LoginResult {
        let session = WSSession(serverURL: serverURL, urlSession: self.session, timeout: requestTimeout)
        try await session.connect()
        defer { Task { await session.close() } }

        // 1. Handshake
        _ = try await session.send([
            "id": UUID().uuidString,
            "hi": clientInfo.handshakeDict(sessionID: sessionID)
        ])

        // 2. Login
        let secret = Data("\(username):\(password)".utf8).base64EncodedString()
        let response = try await session.send([
            "id": UUID().uuidString,
            "login": [
                "scheme": "basic",
                "secret": secret
            ]
        ])

        return try parseLoginResponse(response)
    }

    /// Search for users by handle, email, display name, or any name field.
    ///
    /// Opens a fresh WebSocket, authenticates the session via `scheme:token`
    /// using the provided access token, sends mvServer's `search` message,
    /// returns the matched users.
    ///
    /// The match query goes through mvServer's fuzzy `ILIKE` matching against
    /// `email`, `handle_lower`, `display_name`, `first_name`, `last_name`.
    /// Self is excluded server-side. Limit defaults to 10; mvServer caps at 50.
    public func searchUsers(
        query: String,
        accessToken: String,
        limit: Int = 10
    ) async throws -> [UserSummary] {
        let session = WSSession(serverURL: serverURL, urlSession: self.session, timeout: requestTimeout)
        try await session.connect()
        defer { Task { await session.close() } }

        // 1. handshake
        _ = try await session.send([
            "id": UUID().uuidString,
            "hi": clientInfo.handshakeDict(sessionID: nil)
        ])

        // 2. token-based session login
        let loginResp = try await session.send([
            "id": UUID().uuidString,
            "login": [
                "scheme": "token",
                "secret": accessToken
            ]
        ])
        guard let code = loginResp["code"] as? Int, code == 200 else {
            throw MvAuthError.serverError(
                code: (loginResp["code"] as? Int) ?? 0,
                text: loginResp["text"] as? String
            )
        }

        // 3. search
        let searchResp = try await session.send([
            "id": UUID().uuidString,
            "search": [
                "query": query,
                "limit": limit
            ]
        ])
        guard let scode = searchResp["code"] as? Int, scode == 200 else {
            throw MvAuthError.serverError(
                code: (searchResp["code"] as? Int) ?? 0,
                text: searchResp["text"] as? String
            )
        }
        guard let params = searchResp["params"] as? [String: Any],
              let usersRaw = params["users"] as? [[String: Any]]
        else {
            // No users field — treat as empty result (search returned nothing).
            return []
        }

        return usersRaw.compactMap { dict -> UserSummary? in
            guard let id = dict["id"] as? String ?? dict["user"] as? String else { return nil }
            return UserSummary(
                userID: id,
                handle: dict["handle"] as? String,
                displayName: dict["displayName"] as? String,
                firstName: dict["firstName"] as? String,
                lastName: dict["lastName"] as? String,
                email: dict["email"] as? String
            )
        }
    }

    /// Rotate an expiring access token. Returns a fresh `TokenSet`.
    /// Profile fields are *not* re-fetched; if you need them, call `login`
    /// again with the original credentials.
    public func refresh(
        refreshToken: String,
        sessionID: String? = nil
    ) async throws -> TokenSet {
        let session = WSSession(serverURL: serverURL, urlSession: self.session, timeout: requestTimeout)
        try await session.connect()
        defer { Task { await session.close() } }

        _ = try await session.send([
            "id": UUID().uuidString,
            "hi": clientInfo.handshakeDict(sessionID: sessionID)
        ])

        let response = try await session.send([
            "id": UUID().uuidString,
            "refresh": [
                "token": refreshToken
            ]
        ])

        guard let code = response["code"] as? Int else {
            throw MvAuthError.malformedResponse("missing code field")
        }
        if code != 200 {
            // mvServer surfaces token-expired explicitly via `text`.
            let text = response["text"] as? String
            if let text, text.lowercased().contains("expired") {
                throw MvAuthError.refreshTokenExpired
            }
            throw MvAuthError.serverError(code: code, text: text)
        }
        guard let params = response["params"] as? [String: Any] else {
            throw MvAuthError.malformedResponse("missing params")
        }
        return try parseTokens(from: params)
    }

    // MARK: - Response parsing

    private func parseLoginResponse(_ response: [String: Any]) throws -> LoginResult {
        guard let code = response["code"] as? Int else {
            throw MvAuthError.malformedResponse("missing code")
        }
        guard code == 200 else {
            throw MvAuthError.serverError(code: code, text: response["text"] as? String)
        }
        guard let params = response["params"] as? [String: Any] else {
            throw MvAuthError.malformedResponse("missing params on success")
        }
        guard let userID = params["user"] as? String else {
            throw MvAuthError.malformedResponse("missing user id")
        }

        let tokens = try parseTokens(from: params)
        let profile = UserProfile(
            userID: userID,
            handle: params["handle"] as? String,
            email: params["email"] as? String,
            displayName: params["displayName"] as? String,
            firstName: params["firstName"] as? String,
            lastName: params["lastName"] as? String,
            isAdmin: params["isAdmin"] as? Bool ?? false
        )
        return LoginResult(tokens: tokens, profile: profile)
    }

    private func parseTokens(from params: [String: Any]) throws -> TokenSet {
        guard let access = params["token"] as? String else {
            throw MvAuthError.malformedResponse("missing access token")
        }
        guard let refresh = params["refreshToken"] as? String else {
            throw MvAuthError.malformedResponse("missing refresh token")
        }
        // Expiries can come as ISO-8601 strings (mvServer's primary format) or
        // as fractional unix-seconds (less common). We accept either.
        let accessExpiry = parseExpiry(params["expires"]) ?? parseExpiry(params["accessTokenExpires"])
        let refreshExpiry = parseExpiry(params["refreshTokenExpires"])
        guard let accessExpiry, let refreshExpiry else {
            throw MvAuthError.malformedResponse("missing or unparseable expiry timestamps")
        }
        return TokenSet(
            accessToken: access,
            refreshToken: refresh,
            accessTokenExpiry: accessExpiry,
            refreshTokenExpiry: refreshExpiry
        )
    }

    private func parseExpiry(_ raw: Any?) -> Date? {
        if let s = raw as? String {
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let d = formatter.date(from: s) { return d }
            formatter.formatOptions = [.withInternetDateTime]
            if let d = formatter.date(from: s) { return d }
            return nil
        }
        if let n = raw as? Double { return Date(timeIntervalSince1970: n) }
        if let n = raw as? Int { return Date(timeIntervalSince1970: TimeInterval(n)) }
        return nil
    }
}
