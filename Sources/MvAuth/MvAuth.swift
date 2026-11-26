import Foundation

/// One-shot WebSocket client for mvServer's auth surface.
///
/// mvServer's auth surface is the `/v0/ws` WebSocket. Every call here opens a
/// fresh connection, runs a short exchange, and closes:
///
///   1. Connect (HTTP upgrade)
///   2. `hi` handshake — protocol version, device id, client metadata
///   3. The verb: `login`, `refresh`, or a token `login` followed by
///      `search` / `logout`
///   4. Close
///
/// The connection is *not* held open across calls.
///
/// Apps that also want the long-lived chat WS (Clingy) should not use this
/// client for that — they should keep their own WS open and use this only
/// for the initial credential exchange. For relay-only apps, that's fine:
/// you log in once, store the tokens, refresh as needed.
///
/// Most apps want `MvAuthSession` on top of this: it stores the tokens,
/// shares one refresh between callers and handles logout.
///
/// ## Refreshing
///
/// mvServer rotates the refresh token on every successful `refresh()` and
/// treats replay of an already-rotated token as theft (it revokes the whole
/// token family). Never run two refreshes with the same refresh token at the
/// same time: share one in-flight refresh between callers, and always store
/// the `TokenSet` it returns.
///
/// ## Errors
///
/// Use `MvAuthError.requiresReauth`, `.isAccessTokenExpired`,
/// `.isRateLimited` and `.isTransient` to decide what to do with a failure.
public actor MvAuthClient {
    public let serverURL: URL
    public let clientInfo: ClientInfo
    public var requestTimeout: TimeInterval

    private let makeTransport: @Sendable () -> WSTransport
    /// The URLSession this client created itself (and so must invalidate).
    private let ownedSession: URLSession?

    /// - Parameters:
    ///   - serverURL: e.g. `URL(string: "wss://api.mvchat.app/v0/ws")!`
    ///   - clientInfo: identification metadata for the handshake
    ///   - requestTimeout: per-message timeout. Default 30 s.
    ///   - urlSession: customize for testing or proxying. Default uses
    ///     a private ephemeral session so credentials don't accidentally
    ///     end up in URLCache.
    public init(
        serverURL: URL,
        clientInfo: ClientInfo,
        requestTimeout: TimeInterval = 30,
        urlSession: URLSession? = nil
    ) {
        let session: URLSession
        if let urlSession {
            session = urlSession
            self.ownedSession = nil
        } else {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.waitsForConnectivity = false
            session = URLSession(configuration: cfg)
            self.ownedSession = session
        }
        self.serverURL = serverURL
        self.clientInfo = clientInfo
        self.requestTimeout = requestTimeout
        self.makeTransport = { URLSessionWSTransport(session: session, url: serverURL) }
    }

    /// Internal: inject the socket, for tests.
    init(
        serverURL: URL,
        clientInfo: ClientInfo,
        requestTimeout: TimeInterval,
        transportFactory: @escaping @Sendable () -> WSTransport
    ) {
        self.serverURL = serverURL
        self.clientInfo = clientInfo
        self.requestTimeout = requestTimeout
        self.makeTransport = transportFactory
        self.ownedSession = nil
    }

    deinit {
        ownedSession?.finishTasksAndInvalidate()
    }

    // MARK: - Public API

    /// Authenticate a username (email or handle) + password and return the
    /// resulting tokens + profile.
    ///
    /// mvServer treats a password login as a fresh start for this device: it
    /// revokes every other refresh token for this user + device id (see
    /// `ClientInfo` "Device ID scoping").
    ///
    /// - Parameter sessionID: resumes a *detached* long-lived session. Only
    ///   meaningful for apps that hold a chat socket; one-shot callers
    ///   should leave it nil.
    public func login(
        username: String,
        password: String,
        sessionID: String? = nil
    ) async throws -> LoginResult {
        try await withSession { ws in
            try await self.handshake(ws, sessionID: sessionID)
            let secret = Data("\(username):\(password)".utf8).base64EncodedString()
            let reply = try await ws.send([
                "id": Self.newID(),
                "login": ["scheme": "basic", "secret": secret]
            ])
            return try Self.parseLoginReply(reply)
        }
    }

    /// Search for users by handle, display name, first name or last name.
    ///
    /// Signs the socket in with `accessToken` (a token login — mvServer
    /// records it as a sign-in on this device), then sends `search`. mvServer
    /// substring-matches `display_name`, `handle`, `first_name` and
    /// `last_name` (`store/users.go` `SearchUsers`) and leaves the caller out
    /// of the results. **Email is not searched** — it is only returned on
    /// each hit — so an email address finds nobody unless it also appears
    /// in a name. `%` and `_` in the query act as SQL wildcards.
    ///
    /// - Parameter limit: 1...50, default 10. mvServer silently replaces
    ///   anything above 50 with 20 and drops the caller *after* applying the
    ///   limit, so this asks for one extra and trims.
    /// - Returns: `[]` without touching the network for a blank query.
    /// - Throws: `MvAuthError` with `isAccessTokenExpired` when the access
    ///   token has expired — refresh and retry.
    public func searchUsers(
        query: String,
        accessToken: String,
        limit: Int = 10
    ) async throws -> [UserSummary] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        let wanted = min(max(limit, 1), 50)

        return try await withSession { ws in
            try await self.handshake(ws, sessionID: nil)
            try await self.tokenLogin(ws, accessToken: accessToken)

            let reply = try await ws.send([
                "id": Self.newID(),
                "search": ["query": trimmed, "limit": min(wanted + 1, 50)]
            ])
            try Self.requireSuccess(reply)
            guard let raw = reply.params["users"] else { return [] }
            guard let users = raw as? [[String: Any]] else {
                throw MvAuthError.malformedResponse("users is not a list")
            }
            return Array(users.compactMap(Self.parseUserSummary).prefix(wanted))
        }
    }

    /// Rotate an expiring access token. Returns a fresh `TokenSet`; the old
    /// refresh token is dead once this succeeds, so store the result.
    /// Use `refreshSession(refreshToken:)` to also get the profile fields
    /// the server sends back.
    public func refresh(
        refreshToken: String,
        sessionID: String? = nil
    ) async throws -> TokenSet {
        try Self.parseTokens(from: await refreshExchange(refreshToken: refreshToken, sessionID: sessionID))
    }

    /// `refresh`, plus the user id, handle, display name, admin flag and
    /// email-verified flag mvServer returns with the new pair.
    public func refreshSession(
        refreshToken: String,
        sessionID: String? = nil
    ) async throws -> RefreshResult {
        try Self.parseRefreshReply(await refreshExchange(refreshToken: refreshToken, sessionID: sessionID))
    }

    /// The `refresh` exchange; returns the success params.
    private func refreshExchange(refreshToken: String, sessionID: String?) async throws -> [String: Any] {
        try await withSession { ws in
            try await self.handshake(ws, sessionID: sessionID)
            let reply = try await ws.send([
                "id": Self.newID(),
                "refresh": ["token": refreshToken]
            ])
            guard let code = reply.code else {
                throw MvAuthError.malformedResponse("missing code field")
            }
            guard code == 200 else { throw Self.refreshError(code: code, reply: reply) }
            return reply.params
        }
    }

    /// Sign out on mvServer.
    ///
    /// - `allDevices: false` revokes this device's refresh tokens and
    ///   deletes this device's push registration. mvServer finds "this
    ///   device" by device id, so the client needs one; without it nothing
    ///   would be revoked, and this throws before connecting.
    /// - `allDevices: true` revokes every refresh token the user has, on
    ///   every device and in every app (Clingy included), deletes all of the
    ///   user's push registrations, and blocks `accessToken` immediately.
    ///
    /// Needs a valid access token (mvServer only accepts `logout` on a
    /// signed-in socket). If it has expired, refresh first — the error has
    /// `isAccessTokenExpired`. Forget the stored tokens locally either way.
    public func logout(accessToken: String, allDevices: Bool = false) async throws {
        if !allDevices && clientInfo.effectiveDeviceID == nil {
            throw MvAuthError.underlying(
                "logout(allDevices: false) needs a device id: mvServer revokes by device, so nothing would be revoked"
            )
        }
        try await withSession { ws in
            try await self.handshake(ws, sessionID: nil)
            try await self.tokenLogin(ws, accessToken: accessToken)
            var body: [String: Any] = [:]
            if allDevices { body["all"] = true }
            let reply = try await ws.send(["id": Self.newID(), "logout": body])
            try Self.requireSuccess(reply)
        }
    }

    // MARK: - Exchange helpers

    private func withSession<T>(_ body: (WSSession) async throws -> T) async throws -> T {
        let ws = WSSession(transport: makeTransport(), timeout: requestTimeout)
        ws.start()
        defer { ws.close() }
        return try await body(ws)
    }

    private func handshake(_ ws: WSSession, sessionID: String?) async throws {
        let reply = try await ws.send([
            "id": Self.newID(),
            "hi": clientInfo.handshakeDict(sessionID: sessionID)
        ])
        guard reply.code == 200 else {
            throw MvAuthError.handshakeFailed(reason: reply.text ?? "code \(reply.code.map(String.init) ?? "missing")")
        }
    }

    private func tokenLogin(_ ws: WSSession, accessToken: String) async throws {
        let reply = try await ws.send([
            "id": Self.newID(),
            "login": ["scheme": "token", "secret": accessToken]
        ])
        try Self.requireSuccess(reply)
    }

    private static func newID() -> String { UUID().uuidString }

    // MARK: - Response parsing

    static func requireSuccess(_ reply: CtrlReply) throws {
        guard let code = reply.code else { throw MvAuthError.malformedResponse("missing code") }
        guard code == 200 else { throw MvAuthError.serverError(code: code, text: reply.text) }
    }

    /// Map a failed refresh. mvServer puts a machine reason in
    /// `params.error` (`wire.CtrlErrorWithReason`); only `token_expired`
    /// has its own case — every other 401 stays `.serverError(401, …)` so
    /// existing handling keeps working, and `requiresReauth` covers them all.
    static func refreshError(code: Int, reply: CtrlReply) -> MvAuthError {
        let reason = reply.params["error"] as? String
        if reason == "token_expired" { return .refreshTokenExpired }
        if reason == nil, code == 401, let text = reply.text, text.lowercased().contains("expired") {
            return .refreshTokenExpired
        }
        return .serverError(code: code, text: reply.text)
    }

    static func parseLoginReply(_ reply: CtrlReply) throws -> LoginResult {
        try requireSuccess(reply)
        let params = reply.params
        guard let userID = params["user"] as? String, !userID.isEmpty else {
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

    static func parseRefreshReply(_ params: [String: Any]) throws -> RefreshResult {
        let tokens = try parseTokens(from: params)
        guard let userID = params["user"] as? String, !userID.isEmpty else {
            throw MvAuthError.malformedResponse("missing user id")
        }
        return RefreshResult(
            tokens: tokens,
            userID: userID,
            handle: nonEmpty(params["handle"]),
            displayName: nonEmpty(params["displayName"]),
            isAdmin: strictBool(params["isAdmin"]) ?? false,
            emailVerified: strictBool(params["emailVerified"])
        )
    }

    private static func nonEmpty(_ raw: Any?) -> String? {
        guard let s = raw as? String, !s.isEmpty else { return nil }
        return s
    }

    /// JSON booleans only: `as? Bool` would also accept the numbers 0 and 1.
    private static func strictBool(_ raw: Any?) -> Bool? {
        guard let n = raw as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return nil }
        return n.boolValue
    }

    static func parseTokens(from params: [String: Any]) throws -> TokenSet {
        guard let access = params["token"] as? String, !access.isEmpty else {
            throw MvAuthError.malformedResponse("missing access token")
        }
        guard let refresh = params["refreshToken"] as? String, !refresh.isEmpty else {
            throw MvAuthError.malformedResponse("missing refresh token")
        }
        let accessExpiry = ExpiryParser.parse(params["expires"]) ?? ExpiryParser.parse(params["accessTokenExpires"])
        let refreshExpiry = ExpiryParser.parse(params["refreshTokenExpires"])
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

    /// One search hit. mvServer keys users by `id` (`buildUserInfoMap`).
    static func parseUserSummary(_ dict: [String: Any]) -> UserSummary? {
        guard let id = (dict["id"] as? String) ?? (dict["user"] as? String), !id.isEmpty else { return nil }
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
