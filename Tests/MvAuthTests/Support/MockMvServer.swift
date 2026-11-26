import Foundation
import Synchronization
@testable import MvAuth

/// An in-process stand-in for mvServer's `/v0/ws` auth verbs.
///
/// Codes, texts, reason codes and param keys are copied from the real
/// handlers (mvServer `handlers/session.go`, `login.go`, `login_token.go`,
/// `refresh.go`, `search.go`, `logout.go`, `realtime/session.go`), including
/// their quirks:
/// - basic secrets split on the FIRST colon (`decodeCredentials`, SplitN 2),
/// - token login returns access-only params when it keeps the refresh row,
/// - search maps limit <= 0 or > 50 to 20, applies it in SQL, then drops self,
/// - verbs other than `hi`/`login`/`refresh` need a signed-in socket
///   (401 "authentication required").
final class MockMvServer: Sendable {
    struct Account: Sendable {
        var password: String
        var userID: String
        var handle: String? = nil
        var email: String? = nil
        var displayName: String? = nil
        var firstName: String? = nil
        var lastName: String? = nil
        var isAdmin: Bool = false
    }

    enum RefreshOutcome: Sendable {
        case success(userID: String)
        /// `wire.CtrlErrorWithReason` — 401 with `params.error`.
        case rejected(text: String, reason: String)
        case rateLimited
        case serverFault
    }

    private struct Connection {
        var deviceID: String?
        var userID: String?
    }

    /// Everything the server knows. One lock, held for the whole of each
    /// message, serialises handling like one database would.
    private struct State {
        var connections: [ObjectIdentifier: Connection] = [:]
        var transports: [FakeTransport] = []
        var accounts: [String: Account] = [:]
        var accessTokens: [String: String] = [:]
        var expiredAccessTokens: Set<String> = []
        var refreshOutcomes: [String: RefreshOutcome] = [:]
        var directoryJSON = Data("[]".utf8)
        var hiRejected = false
        var loginRateLimited = false
        var silentVerbs: Set<String> = []
        var mutateSuccessParams: (@Sendable (inout [String: Any]) -> Void)?
        var rotatesRefreshTokens = false
        var replyDelays: [String: TimeInterval] = [:]
        var refreshOwners: [String: String] = [:]   // issued refresh token → userID
        var logoutCount = 0
    }

    private let state = Mutex(State())

    // Configuration (set before use).
    /// identifier (email or handle) → account
    var accounts: [String: Account] {
        get { state.withLock { $0.accounts } }
        set { state.withLock { $0.accounts = newValue } }
    }
    /// valid access token → userID
    var accessTokens: [String: String] {
        get { state.withLock { $0.accessTokens } }
        set { state.withLock { $0.accessTokens = newValue } }
    }
    var expiredAccessTokens: Set<String> {
        get { state.withLock { $0.expiredAccessTokens } }
        set { state.withLock { $0.expiredAccessTokens = newValue } }
    }
    var refreshOutcomes: [String: RefreshOutcome] {
        get { state.withLock { $0.refreshOutcomes } }
        set { state.withLock { $0.refreshOutcomes = newValue } }
    }
    /// Rows search draws from, in SQL order (kept as JSON so the state stays Sendable).
    var directory: [[String: Any]] {
        get { Self.rows(state.withLock { $0.directoryJSON }) }
        set {
            let json = try! JSONSerialization.data(withJSONObject: newValue)
            state.withLock { $0.directoryJSON = json }
        }
    }
    var hiRejected: Bool {
        get { state.withLock { $0.hiRejected } }
        set { state.withLock { $0.hiRejected = newValue } }
    }
    var loginRateLimited: Bool {
        get { state.withLock { $0.loginRateLimited } }
        set { state.withLock { $0.loginRateLimited = newValue } }
    }
    /// Verbs the server receives but never answers.
    var silentVerbs: Set<String> {
        get { state.withLock { $0.silentVerbs } }
        set { state.withLock { $0.silentVerbs = newValue } }
    }
    /// Lets a test corrupt a successful login/refresh reply.
    var mutateSuccessParams: (@Sendable (inout [String: Any]) -> Void)? {
        get { state.withLock { $0.mutateSuccessParams } }
        set { state.withLock { $0.mutateSuccessParams = newValue } }
    }
    /// Real rotation: a successful refresh issues a new refresh token and
    /// revokes the spent one (`token_revoked`); issued access tokens become
    /// valid; logout revokes the user's refresh tokens.
    var rotatesRefreshTokens: Bool {
        get { state.withLock { $0.rotatesRefreshTokens } }
        set { state.withLock { $0.rotatesRefreshTokens = newValue } }
    }
    /// Per-verb delay before the server handles a message, so calls overlap.
    var replyDelays: [String: TimeInterval] {
        get { state.withLock { $0.replyDelays } }
        set { state.withLock { $0.replyDelays = newValue } }
    }
    var logoutCount: Int { state.withLock { $0.logoutCount } }

    /// Make `token` a valid refresh token for `userID` (rotation mode).
    func issueRefreshToken(_ token: String, userID: String) {
        state.withLock { state in
            state.refreshOutcomes[token] = .success(userID: userID)
            state.refreshOwners[token] = userID
        }
    }

    var refreshCount: Int { received.filter { $0.verb == "refresh" }.count }

    let accessExpiry = GoTime.sample(86_400)       // 24h, prod's expire_in
    let refreshExpiry = GoTime.sample(2_592_000)   // 30d

    // MARK: Observation

    var transports: [FakeTransport] { state.withLock { $0.transports } }
    /// Every message from every connection, in order, tagged by connection index.
    var received: [(conn: Int, verb: String, message: [String: Any])] {
        transports.enumerated().flatMap { index, t in
            t.sent.map { (index, Self.verb(of: $0), $0) }
        }
    }

    // MARK: Wiring

    func makeTransport() -> WSTransport {
        let transport = FakeTransport { [weak self] message, socket in
            self?.handle(message, on: socket)
        }
        state.withLock { state in
            state.connections[ObjectIdentifier(transport)] = Connection()
            state.transports.append(transport)
        }
        return transport
    }

    func client(clientInfo: ClientInfo = .test(), timeout: TimeInterval = 2) -> MvAuthClient {
        MvAuthClient(
            serverURL: URL(string: "wss://mock.invalid/v0/ws")!,
            clientInfo: clientInfo,
            requestTimeout: timeout,
            transportFactory: { [self] in self.makeTransport() }
        )
    }

    static func verb(of message: [String: Any]) -> String {
        message.keys.first(where: { $0 != "id" }) ?? ""
    }

    private static func rows(_ json: Data) -> [[String: Any]] {
        (try? JSONSerialization.jsonObject(with: json)) as? [[String: Any]] ?? []
    }

    // MARK: Handlers

    private func handle(_ message: [String: Any], on socket: FakeTransport) {
        let delay = state.withLock { $0.replyDelays[Self.verb(of: message)] ?? 0 }
        guard delay > 0 else { return process(message, on: socket) }
        // The message travels as its JSON, which is Sendable.
        let json = try! JSONSerialization.data(withJSONObject: message)
        Task { [self] in
            try? await Task.sleep(for: .seconds(delay))
            let message = (try? JSONSerialization.jsonObject(with: json)) as? [String: Any] ?? [:]
            process(message, on: socket)
        }
    }

    private func process(_ message: [String: Any], on socket: FakeTransport) {
        state.withLock { state in
            self.process(message, on: socket, state: &state)
        }
    }

    private func process(_ message: [String: Any], on socket: FakeTransport, state s: inout State) {
        guard let id = message["id"] as? String else { return }
        let verb = Self.verb(of: message)
        if s.silentVerbs.contains(verb) { return }
        let key = ObjectIdentifier(socket)
        guard s.connections[key] != nil else { return }

        switch verb {
        case "hi":
            guard !s.hiRejected, let hi = message["hi"] as? [String: Any] else {
                socket.reply(to: id, code: 400, text: "missing hi payload"); return
            }
            s.connections[key]?.deviceID = hi["dev"] as? String
            socket.reply(to: id, code: 200, params: ["ver": "4.10.145", "build": "261124.90413", "commit": "b85efd2", "sid": UUID().uuidString])

        case "login":
            let login = message["login"] as? [String: Any] ?? [:]
            switch login["scheme"] as? String {
            case "basic": basicLogin(id, secret: login["secret"] as? String ?? "", conn: key, socket: socket, state: &s)
            case "token": tokenLogin(id, token: login["secret"] as? String ?? "", conn: key, socket: socket, state: &s)
            default: socket.reply(to: id, code: 400, text: "unknown auth scheme")
            }

        case "refresh":
            let token = (message["refresh"] as? [String: Any])?["token"] as? String ?? ""
            guard !token.isEmpty else { socket.reply(to: id, code: 400, text: "missing refresh token"); return }
            switch s.refreshOutcomes[token] ?? .rejected(text: "invalid refresh token", reason: "token_invalid") {
            case .success(let userID):
                var params = tokenParams(userID: userID, includeRefresh: true, state: &s)
                // finishRefreshSuccess: profile fields, never email or names.
                if let account = s.accounts.values.first(where: { $0.userID == userID }) {
                    params["handle"] = account.handle
                    params["displayName"] = account.displayName
                    params["isAdmin"] = account.isAdmin
                }
                params["emailVerified"] = true
                params["settings"] = ["appearOffline": false, "showTyping": true]
                if s.rotatesRefreshTokens {
                    s.refreshOutcomes[token] = .rejected(text: "refresh token revoked", reason: "token_revoked")
                }
                s.mutateSuccessParams?(&params)
                socket.reply(to: id, code: 200, params: params.compactMapValues { $0 })
            case .rejected(let text, let reason):
                socket.reply(to: id, code: 401, text: text, params: ["error": reason])
            case .rateLimited:
                socket.reply(to: id, code: 429, text: "too many refresh attempts")
            case .serverFault:
                socket.reply(to: id, code: 500, text: "database error")
            }

        case "search":
            guard let viewer = s.connections[key]?.userID else { socket.reply(to: id, code: 401, text: "authentication required"); return }
            let search = message["search"] as? [String: Any] ?? [:]
            guard let query = search["query"] as? String, !query.isEmpty else {
                socket.reply(to: id, code: 400, text: "missing search query"); return
            }
            var limit = search["limit"] as? Int ?? 0
            if limit <= 0 || limit > 50 { limit = 20 }
            let hits = Self.rows(s.directoryJSON).prefix(limit).filter { ($0["id"] as? String) != viewer }
            socket.reply(to: id, code: 200, params: ["users": Array(hits)])

        case "logout":
            guard let viewer = s.connections[key]?.userID else { socket.reply(to: id, code: 401, text: "authentication required"); return }
            let all = (message["logout"] as? [String: Any])?["all"] as? Bool ?? false
            s.logoutCount += 1
            if s.rotatesRefreshTokens {
                for (token, owner) in s.refreshOwners where owner == viewer {
                    s.refreshOutcomes[token] = .rejected(text: "refresh token revoked", reason: "token_revoked")
                }
            }
            socket.reply(to: id, code: 200, params: all ? ["loggedOut": true, "all": true, "sessions": 3] : ["loggedOut": true])

        default:
            socket.reply(to: id, code: 400, text: "unknown message")
        }
    }

    private func basicLogin(_ id: String, secret: String, conn: ObjectIdentifier, socket: FakeTransport, state s: inout State) {
        guard let data = Data(base64Encoded: secret), let decoded = String(data: data, encoding: .utf8) else {
            socket.reply(to: id, code: 400, text: "invalid secret encoding"); return
        }
        guard let colon = decoded.firstIndex(of: ":") else {
            socket.reply(to: id, code: 400, text: "invalid secret format"); return
        }
        let identifier = String(decoded[..<colon])
        let password = String(decoded[decoded.index(after: colon)...])
        if s.loginRateLimited { socket.reply(to: id, code: 429, text: "too many login attempts"); return }
        guard let account = s.accounts[identifier], account.password == password else {
            socket.reply(to: id, code: 401, text: "invalid credentials"); return
        }
        s.connections[conn]?.userID = account.userID
        var params = tokenParams(userID: account.userID, includeRefresh: true, state: &s)
        params["emailVerified"] = true
        params["isAdmin"] = account.isAdmin
        params["desc"] = ["public": NSNull()]
        params["handle"] = account.handle
        params["email"] = account.email
        params["displayName"] = account.displayName
        params["firstName"] = account.firstName
        params["lastName"] = account.lastName
        params["settings"] = ["appearOffline": false, "showTyping": true, "showReadReceipts": true,
                              "pushEnabled": true, "notificationSound": "default", "notificationMode": "content"]
        params["totalUnread"] = 4
        s.mutateSuccessParams?(&params)
        socket.reply(to: id, code: 200, params: params.compactMapValues { $0 })
    }

    private func tokenLogin(_ id: String, token: String, conn: ObjectIdentifier, socket: FakeTransport, state s: inout State) {
        if s.expiredAccessTokens.contains(token) { socket.reply(to: id, code: 401, text: "token expired"); return }
        guard let userID = s.accessTokens[token] else { socket.reply(to: id, code: 401, text: "invalid token"); return }
        s.connections[conn]?.userID = userID
        // Kept the existing refresh row: access-only params.
        socket.reply(to: id, code: 200, params: tokenParams(userID: userID, includeRefresh: false, state: &s))
    }

    private func tokenParams(userID: String, includeRefresh: Bool, state s: inout State) -> [String: Any] {
        var params: [String: Any] = [
            "user": userID,
            "token": "access-" + UUID().uuidString,
            "expires": GoTime.format(accessExpiry),
            "jti": UUID().uuidString
        ]
        if includeRefresh {
            let refresh = "refresh-" + UUID().uuidString
            params["refreshToken"] = refresh
            params["refreshTokenExpires"] = GoTime.format(refreshExpiry)
            if s.rotatesRefreshTokens {
                s.refreshOutcomes[refresh] = .success(userID: userID)
                s.refreshOwners[refresh] = userID
            }
        }
        if s.rotatesRefreshTokens, let access = params["token"] as? String { s.accessTokens[access] = userID }
        return params
    }
}

extension ClientInfo {
    static func test(deviceID: String? = "VENDOR-1111", app: String? = "dev.scalecode.TestLab") -> ClientInfo {
        ClientInfo(
            userAgent: "TestLab/1.0 ios",
            appBuild: "1",
            language: "en",
            platform: "ios",
            timeZone: "America/Chicago",
            deviceID: deviceID,
            appIdentifier: app
        )
    }
}
