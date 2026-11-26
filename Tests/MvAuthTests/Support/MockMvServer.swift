import Foundation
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
final class MockMvServer: @unchecked Sendable {
    struct Account {
        var password: String
        var userID: String
        var handle: String? = nil
        var email: String? = nil
        var displayName: String? = nil
        var firstName: String? = nil
        var lastName: String? = nil
        var isAdmin: Bool = false
    }

    enum RefreshOutcome {
        case success(userID: String)
        /// `wire.CtrlErrorWithReason` — 401 with `params.error`.
        case rejected(text: String, reason: String)
        case rateLimited
        case serverFault
    }

    private final class Connection {
        var deviceID: String?
        var userID: String?
    }

    private let lock = NSLock()
    /// Serialises message handling, like one database would.
    private let handlerLock = NSLock()
    private var connections: [ObjectIdentifier: Connection] = [:]
    private var _transports: [FakeTransport] = []

    // Configuration (set before use).
    var accounts: [String: Account] = [:]          // identifier (email or handle) → account
    var accessTokens: [String: String] = [:]       // valid access token → userID
    var expiredAccessTokens: Set<String> = []
    var refreshOutcomes: [String: RefreshOutcome] = [:]
    var directory: [[String: Any]] = []            // rows search draws from, in SQL order
    var hiRejected = false
    var loginRateLimited = false
    /// Verbs the server receives but never answers.
    var silentVerbs: Set<String> = []
    /// Lets a test corrupt a successful login/refresh reply.
    var mutateSuccessParams: ((inout [String: Any]) -> Void)?
    /// Real rotation: a successful refresh issues a new refresh token and
    /// revokes the spent one (`token_revoked`); issued access tokens become
    /// valid; logout revokes the user's refresh tokens.
    var rotatesRefreshTokens = false
    /// Per-verb delay before the server handles a message, so calls overlap.
    var replyDelays: [String: TimeInterval] = [:]
    private var refreshOwners: [String: String] = [:]   // issued refresh token → userID
    private(set) var logoutCount = 0

    /// Make `token` a valid refresh token for `userID` (rotation mode).
    func issueRefreshToken(_ token: String, userID: String) {
        handlerLock.lock(); defer { handlerLock.unlock() }
        refreshOutcomes[token] = .success(userID: userID)
        refreshOwners[token] = userID
    }

    var refreshCount: Int { received.filter { $0.verb == "refresh" }.count }

    let accessExpiry = GoTime.sample(86_400)       // 24h, prod's expire_in
    let refreshExpiry = GoTime.sample(2_592_000)   // 30d

    // MARK: Observation

    var transports: [FakeTransport] { lock.lock(); defer { lock.unlock() }; return _transports }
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
        lock.lock()
        connections[ObjectIdentifier(transport)] = Connection()
        _transports.append(transport)
        lock.unlock()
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

    // MARK: Handlers

    private func connection(for socket: FakeTransport) -> Connection {
        lock.lock(); defer { lock.unlock() }
        return connections[ObjectIdentifier(socket)]!
    }

    private func handle(_ message: [String: Any], on socket: FakeTransport) {
        handlerLock.lock()
        let delay = replyDelays[Self.verb(of: message)] ?? 0
        handlerLock.unlock()
        guard delay > 0 else { return process(message, on: socket) }
        let boxed = UncheckedBox(message)
        DispatchQueue.global().asyncAfter(deadline: .now() + delay) { [self] in
            process(boxed.value, on: socket)
        }
    }

    private func process(_ message: [String: Any], on socket: FakeTransport) {
        handlerLock.lock(); defer { handlerLock.unlock() }
        guard let id = message["id"] as? String else { return }
        let verb = Self.verb(of: message)
        if silentVerbs.contains(verb) { return }
        let conn = connection(for: socket)

        switch verb {
        case "hi":
            guard !hiRejected, let hi = message["hi"] as? [String: Any] else {
                socket.reply(to: id, code: 400, text: "missing hi payload"); return
            }
            conn.deviceID = hi["dev"] as? String
            socket.reply(to: id, code: 200, params: ["ver": "4.10.145", "build": "261124.90413", "commit": "b85efd2", "sid": UUID().uuidString])

        case "login":
            let login = message["login"] as? [String: Any] ?? [:]
            switch login["scheme"] as? String {
            case "basic": basicLogin(id, secret: login["secret"] as? String ?? "", conn: conn, socket: socket)
            case "token": tokenLogin(id, token: login["secret"] as? String ?? "", conn: conn, socket: socket)
            default: socket.reply(to: id, code: 400, text: "unknown auth scheme")
            }

        case "refresh":
            let token = (message["refresh"] as? [String: Any])?["token"] as? String ?? ""
            guard !token.isEmpty else { socket.reply(to: id, code: 400, text: "missing refresh token"); return }
            switch refreshOutcomes[token] ?? .rejected(text: "invalid refresh token", reason: "token_invalid") {
            case .success(let userID):
                var params = tokenParams(userID: userID, includeRefresh: true)
                // finishRefreshSuccess: profile fields, never email or names.
                if let account = accounts.values.first(where: { $0.userID == userID }) {
                    params["handle"] = account.handle
                    params["displayName"] = account.displayName
                    params["isAdmin"] = account.isAdmin
                }
                params["emailVerified"] = true
                params["settings"] = ["appearOffline": false, "showTyping": true]
                if rotatesRefreshTokens {
                    refreshOutcomes[token] = .rejected(text: "refresh token revoked", reason: "token_revoked")
                }
                mutateSuccessParams?(&params)
                socket.reply(to: id, code: 200, params: params.compactMapValues { $0 })
            case .rejected(let text, let reason):
                socket.reply(to: id, code: 401, text: text, params: ["error": reason])
            case .rateLimited:
                socket.reply(to: id, code: 429, text: "too many refresh attempts")
            case .serverFault:
                socket.reply(to: id, code: 500, text: "database error")
            }

        case "search":
            guard let viewer = conn.userID else { socket.reply(to: id, code: 401, text: "authentication required"); return }
            let search = message["search"] as? [String: Any] ?? [:]
            guard let query = search["query"] as? String, !query.isEmpty else {
                socket.reply(to: id, code: 400, text: "missing search query"); return
            }
            var limit = search["limit"] as? Int ?? 0
            if limit <= 0 || limit > 50 { limit = 20 }
            let hits = directory.prefix(limit).filter { ($0["id"] as? String) != viewer }
            socket.reply(to: id, code: 200, params: ["users": Array(hits)])

        case "logout":
            guard conn.userID != nil else { socket.reply(to: id, code: 401, text: "authentication required"); return }
            let all = (message["logout"] as? [String: Any])?["all"] as? Bool ?? false
            logoutCount += 1
            if rotatesRefreshTokens {
                for (token, owner) in refreshOwners where owner == conn.userID {
                    refreshOutcomes[token] = .rejected(text: "refresh token revoked", reason: "token_revoked")
                }
            }
            socket.reply(to: id, code: 200, params: all ? ["loggedOut": true, "all": true, "sessions": 3] : ["loggedOut": true])

        default:
            socket.reply(to: id, code: 400, text: "unknown message")
        }
    }

    private func basicLogin(_ id: String, secret: String, conn: Connection, socket: FakeTransport) {
        guard let data = Data(base64Encoded: secret), let decoded = String(data: data, encoding: .utf8) else {
            socket.reply(to: id, code: 400, text: "invalid secret encoding"); return
        }
        guard let colon = decoded.firstIndex(of: ":") else {
            socket.reply(to: id, code: 400, text: "invalid secret format"); return
        }
        let identifier = String(decoded[..<colon])
        let password = String(decoded[decoded.index(after: colon)...])
        if loginRateLimited { socket.reply(to: id, code: 429, text: "too many login attempts"); return }
        guard let account = accounts[identifier], account.password == password else {
            socket.reply(to: id, code: 401, text: "invalid credentials"); return
        }
        conn.userID = account.userID
        var params = tokenParams(userID: account.userID, includeRefresh: true)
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
        mutateSuccessParams?(&params)
        socket.reply(to: id, code: 200, params: params.compactMapValues { $0 })
    }

    private func tokenLogin(_ id: String, token: String, conn: Connection, socket: FakeTransport) {
        if expiredAccessTokens.contains(token) { socket.reply(to: id, code: 401, text: "token expired"); return }
        guard let userID = accessTokens[token] else { socket.reply(to: id, code: 401, text: "invalid token"); return }
        conn.userID = userID
        // Kept the existing refresh row: access-only params.
        socket.reply(to: id, code: 200, params: tokenParams(userID: userID, includeRefresh: false))
    }

    private func tokenParams(userID: String, includeRefresh: Bool) -> [String: Any] {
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
            if rotatesRefreshTokens {
                refreshOutcomes[refresh] = .success(userID: userID)
                refreshOwners[refresh] = userID
            }
        }
        if rotatesRefreshTokens, let access = params["token"] as? String { accessTokens[access] = userID }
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

private struct UncheckedBox<T>: @unchecked Sendable {
    let value: T
    init(_ value: T) { self.value = value }
}
