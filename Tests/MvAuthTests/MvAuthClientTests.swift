import XCTest
@testable import MvAuth

/// End-to-end flows through `MvAuthClient` against `MockMvServer`.
final class MvAuthClientTests: XCTestCase {

    private var server: MockMvServer!

    override func setUp() {
        super.setUp()
        server = MockMvServer()
        server.accounts["alex@example.com"] = .init(
            password: "p:ss:word", userID: "U-ALEX", handle: "alextest",
            email: "alex@example.com", displayName: "Alex", firstName: "Alex", lastName: "T", isAdmin: false
        )
        server.accounts["alextest"] = server.accounts["alex@example.com"]
        server.accessTokens["access-good"] = "U-ALEX"
        server.expiredAccessTokens = ["access-expired"]
    }

    private func expectError(
        file: StaticString = #filePath, line: UInt = #line,
        _ body: () async throws -> Void
    ) async -> MvAuthError? {
        do {
            try await body()
            XCTFail("expected an MvAuthError", file: file, line: line)
            return nil
        } catch let error as MvAuthError {
            return error
        } catch {
            XCTFail("expected an MvAuthError, got \(error)", file: file, line: line)
            return nil
        }
    }

    private func verbs(conn: Int = 0) -> [String] {
        server.received.filter { $0.conn == conn }.map(\.verb)
    }

    // MARK: login — happy path

    func testLoginReturnsTokensAndProfile() async throws {
        let result = try await server.client().login(username: "alex@example.com", password: "p:ss:word")

        XCTAssertEqual(result.profile, UserProfile(
            userID: "U-ALEX", handle: "alextest", email: "alex@example.com",
            displayName: "Alex", firstName: "Alex", lastName: "T", isAdmin: false
        ))
        XCTAssertTrue(result.tokens.accessToken.hasPrefix("access-"))
        XCTAssertTrue(result.tokens.refreshToken.hasPrefix("refresh-"))
        // Go encodes nine fractional digits; precision must survive.
        XCTAssertEqual(result.tokens.accessTokenExpiry.timeIntervalSince1970,
                       server.accessExpiry.timeIntervalSince1970, accuracy: 1e-6)
        XCTAssertEqual(result.tokens.refreshTokenExpiry.timeIntervalSince1970,
                       server.refreshExpiry.timeIntervalSince1970, accuracy: 1e-6)
        XCTAssertFalse(result.tokens.shouldRefreshAccessToken)

        XCTAssertEqual(verbs(), ["hi", "login"])
        XCTAssertEqual(server.transports.count, 1)
        XCTAssertTrue(server.transports[0].isCancelled, "socket is closed after the call")
    }

    func testLoginSendsBasicSecretTheServerSplitsOnFirstColon() async throws {
        _ = try await server.client().login(username: "alextest", password: "p:ss:word")
        let login = server.received[1].message["login"] as! [String: Any]
        XCTAssertEqual(login["scheme"] as? String, "basic")
        let decoded = String(data: Data(base64Encoded: login["secret"] as! String)!, encoding: .utf8)
        XCTAssertEqual(decoded, "alextest:p:ss:word")
    }

    func testHandshakeSendsAppScopedDeviceID() async throws {
        _ = try await server.client().login(username: "alextest", password: "p:ss:word")
        let hi = server.received[0].message["hi"] as! [String: Any]
        XCTAssertEqual(hi["dev"] as? String, "VENDOR-1111:dev.scalecode.TestLab")
        XCTAssertEqual(hi["ua"] as? String, "TestLab/1.0 ios")
        XCTAssertEqual(hi["tz"] as? String, "America/Chicago")
        XCTAssertNil(hi["sid"])
    }

    // MARK: login — failures

    func testWrongPasswordIsFinalNotTransient() async {
        let error = await expectError {
            _ = try await self.server.client().login(username: "alextest", password: "nope")
        }
        XCTAssertEqual(error, .serverError(code: 401, text: "invalid credentials"))
        XCTAssertEqual(error?.requiresReauth, true)
        XCTAssertEqual(error?.isTransient, false)
    }

    func testUnknownUserLooksExactlyLikeWrongPassword() async {
        let error = await expectError {
            _ = try await self.server.client().login(username: "nobody", password: "x")
        }
        XCTAssertEqual(error, .serverError(code: 401, text: "invalid credentials"))
    }

    func testLoginRateLimitIsRetryableNotReauth() async {
        server.loginRateLimited = true
        let error = await expectError {
            _ = try await self.server.client().login(username: "alextest", password: "p:ss:word")
        }
        XCTAssertEqual(error, .serverError(code: 429, text: "too many login attempts"))
        XCTAssertEqual(error?.isRateLimited, true)
        XCTAssertEqual(error?.isTransient, true)
        XCTAssertEqual(error?.requiresReauth, false)
    }

    func testRejectedHandshakeStopsBeforeCredentialsAreSent() async {
        server.hiRejected = true
        let error = await expectError {
            _ = try await self.server.client().login(username: "alextest", password: "p:ss:word")
        }
        XCTAssertEqual(error, .handshakeFailed(reason: "missing hi payload"))
        XCTAssertEqual(verbs(), ["hi"], "credentials must not be sent after a failed handshake")
    }

    func testLoginReplyMissingRefreshTokenIsMalformed() async {
        server.mutateSuccessParams = { $0.removeValue(forKey: "refreshToken") }
        let error = await expectError {
            _ = try await self.server.client().login(username: "alextest", password: "p:ss:word")
        }
        XCTAssertEqual(error, .malformedResponse("missing refresh token"))
    }

    func testLoginReplyWithUnparseableExpiryIsMalformed() async {
        server.mutateSuccessParams = { $0["expires"] = "tomorrow-ish" }
        let error = await expectError {
            _ = try await self.server.client().login(username: "alextest", password: "p:ss:word")
        }
        XCTAssertEqual(error, .malformedResponse("missing or unparseable expiry timestamps"))
    }

    func testLoginReplyWithWrongTypesIsMalformed() async {
        server.mutateSuccessParams = { $0["user"] = 12345 }
        let error = await expectError {
            _ = try await self.server.client().login(username: "alextest", password: "p:ss:word")
        }
        XCTAssertEqual(error, .malformedResponse("missing user id"))
    }

    /// End-to-end regression for the hang: a server that never answers must
    /// produce `.timeout`, on time, and close the socket.
    func testLoginAgainstSilentServerTimesOut() async {
        server.silentVerbs = ["login"]
        let clock = ContinuousClock()
        let start = clock.now
        let error = await expectError {
            _ = try await self.server.client(timeout: 0.3).login(username: "alextest", password: "p:ss:word")
        }
        XCTAssertEqual(error, .timeout)
        XCTAssertLessThan(clock.now - start, .seconds(3))
        XCTAssertTrue(server.transports[0].isCancelled)
    }

    // MARK: refresh

    func testRefreshReturnsRotatedPair() async throws {
        server.refreshOutcomes["refresh-1"] = .success(userID: "U-ALEX")
        let tokens = try await server.client().refresh(refreshToken: "refresh-1")
        XCTAssertTrue(tokens.accessToken.hasPrefix("access-"))
        XCTAssertNotEqual(tokens.refreshToken, "refresh-1")
        XCTAssertEqual(tokens.accessTokenExpiry.timeIntervalSince1970, server.accessExpiry.timeIntervalSince1970, accuracy: 1e-6)
        XCTAssertEqual(verbs(), ["hi", "refresh"])
        let body = server.received[1].message["refresh"] as! [String: Any]
        XCTAssertEqual(body["token"] as? String, "refresh-1")
    }

    /// Every rejection `handlers/refresh.go` can send. All of them are final;
    /// only `token_expired` has its own case. The rest must stay
    /// `.serverError(401, …)` so existing apps' handling keeps working.
    func testEveryRefreshRejectionRequiresReauth() async {
        let cases: [(token: String, text: String, reason: String, expected: MvAuthError)] = [
            ("r-exp", "refresh token expired", "token_expired", .refreshTokenExpired),
            ("r-inv", "invalid refresh token", "token_invalid", .serverError(code: 401, text: "invalid refresh token")),
            ("r-nf", "refresh token not found", "token_not_found", .serverError(code: 401, text: "refresh token not found")),
            ("r-rev", "refresh token revoked", "token_revoked", .serverError(code: 401, text: "refresh token revoked")),
            ("r-reuse", "token reuse detected", "token_reuse", .serverError(code: 401, text: "token reuse detected")),
        ]
        for c in cases {
            server.refreshOutcomes[c.token] = .rejected(text: c.text, reason: c.reason)
            let error = await expectError { _ = try await self.server.client().refresh(refreshToken: c.token) }
            XCTAssertEqual(error, c.expected, c.reason)
            XCTAssertEqual(error?.requiresReauth, true, c.reason)
            XCTAssertEqual(error?.isTransient, false, c.reason)
        }
    }

    func testRefreshUnknownTokenRequiresReauth() async {
        let error = await expectError { _ = try await self.server.client().refresh(refreshToken: "never-issued") }
        XCTAssertEqual(error, .serverError(code: 401, text: "invalid refresh token"))
        XCTAssertEqual(error?.requiresReauth, true)
    }

    func testRefreshRateLimitKeepsSession() async {
        server.refreshOutcomes["r"] = .rateLimited
        let error = await expectError { _ = try await self.server.client().refresh(refreshToken: "r") }
        XCTAssertEqual(error, .serverError(code: 429, text: "too many refresh attempts"))
        XCTAssertEqual(error?.requiresReauth, false)
        XCTAssertEqual(error?.isRateLimited, true)
    }

    func testRefreshServerFaultKeepsSession() async {
        server.refreshOutcomes["r"] = .serverFault
        let error = await expectError { _ = try await self.server.client().refresh(refreshToken: "r") }
        XCTAssertEqual(error, .serverError(code: 500, text: "database error"))
        XCTAssertEqual(error?.requiresReauth, false)
        XCTAssertEqual(error?.isTransient, true)
    }

    func testRefreshTimeoutKeepsSession() async {
        server.silentVerbs = ["refresh"]
        let error = await expectError { _ = try await self.server.client(timeout: 0.2).refresh(refreshToken: "r") }
        XCTAssertEqual(error, .timeout)
        XCTAssertEqual(error?.requiresReauth, false)
    }

    func testRefreshSuccessWithoutParamsIsMalformed() async {
        server.refreshOutcomes["r"] = .success(userID: "U-ALEX")
        server.mutateSuccessParams = { $0.removeAll() }
        let error = await expectError { _ = try await self.server.client().refresh(refreshToken: "r") }
        XCTAssertEqual(error, .malformedResponse("missing access token"))
    }

    // MARK: refreshSession

    func testRefreshSessionReturnsProfileFields() async throws {
        server.refreshOutcomes["r"] = .success(userID: "U-ALEX")
        let result = try await server.client().refreshSession(refreshToken: "r")
        XCTAssertEqual(result.userID, "U-ALEX")
        XCTAssertEqual(result.handle, "alextest")
        XCTAssertEqual(result.displayName, "Alex")
        XCTAssertEqual(result.isAdmin, false)
        XCTAssertEqual(result.emailVerified, true)
        XCTAssertTrue(result.tokens.refreshToken.hasPrefix("refresh-"))
    }

    /// mvServer omits handle/displayName when the account has none.
    func testRefreshSessionWithoutHandleOrDisplayName() async throws {
        server.accounts = ["x@example.com": .init(password: "p", userID: "U-X", isAdmin: true)]
        server.refreshOutcomes["r"] = .success(userID: "U-X")
        let result = try await server.client().refreshSession(refreshToken: "r")
        XCTAssertNil(result.handle)
        XCTAssertNil(result.displayName)
        XCTAssertTrue(result.isAdmin)
    }

    func testRefreshSessionIgnoresWronglyTypedFields() async throws {
        server.refreshOutcomes["r"] = .success(userID: "U-ALEX")
        server.mutateSuccessParams = {
            $0["isAdmin"] = 1          // a number, not a JSON bool
            $0["emailVerified"] = "true"
            $0["handle"] = ""
            $0["displayName"] = 42
        }
        let result = try await server.client().refreshSession(refreshToken: "r")
        XCTAssertFalse(result.isAdmin, "only a JSON true grants admin")
        XCTAssertNil(result.emailVerified)
        XCTAssertNil(result.handle)
        XCTAssertNil(result.displayName)
    }

    func testRefreshSessionWithoutUserIsMalformedButRefreshStaysLenient() async throws {
        server.refreshOutcomes["r"] = .success(userID: "U-ALEX")
        server.mutateSuccessParams = { $0.removeValue(forKey: "user") }
        let error = await expectError { _ = try await self.server.client().refreshSession(refreshToken: "r") }
        XCTAssertEqual(error, .malformedResponse("missing user id"))
        // refresh() never required `user` and still doesn't.
        _ = try await server.client().refresh(refreshToken: "r")
    }

    func testRefreshSessionMapsErrorsLikeRefresh() async {
        server.refreshOutcomes["r"] = .rejected(text: "refresh token expired", reason: "token_expired")
        let error = await expectError { _ = try await self.server.client().refreshSession(refreshToken: "r") }
        XCTAssertEqual(error, .refreshTokenExpired)
    }

    func testRefreshResultUpdatesProfileButKeepsLoginOnlyFields() {
        let profile = UserProfile(userID: "U", handle: "old", email: "e@x.com", displayName: "Old",
                                  firstName: "F", lastName: "L", isAdmin: true)
        let tokens = TokenSet(accessToken: "a", refreshToken: "r", accessTokenExpiry: Date(), refreshTokenExpiry: Date())
        let updated = RefreshResult(tokens: tokens, userID: "U", handle: "new", displayName: nil, isAdmin: false)
            .updating(profile)
        XCTAssertEqual(updated, UserProfile(userID: "U", handle: "new", email: "e@x.com", displayName: nil,
                                            firstName: "F", lastName: "L", isAdmin: false))
        let otherUser = RefreshResult(tokens: tokens, userID: "SOMEONE-ELSE", handle: "evil", isAdmin: true)
        XCTAssertEqual(otherUser.updating(profile), profile, "never graft another user's fields onto a profile")
    }

    // MARK: searchUsers

    private func seedDirectory() {
        server.directory = [
            ["id": "U-ALEX", "handle": "alextest", "online": true],   // the caller, first in SQL order
            ["id": "U-A", "handle": "alpha", "displayName": "Alpha", "email": "a@example.com", "online": false, "lastSeen": NSNull()],
            ["id": "U-B", "firstName": "Bea", "lastName": "Bee", "online": false],
            ["id": "U-C", "email": "c@example.com", "online": false],
        ]
    }

    func testSearchSignsInThenSearches() async throws {
        seedDirectory()
        let users = try await server.client().searchUsers(query: "  e  ", accessToken: "access-good", limit: 10)
        XCTAssertEqual(users.map(\.userID), ["U-A", "U-B", "U-C"])
        XCTAssertEqual(users[0], UserSummary(userID: "U-A", handle: "alpha", displayName: "Alpha", email: "a@example.com"))
        XCTAssertEqual(users[1].bestLabel, "Bea Bee")
        XCTAssertEqual(verbs(), ["hi", "login", "search"])
        let login = server.received[1].message["login"] as! [String: Any]
        XCTAssertEqual(login["scheme"] as? String, "token")
        XCTAssertEqual(login["secret"] as? String, "access-good")
        let search = server.received[2].message["search"] as! [String: Any]
        XCTAssertEqual(search["query"] as? String, "e", "query is trimmed")
    }

    /// mvServer applies the limit in SQL, then drops the caller. Asking for
    /// one extra keeps the caller from eating a slot.
    func testSearchLimitIsNotShortchangedBySelf() async throws {
        seedDirectory()
        let users = try await server.client().searchUsers(query: "e", accessToken: "access-good", limit: 2)
        XCTAssertEqual(users.map(\.userID), ["U-A", "U-B"])
        XCTAssertEqual((server.received[2].message["search"] as! [String: Any])["limit"] as? Int, 3)
    }

    /// mvServer silently turns a limit above 50 into 20.
    func testSearchLimitIsClampedToWhatTheServerHonours() async throws {
        server.directory = (0..<60).map { ["id": "U-\($0)"] }
        let users = try await server.client().searchUsers(query: "u", accessToken: "access-good", limit: 500)
        XCTAssertEqual((server.received[2].message["search"] as! [String: Any])["limit"] as? Int, 50)
        XCTAssertEqual(users.count, 50)

        let one = try await server.client().searchUsers(query: "u", accessToken: "access-good", limit: 0)
        XCTAssertEqual(one.count, 1)
    }

    func testBlankSearchNeverTouchesTheNetwork() async throws {
        let users = try await server.client().searchUsers(query: " \n\t ", accessToken: "access-good")
        XCTAssertEqual(users, [])
        XCTAssertTrue(server.transports.isEmpty)
    }

    func testSearchWithExpiredAccessTokenSaysRefreshNotReauth() async {
        let error = await expectError {
            _ = try await self.server.client().searchUsers(query: "a", accessToken: "access-expired")
        }
        XCTAssertEqual(error, .serverError(code: 401, text: "token expired"))
        XCTAssertEqual(error?.isAccessTokenExpired, true)
        XCTAssertEqual(error?.requiresReauth, false)
        XCTAssertEqual(verbs(), ["hi", "login"], "search must not be sent unauthenticated")
    }

    func testSearchWithForgedAccessTokenRequiresReauth() async {
        let error = await expectError {
            _ = try await self.server.client().searchUsers(query: "a", accessToken: "forged")
        }
        XCTAssertEqual(error, .serverError(code: 401, text: "invalid token"))
        XCTAssertEqual(error?.requiresReauth, true)
        XCTAssertEqual(error?.isAccessTokenExpired, false)
    }

    func testSearchSkipsMalformedRowsAndRejectsMalformedList() async throws {
        server.directory = [["id": "U-A"], ["handle": "no-id"], ["id": ""], ["id": 7]]
        let users = try await server.client().searchUsers(query: "a", accessToken: "access-good")
        XCTAssertEqual(users.map(\.userID), ["U-A"])
    }

    // MARK: logout

    func testLogoutThisDevice() async throws {
        try await server.client().logout(accessToken: "access-good")
        XCTAssertEqual(verbs(), ["hi", "login", "logout"])
        let body = server.received[2].message["logout"] as! [String: Any]
        XCTAssertNil(body["all"])
        let hi = server.received[0].message["hi"] as! [String: Any]
        XCTAssertEqual(hi["dev"] as? String, "VENDOR-1111:dev.scalecode.TestLab",
                       "device-scoped logout must carry the app-scoped id, never the shared vendor id")
    }

    func testLogoutAllDevices() async throws {
        try await server.client().logout(accessToken: "access-good", allDevices: true)
        let body = server.received[2].message["logout"] as! [String: Any]
        XCTAssertEqual(body["all"] as? Bool, true)
    }

    func testDeviceLogoutWithoutDeviceIDRefusesBeforeConnecting() async {
        let error = await expectError {
            try await self.server.client(clientInfo: .test(deviceID: nil)).logout(accessToken: "access-good")
        }
        guard case .underlying = error else { return XCTFail("got \(String(describing: error))") }
        XCTAssertTrue(server.transports.isEmpty)
    }

    func testLogoutAllWithoutDeviceIDIsAllowed() async throws {
        try await server.client(clientInfo: .test(deviceID: nil)).logout(accessToken: "access-good", allDevices: true)
        XCTAssertEqual(verbs(), ["hi", "login", "logout"])
    }

    func testLogoutWithExpiredAccessTokenSaysRefresh() async {
        let error = await expectError { try await self.server.client().logout(accessToken: "access-expired") }
        XCTAssertEqual(error?.isAccessTokenExpired, true)
        XCTAssertEqual(verbs(), ["hi", "login"])
    }

    // MARK: Isolation between calls

    func testEachCallUsesItsOwnSocket() async throws {
        server.refreshOutcomes["r"] = .success(userID: "U-ALEX")
        let client = server.client()
        _ = try await client.login(username: "alextest", password: "p:ss:word")
        _ = try await client.refresh(refreshToken: "r")
        _ = try await client.searchUsers(query: "a", accessToken: "access-good")
        XCTAssertEqual(server.transports.count, 3)
        XCTAssertTrue(server.transports.allSatisfy(\.isCancelled))
    }

    func testConcurrentCallsOnOneClientDoNotCrossReplies() async throws {
        server.refreshOutcomes["r"] = .success(userID: "U-ALEX")
        let client = server.client()
        async let a = client.login(username: "alextest", password: "p:ss:word")
        async let b = client.refresh(refreshToken: "r")
        async let c = client.login(username: "alextest", password: "bad")
        let (loginResult, refreshed) = try await (a, b)
        XCTAssertEqual(loginResult.profile.userID, "U-ALEX")
        XCTAssertTrue(refreshed.refreshToken.hasPrefix("refresh-"))
        do { _ = try await c; XCTFail("expected 401") } catch let e as MvAuthError {
            XCTAssertEqual(e, .serverError(code: 401, text: "invalid credentials"))
        }
    }
}
