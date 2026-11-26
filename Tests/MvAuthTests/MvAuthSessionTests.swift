import XCTest
@testable import MvAuth

/// `MvAuthSession` against `MockMvServer` in rotation mode: every refresh
/// spends its token, a second use of a spent token is rejected
/// (`token_revoked`), and logout revokes the user's refresh tokens, as on
/// the real server.
@MainActor
final class MvAuthSessionTests: XCTestCase {

    private var server: MockMvServer!

    override func setUp() async throws {
        server = MockMvServer()
        server.rotatesRefreshTokens = true
        server.accounts["alex@example.com"] = .init(
            password: "pw", userID: "U-ALEX", handle: "alextest",
            email: "alex@example.com", displayName: "Alex", firstName: "Alex", lastName: "T"
        )
        server.accounts["other@example.com"] = .init(password: "pw2", userID: "U-OTHER", handle: "other")
    }

    private func session(store: MvAuthTokenStore = InMemoryTokenStore(), timeout: TimeInterval = 2) -> MvAuthSession {
        MvAuthSession(client: server.client(timeout: timeout), store: store)
    }

    /// A saved session whose access token is `accessIn` seconds from expiry,
    /// backed by a refresh token the server will honour.
    private func saved(accessIn: TimeInterval, refreshIn: TimeInterval = 86_400 * 30,
                       refreshToken: String = "refresh-saved") -> MvAuthStoredSession {
        server.issueRefreshToken(refreshToken, userID: "U-ALEX")
        server.accessTokens["access-saved"] = "U-ALEX"
        return MvAuthStoredSession(
            tokens: TokenSet(accessToken: "access-saved", refreshToken: refreshToken,
                             accessTokenExpiry: Date().addingTimeInterval(accessIn),
                             refreshTokenExpiry: Date().addingTimeInterval(refreshIn)),
            profile: UserProfile(userID: "U-ALEX", handle: "oldhandle", email: "alex@example.com",
                                 displayName: "Old Name", firstName: "Alex", lastName: "T")
        )
    }

    // MARK: Happy path

    func testLoginStoresAndPublishesTheSession() async throws {
        let store = InMemoryTokenStore()
        let s = session(store: store)
        XCTAssertEqual(s.state, .loggedOut)

        let profile = try await s.login(username: "alex@example.com", password: "pw")

        XCTAssertEqual(profile.userID, "U-ALEX")
        XCTAssertEqual(s.state, .loggedIn(profile))
        XCTAssertTrue(s.isLoggedIn)
        XCTAssertFalse(s.isLoggingIn)
        XCTAssertNil(s.lastError)
        XCTAssertEqual(try store.load()?.tokens, s.tokens)
        XCTAssertEqual(try store.load()?.profile, profile)
    }

    func testFreshTokenIsReturnedWithoutTouchingTheNetwork() async throws {
        let s = session(store: InMemoryTokenStore(saved(accessIn: 3600)))
        let token = await s.accessToken()
        XCTAssertEqual(token, "access-saved")
        XCTAssertTrue(server.transports.isEmpty)
    }

    func testRestoresASavedSessionOnLaunch() {
        let stored = saved(accessIn: 3600)
        let s = session(store: InMemoryTokenStore(stored))
        XCTAssertEqual(s.state, .loggedIn(stored.profile))
    }

    func testNearExpiryRefreshesAndSavesTheRotatedPair() async throws {
        let store = InMemoryTokenStore(saved(accessIn: 60))   // inside the 5-minute window
        let s = session(store: store)

        let token = try await s.validAccessToken()

        XCTAssertNotEqual(token, "access-saved")
        XCTAssertEqual(server.refreshCount, 1)
        let persisted = try XCTUnwrap(store.load())
        XCTAssertEqual(persisted.tokens.accessToken, token)
        XCTAssertNotEqual(persisted.tokens.refreshToken, "refresh-saved", "the rotated refresh token is saved")
        // Profile picks up the refresh reply's fields, keeps login-only ones.
        XCTAssertEqual(persisted.profile.handle, "alextest")
        XCTAssertEqual(persisted.profile.displayName, "Alex")
        XCTAssertEqual(persisted.profile.email, "alex@example.com")
        XCTAssertEqual(s.profile, persisted.profile)
    }

    func testSuccessiveRefreshesSpendTheNewTokenEachTime() async throws {
        let s = session(store: InMemoryTokenStore(saved(accessIn: 3600)))
        var token = "access-saved"
        for _ in 0..<3 {
            let next = try await s.validAccessToken(replacing: token)
            XCTAssertNotEqual(next, token)
            token = next
        }
        XCTAssertEqual(server.refreshCount, 3)
        XCTAssertTrue(s.isLoggedIn, "a replayed spent token would have ended the session")
    }

    func testLogoutClearsLocallyAndRevokesOnTheServer() async throws {
        let store = InMemoryTokenStore()
        let s = session(store: store)
        try await s.login(username: "alex@example.com", password: "pw")
        let refreshToken = try XCTUnwrap(s.tokens?.refreshToken)

        let confirmed = await s.logout()

        XCTAssertTrue(confirmed)
        XCTAssertEqual(s.state, .loggedOut)
        XCTAssertNil(try store.load())
        XCTAssertEqual(server.logoutCount, 1)
        let logout = try XCTUnwrap(server.received.last(where: { $0.verb == "logout" }))
        XCTAssertNil((logout.message["logout"] as? [String: Any])?["all"], "device logout by default")
        let replay = await expectError { _ = try await self.server.client().refresh(refreshToken: refreshToken) }
        XCTAssertEqual(replay?.requiresReauth, true)
    }

    func testLogoutEverywhereSendsAll() async throws {
        let s = session()
        try await s.login(username: "alex@example.com", password: "pw")
        let result1 = await s.logout(everywhere: true)
        XCTAssertTrue(result1)
        let logout = try XCTUnwrap(server.received.last(where: { $0.verb == "logout" }))
        XCTAssertEqual((logout.message["logout"] as? [String: Any])?["all"] as? Bool, true)
    }

    func testLogoutWithExpiredAccessTokenRefreshesFirst() async throws {
        let s = session(store: InMemoryTokenStore(saved(accessIn: -60)))
        let result2 = await s.logout()
        XCTAssertTrue(result2)
        XCTAssertEqual(server.received.map(\.verb), ["hi", "refresh", "hi", "login", "logout"])
        XCTAssertEqual(s.state, .loggedOut)
    }

    func testLoginReplacesTheCurrentSession() async throws {
        let s = session()
        try await s.login(username: "alex@example.com", password: "pw")
        let other = try await s.login(username: "other@example.com", password: "pw2")
        XCTAssertEqual(s.profile, other)
        XCTAssertEqual(s.profile?.userID, "U-OTHER")
    }

    func testStateIsLoggingInWhileALoginRuns() async throws {
        server.replyDelays["login"] = 0.3
        let s = session()
        let login = Task { try await s.login(username: "alex@example.com", password: "pw") }
        try await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertEqual(s.state, .loggingIn)
        XCTAssertTrue(s.isLoggingIn)
        _ = try await login.value
        XCTAssertFalse(s.isLoggingIn)
        XCTAssertTrue(s.isLoggedIn)
    }

    // MARK: One refresh, shared

    func testConcurrentCallersShareOneRefresh() async throws {
        server.replyDelays["refresh"] = 0.3
        let s = session(store: InMemoryTokenStore(saved(accessIn: 60)))

        let tokens = await withTaskGroup(of: String?.self) { group in
            for _ in 0..<10 { group.addTask { await s.accessToken() } }
            var all: [String?] = []
            for await t in group { all.append(t) }
            return all
        }

        XCTAssertEqual(server.refreshCount, 1, "ten callers, one rotation")
        XCTAssertEqual(Set(tokens).count, 1)
        XCTAssertNotNil(tokens.first ?? nil)
        XCTAssertNotEqual(tokens.first ?? nil, "access-saved")
        XCTAssertTrue(s.isLoggedIn)
    }

    func testCallersReportingTheSameRejectedTokenShareOneRefresh() async throws {
        server.replyDelays["refresh"] = 0.3
        let s = session(store: InMemoryTokenStore(saved(accessIn: 3600)))

        async let a = s.validAccessToken(replacing: "access-saved")
        async let b = s.validAccessToken(replacing: "access-saved")
        let (ta, tb) = try await (a, b)

        XCTAssertEqual(ta, tb)
        XCTAssertEqual(server.refreshCount, 1)
    }

    /// A 401 that arrives after the token was already replaced must not
    /// spend another refresh.
    func testRejectingAnOldTokenReturnsTheCurrentOne() async throws {
        let s = session(store: InMemoryTokenStore(saved(accessIn: 3600)))
        let fresh = try await s.validAccessToken(replacing: "access-saved")
        let again = try await s.validAccessToken(replacing: "access-saved")
        XCTAssertEqual(again, fresh)
        XCTAssertEqual(server.refreshCount, 1)
    }

    // MARK: Adversarial: the server ends the session

    func testRevokedRefreshTokenEndsTheSession() async throws {
        let store = InMemoryTokenStore(saved(accessIn: 60))
        let s = session(store: store)
        server.refreshOutcomes["refresh-saved"] = .rejected(text: "refresh token revoked", reason: "token_revoked")

        let token = await s.accessToken()

        XCTAssertNil(token)
        XCTAssertEqual(s.state, .loggedOut)
        XCTAssertNil(try store.load(), "a dead session is removed from storage")
        XCTAssertEqual(s.lastError, .serverError(code: 401, text: "refresh token revoked"))
    }

    func testTokenReuseEndsTheSessionAndThrows() async throws {
        let s = session(store: InMemoryTokenStore(saved(accessIn: 60)))
        server.refreshOutcomes["refresh-saved"] = .rejected(text: "token reuse detected", reason: "token_reuse")
        let error = await expectError { _ = try await s.validAccessToken() }
        XCTAssertEqual(error?.requiresReauth, true)
        XCTAssertFalse(s.isLoggedIn)
    }

    func testEveryCallerOfAFailedSharedRefreshSeesTheSessionEnd() async throws {
        server.replyDelays["refresh"] = 0.2
        let s = session(store: InMemoryTokenStore(saved(accessIn: 60)))
        server.refreshOutcomes["refresh-saved"] = .rejected(text: "refresh token expired", reason: "token_expired")
        let tokens = await withTaskGroup(of: String?.self) { group in
            for _ in 0..<5 { group.addTask { await s.accessToken() } }
            var all: [String?] = []
            for await t in group { all.append(t) }
            return all
        }
        XCTAssertEqual(tokens, Array(repeating: nil, count: 5))
        XCTAssertEqual(server.refreshCount, 1)
        XCTAssertEqual(s.lastError, .refreshTokenExpired)
    }

    func testLocallyExpiredRefreshTokenEndsTheSessionWithoutTheNetwork() async throws {
        let s = session(store: InMemoryTokenStore(saved(accessIn: 0.2, refreshIn: 0.2)))
        XCTAssertTrue(s.isLoggedIn)
        try await Task.sleep(nanoseconds: 300_000_000)
        let error = await expectError { _ = try await s.validAccessToken() }
        XCTAssertEqual(error, .refreshTokenExpired)
        XCTAssertFalse(s.isLoggedIn)
        XCTAssertTrue(server.transports.isEmpty)
    }

    func testExpiredSavedSessionIsDiscardedOnLaunch() throws {
        let store = InMemoryTokenStore(saved(accessIn: -7200, refreshIn: -60))
        let s = session(store: store)
        XCTAssertEqual(s.state, .loggedOut)
        XCTAssertNil(try store.load())
    }

    // MARK: Adversarial: the network fails, the session survives

    func testTimeoutKeepsTheSessionAndTheStillValidToken() async throws {
        server.silentVerbs = ["refresh"]
        let s = session(store: InMemoryTokenStore(saved(accessIn: 60)), timeout: 0.2)

        let token = await s.accessToken()

        XCTAssertEqual(token, "access-saved", "60 s left: the current token still works")
        XCTAssertTrue(s.isLoggedIn)
        XCTAssertEqual(s.lastError, .timeout)

        server.silentVerbs = []
        let recovered = await s.accessToken()
        XCTAssertNotEqual(recovered, "access-saved", "the next call retries the refresh")
        XCTAssertNil(s.lastError)
    }

    func testTransientFailureWithAnExpiredTokenGivesNilButKeepsTheSession() async throws {
        let s = session(store: InMemoryTokenStore(saved(accessIn: -1)))
        server.refreshOutcomes["refresh-saved"] = .serverFault
        let error = await expectError { _ = try await s.validAccessToken() }
        XCTAssertEqual(error, .serverError(code: 500, text: "database error"))
        XCTAssertTrue(s.isLoggedIn, "a 500 is not the server ending the session")
    }

    func testRateLimitKeepsTheSession() async throws {
        let s = session(store: InMemoryTokenStore(saved(accessIn: 60)))
        server.refreshOutcomes["refresh-saved"] = .rateLimited
        let result3 = await s.accessToken()
        XCTAssertEqual(result3, "access-saved")
        XCTAssertEqual(s.lastError?.isRateLimited, true)
        XCTAssertTrue(s.isLoggedIn)
    }

    /// A token the server just refused is never handed back as a fallback.
    func testRejectedTokenIsNotReturnedWhenTheRefreshFails() async throws {
        server.silentVerbs = ["refresh"]
        let s = session(store: InMemoryTokenStore(saved(accessIn: 3600)), timeout: 0.2)
        let error = await expectError { _ = try await s.validAccessToken(replacing: "access-saved") }
        XCTAssertEqual(error, .timeout)
        XCTAssertTrue(s.isLoggedIn)
    }

    func testMalformedRefreshReplyKeepsTheSession() async throws {
        server.mutateSuccessParams = { $0.removeValue(forKey: "refreshToken") }
        let s = session(store: InMemoryTokenStore(saved(accessIn: 60)))
        let result4 = await s.accessToken()
        XCTAssertEqual(result4, "access-saved")
        XCTAssertEqual(s.lastError, .malformedResponse("missing refresh token"))
        XCTAssertTrue(s.isLoggedIn)
    }

    func testLogoutStillClearsLocallyWhenTheServerIsUnreachable() async throws {
        server.silentVerbs = ["logout"]
        let store = InMemoryTokenStore(saved(accessIn: 3600))
        let s = session(store: store, timeout: 0.2)
        let result5 = await s.logout()
        XCTAssertFalse(result5)
        XCTAssertEqual(s.state, .loggedOut)
        XCTAssertNil(try store.load())
    }

    // MARK: Adversarial: races

    /// The refresh finishes after logout. Its tokens must not bring the
    /// session back, in memory or in storage.
    func testLogoutDuringARefreshDiscardsTheResult() async throws {
        server.replyDelays["refresh"] = 0.3
        let store = InMemoryTokenStore(saved(accessIn: 60))
        let s = session(store: store)

        let pending = Task { await s.accessToken() }
        try await Task.sleep(nanoseconds: 100_000_000)
        await s.logout()
        let token = await pending.value

        XCTAssertNil(token)
        XCTAssertEqual(s.state, .loggedOut)
        XCTAssertNil(try store.load())
    }

    /// Logged in again while the old session's refresh was running: callers
    /// get the new session's token, and the late refresh is not applied.
    func testLoginDuringARefreshWins() async throws {
        server.replyDelays["refresh"] = 0.3
        let store = InMemoryTokenStore(saved(accessIn: 60))
        let s = session(store: store)

        let pending = Task { await s.accessToken() }
        try await Task.sleep(nanoseconds: 100_000_000)
        let other = try await s.login(username: "other@example.com", password: "pw2")
        let token = await pending.value

        XCTAssertEqual(s.profile, other)
        XCTAssertEqual(token, s.tokens?.accessToken)
        XCTAssertEqual(try store.load()?.profile.userID, "U-OTHER")
    }

    /// The old session's refresh fails *after* a new login. Its fallback
    /// (the old, still-valid access token) belongs to the previous account
    /// and must never be handed out.
    func testFailedRefreshAfterANewLoginNeverReturnsTheOldAccountsToken() async throws {
        server.silentVerbs = ["refresh"]
        let s = session(store: InMemoryTokenStore(saved(accessIn: 60)), timeout: 0.4)

        let pending = Task { await s.accessToken() }
        try await Task.sleep(nanoseconds: 100_000_000)
        try await s.login(username: "other@example.com", password: "pw2")
        let token = await pending.value

        XCTAssertNotEqual(token, "access-saved")
        XCTAssertEqual(token, s.tokens?.accessToken)
        XCTAssertNil(s.lastError, "the old session's timeout is not this session's error")
    }

    func testFailedRefreshAfterLogoutReturnsNothing() async throws {
        server.silentVerbs = ["refresh"]
        let s = session(store: InMemoryTokenStore(saved(accessIn: 60)), timeout: 0.4)
        let pending = Task { await s.accessToken() }
        try await Task.sleep(nanoseconds: 100_000_000)
        await s.logout()
        let token = await pending.value
        XCTAssertNil(token)
    }

    func testLoginOvertakenByLogoutIsDiscarded() async throws {
        server.replyDelays["login"] = 0.3
        let store = InMemoryTokenStore()
        let s = session(store: store)

        let login = Task { try await s.login(username: "alex@example.com", password: "pw") }
        try await Task.sleep(nanoseconds: 100_000_000)
        await s.logout()

        do {
            _ = try await login.value
            XCTFail("expected CancellationError")
        } catch is CancellationError {}
        XCTAssertEqual(s.state, .loggedOut)
        XCTAssertNil(try store.load())
        XCTAssertEqual(server.logoutCount, 1, "the abandoned login's server session is ended too")
    }

    /// Two logins at once (a double tap, or switching account mid-login).
    /// They run in order, so the one started last wins here and on the
    /// server, where each password login revokes the one before it.
    func testOverlappingLoginsRunInOrder() async throws {
        server.replyDelays["login"] = 0.2
        let s = session()
        async let first = s.login(username: "alex@example.com", password: "pw")
        try await Task.sleep(nanoseconds: 50_000_000)
        async let second = s.login(username: "other@example.com", password: "pw2")
        _ = try await (first, second)

        XCTAssertEqual(s.profile?.userID, "U-OTHER")
        let logins = server.received.filter { $0.verb == "login" }.map(\.conn)
        XCTAssertEqual(logins, [0, 1], "the second login's socket opened after the first finished")
    }

    func testFailedLoginKeepsTheExistingSession() async throws {
        let stored = saved(accessIn: 3600)
        let s = session(store: InMemoryTokenStore(stored))
        let error = await expectError { try await s.login(username: "alex@example.com", password: "wrong") }
        XCTAssertEqual(error, .serverError(code: 401, text: "invalid credentials"))
        XCTAssertEqual(s.state, .loggedIn(stored.profile))
        XCTAssertEqual(s.lastError, error)
    }

    func testNotLoggedIn() async {
        let s = session()
        do {
            _ = try await s.validAccessToken()
            XCTFail("expected NotLoggedIn")
        } catch is MvAuthSession.NotLoggedIn {
        } catch {
            XCTFail("unexpected \(error)")
        }
        let token = await s.accessToken()
        XCTAssertNil(token)
        let result6 = await s.logout()
        XCTAssertFalse(result6)
        XCTAssertTrue(server.transports.isEmpty)
    }

    // MARK: Adversarial: storage

    func testStoreFailuresAreSurfacedButDoNotBreakTheSession() async throws {
        let store = FailingStore()
        let s = session(store: store)
        XCTAssertNotNil(s.storeError, "load failed")
        XCTAssertEqual(s.state, .loggedOut)

        try await s.login(username: "alex@example.com", password: "pw")
        XCTAssertTrue(s.isLoggedIn)
        XCTAssertNotNil(s.storeError, "save failed")
        let token = await s.accessToken()
        XCTAssertNotNil(token, "works in memory")
    }

    func testCorruptSavedSessionIsReportedNotCrashed() throws {
        var store = KeychainTokenStore(service: "MvAuthTests.\(UUID().uuidString)")
        store.usesDataProtectionKeychain = false
        defer { try? store.clear() }
        // Write garbage under the store's key.
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: store.service,
            kSecAttrAccount as String: store.account,
            kSecValueData as String: Data("not json".utf8),
        ]
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw XCTSkip("no usable keychain here (\(status))") }

        let s = session(store: store)
        XCTAssertEqual(s.state, .loggedOut)
        XCTAssertNotNil(s.storeError)
    }

    func testKeychainStoreRoundTrip() throws {
        var store = KeychainTokenStore(service: "MvAuthTests.\(UUID().uuidString)")
        store.usesDataProtectionKeychain = false
        defer { try? store.clear() }
        let first = saved(accessIn: 3600)
        do { try store.save(first) } catch let e as KeychainTokenStore.KeychainError {
            throw XCTSkip("no usable keychain here (\(e))")
        }
        XCTAssertEqual(try store.load(), first)

        let second = saved(accessIn: 7200, refreshToken: "refresh-2")
        try store.save(second)                       // update, not a duplicate add
        XCTAssertEqual(try store.load(), second)

        try store.clear()
        XCTAssertNil(try store.load())
        try store.clear()                            // clearing twice is fine
    }

    // MARK: Helpers

    private func expectError(file: StaticString = #filePath, line: UInt = #line,
                             _ body: () async throws -> Void) async -> MvAuthError? {
        do { try await body(); XCTFail("expected failure", file: file, line: line); return nil }
        catch let e as MvAuthError { return e }
        catch { XCTFail("unexpected \(error)", file: file, line: line); return nil }
    }
}

private final class FailingStore: MvAuthTokenStore, @unchecked Sendable {
    struct Broken: Error {}
    func load() throws -> MvAuthStoredSession? { throw Broken() }
    func save(_ session: MvAuthStoredSession) throws { throw Broken() }
    func clear() throws { throw Broken() }
}
