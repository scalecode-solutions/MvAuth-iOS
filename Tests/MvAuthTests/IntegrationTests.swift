import XCTest
@testable import MvAuth

/// Against a real mvServer. Opt-in, local Docker stack only — never point
/// this at production (mvServer's CLAUDE.md: testing stays local).
///
///     MVAUTH_INTEGRATION_WS=ws://localhost:6170/v0/ws swift test --filter IntegrationTests
///
/// Each test registers fresh throwaway accounts, so runs don't interfere.
final class IntegrationTests: XCTestCase {

    private var wsURL: URL!

    override func setUpWithError() throws {
        guard let raw = ProcessInfo.processInfo.environment["MVAUTH_INTEGRATION_WS"], let url = URL(string: raw) else {
            throw XCTSkip("set MVAUTH_INTEGRATION_WS to run against a local mvServer")
        }
        guard let host = url.host, ["localhost", "127.0.0.1", "::1"].contains(host) else {
            throw XCTSkip("integration tests only run against a local stack, not \(url.host ?? "?")")
        }
        wsURL = url
    }

    // MARK: Helpers

    private struct Account { let email: String; let password: String; let userID: String; let firstName: String }

    private let vendorID = "INTEG-" + UUID().uuidString   // one fake "phone"

    private func info(app: String?, scoped: Bool = true) -> ClientInfo {
        var info = ClientInfo(
            userAgent: "MvAuthIntegration/1.0 ios", appBuild: "1", language: "en", platform: "ios",
            timeZone: "America/Chicago", deviceID: vendorID, appIdentifier: app
        )
        info.scopesDeviceIDToApp = scoped
        return info
    }

    private func client(_ info: ClientInfo) -> MvAuthClient {
        MvAuthClient(serverURL: wsURL, clientInfo: info, requestTimeout: 10)
    }

    /// `acc {user:"new"}` — MvAuth has no registration yet, so this drives the
    /// socket directly, exactly like mvServer's own integration suite.
    nonisolated(nonsending) private func register(_ prefix: String) async throws -> Account {
        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }
        let ws = WSSession(transport: URLSessionWSTransport(session: session, url: wsURL), timeout: 10)
        ws.start()
        defer { ws.close() }

        _ = try await ws.send(["id": "1", "hi": ["ver": "0.1.0", "dev": "integration-registrar"]])
        let unique = "\(UInt64(Date().timeIntervalSince1970 * 1e6))\(Int.random(in: 0...99999))"
        let email = "\(prefix)_\(unique)@test.com"
        let firstName = "\(prefix)\(unique)"
        let password = "testpass123"
        let reply = try await ws.send(["id": "2", "acc": [
            "user": "new", "scheme": "basic",
            "secret": Data("\(email):\(password)".utf8).base64EncodedString(),
            "firstName": firstName, "lastName": "Integration", "birthday": "1990-01-01",
        ]])
        guard let code = reply.code, (200...201).contains(code), let uid = reply.params["user"] as? String else {
            throw XCTSkip("registration failed on this stack (code \(String(describing: reply.code)), \(reply.text ?? ""))")
        }
        return Account(email: email, password: password, userID: uid, firstName: firstName)
    }

    nonisolated(nonsending) private func expectError(file: StaticString = #filePath, line: UInt = #line,
                             _ body: () async throws -> Void) async -> MvAuthError? {
        do { try await body(); XCTFail("expected failure", file: file, line: line); return nil }
        catch let e as MvAuthError { return e }
        catch { XCTFail("unexpected \(error)", file: file, line: line); return nil }
    }

    // MARK: Happy path

    func testLoginRefreshSearchLogoutAgainstRealServer() async throws {
        let me = try await register("mvauthme")
        let other = try await register("mvauthother")
        let app = client(info(app: "dev.scalecode.IntegLabA"))

        let login = try await app.login(username: me.email, password: me.password)
        XCTAssertEqual(login.profile.userID, me.userID)
        XCTAssertEqual(login.profile.email, me.email)
        XCTAssertGreaterThan(login.tokens.accessTokenExpiry, Date())
        XCTAssertGreaterThan(login.tokens.refreshTokenExpiry, login.tokens.accessTokenExpiry)

        let refreshed = try await app.refresh(refreshToken: login.tokens.refreshToken)
        XCTAssertNotEqual(refreshed.refreshToken, login.tokens.refreshToken, "refresh rotates")

        let hits = try await app.searchUsers(query: other.firstName, accessToken: refreshed.accessToken)
        XCTAssertEqual(hits.map(\.userID), [other.userID])
        XCTAssertEqual(hits.first?.email, other.email, "email is returned on every hit")
        let selfHits = try await app.searchUsers(query: me.firstName, accessToken: refreshed.accessToken)
        XCTAssertTrue(selfHits.isEmpty, "mvServer leaves the caller out")
        // Pinned server behaviour: email is NOT a search field.
        let byEmail = try await app.searchUsers(query: other.email, accessToken: refreshed.accessToken)
        XCTAssertTrue(byEmail.isEmpty, "mvServer started matching email — update searchUsers' docs")

        try await app.logout(accessToken: refreshed.accessToken)
        let after = await expectError { _ = try await app.refresh(refreshToken: refreshed.refreshToken) }
        XCTAssertEqual(after?.requiresReauth, true, "logout revoked this device's refresh token")
    }

    // MARK: The shared vendor id collision, against the real server

    /// Two apps on one phone (same vendor id), same account. With scoping,
    /// the second app's password login must leave the first app's session
    /// alone.
    func testScopedAppsOnOnePhoneDoNotRevokeEachOther() async throws {
        let me = try await register("mvauthscoped")
        let labA = client(info(app: "dev.scalecode.IntegLabA"))
        let labB = client(info(app: "dev.scalecode.IntegLabB"))

        let a = try await labA.login(username: me.email, password: me.password)
        _ = try await labB.login(username: me.email, password: me.password)

        let stillAlive = try await labA.refresh(refreshToken: a.tokens.refreshToken)
        XCTAssertFalse(stillAlive.refreshToken.isEmpty)
    }

    /// Control: the 0.1 behaviour (raw vendor id). Pins that the server
    /// really does revoke the other app — i.e. that scoping is what fixes it.
    func testUnscopedAppsOnOnePhoneRevokeEachOther() async throws {
        let me = try await register("mvauthraw")
        let unscopedApp = client(info(app: nil, scoped: false))
        let lab = client(info(app: "dev.scalecode.IntegLabA", scoped: false))

        let first = try await unscopedApp.login(username: me.email, password: me.password)
        _ = try await lab.login(username: me.email, password: me.password)

        let error = await expectError { _ = try await unscopedApp.refresh(refreshToken: first.tokens.refreshToken) }
        XCTAssertEqual(error?.requiresReauth, true, "basic login on the shared device id revoked it")
    }

    /// Device-scoped logout in one app must not sign out another app on the
    /// same phone.
    func testScopedLogoutLeavesOtherAppsAlone() async throws {
        let me = try await register("mvauthlogout")
        let labA = client(info(app: "dev.scalecode.IntegLabA"))
        let labB = client(info(app: "dev.scalecode.IntegLabB"))
        let a = try await labA.login(username: me.email, password: me.password)
        let b = try await labB.login(username: me.email, password: me.password)

        try await labB.logout(accessToken: b.tokens.accessToken)

        _ = try await labA.refresh(refreshToken: a.tokens.refreshToken)
        let bError = await expectError { _ = try await labB.refresh(refreshToken: b.tokens.refreshToken) }
        XCTAssertEqual(bError?.requiresReauth, true)
    }

    func testLogoutAllEndsEveryApp() async throws {
        let me = try await register("mvauthall")
        let labA = client(info(app: "dev.scalecode.IntegLabA"))
        let labB = client(info(app: "dev.scalecode.IntegLabB"))
        let a = try await labA.login(username: me.email, password: me.password)
        let b = try await labB.login(username: me.email, password: me.password)

        try await labA.logout(accessToken: a.tokens.accessToken, allDevices: true)

        for (name, app, token) in [("A", labA, a.tokens.refreshToken), ("B", labB, b.tokens.refreshToken)] {
            let error = await expectError { _ = try await app.refresh(refreshToken: token) }
            XCTAssertEqual(error?.requiresReauth, true, name)
        }
        // logout_all also blocks the access token that performed it.
        let blocked = await expectError { _ = try await labA.searchUsers(query: "x", accessToken: a.tokens.accessToken) }
        XCTAssertEqual(blocked?.requiresReauth, true)
    }

    // MARK: refreshSession + MvAuthSession

    func testRefreshSessionFieldsMatchTheRealServer() async throws {
        let me = try await register("mvauthfields")
        let app = client(info(app: "dev.scalecode.IntegLabA"))
        let login = try await app.login(username: me.email, password: me.password)
        let result = try await app.refreshSession(refreshToken: login.tokens.refreshToken)
        XCTAssertEqual(result.userID, me.userID)
        XCTAssertEqual(result.isAdmin, false)
        XCTAssertNotNil(result.emailVerified, "mvServer sends emailVerified on refresh")
        XCTAssertEqual(result.handle, login.profile.handle)
        XCTAssertEqual(result.displayName, login.profile.displayName)
        XCTAssertEqual(result.updating(login.profile).email, me.email, "email survives a refresh")
    }

    @MainActor
    func testSessionLifecycleAgainstRealServer() async throws {
        let me = try await register("mvauthsession")
        let store = InMemoryTokenStore()
        let session = MvAuthSession(client: client(info(app: "dev.scalecode.IntegLabA")), store: store)

        try await session.login(username: me.email, password: me.password)
        let first = try await session.validAccessToken()
        let firstRefresh = try XCTUnwrap(session.tokens?.refreshToken)

        // A Kit got a 401: two callers report it at once, one rotation happens.
        async let a = session.validAccessToken(replacing: first)
        async let b = session.validAccessToken(replacing: first)
        let (ta, tb) = try await (a, b)
        XCTAssertEqual(ta, tb)
        XCTAssertNotEqual(ta, first)
        XCTAssertNotEqual(session.tokens?.refreshToken, firstRefresh)
        XCTAssertEqual(try store.load()?.tokens, session.tokens)

        // The rotated pair works for an authenticated call.
        _ = try await session.client.searchUsers(query: "zzzz-nobody", accessToken: ta)

        // A relaunch restores it.
        let relaunched = MvAuthSession(client: client(info(app: "dev.scalecode.IntegLabA")), store: store)
        XCTAssertEqual(relaunched.profile?.userID, me.userID)

        let latestRefresh = try XCTUnwrap(relaunched.tokens?.refreshToken)
        let confirmed = await relaunched.logout()
        XCTAssertTrue(confirmed)
        XCTAssertNil(try store.load())
        let dead = await expectError { _ = try await self.client(self.info(app: "dev.scalecode.IntegLabA")).refresh(refreshToken: latestRefresh) }
        XCTAssertEqual(dead?.requiresReauth, true, "server-side logout revoked the session")
    }

    // MARK: Adversarial

    func testWrongPasswordAgainstRealServer() async throws {
        let me = try await register("mvauthwrong")
        let error = await expectError {
            _ = try await self.client(self.info(app: "dev.scalecode.IntegLabA")).login(username: me.email, password: "wrong")
        }
        XCTAssertEqual(error, .serverError(code: 401, text: "invalid credentials"))
        XCTAssertEqual(error?.requiresReauth, true)
    }

    func testForgedTokensAreRejected() async throws {
        let app = client(info(app: "dev.scalecode.IntegLabA"))
        let refresh = await expectError { _ = try await app.refresh(refreshToken: "not-a-jwt") }
        XCTAssertEqual(refresh, .serverError(code: 401, text: "invalid refresh token"))
        XCTAssertEqual(refresh?.requiresReauth, true)

        let search = await expectError { _ = try await app.searchUsers(query: "a", accessToken: "not-a-jwt") }
        XCTAssertEqual(search, .serverError(code: 401, text: "invalid token"))
        XCTAssertEqual(search?.isAccessTokenExpired, false)
    }

    /// Replaying a rotated refresh token after its successor has been used is
    /// reuse — not the forgivable lost-response case (`tryRefreshGraceReplay`).
    func testReplayingARotatedRefreshTokenRequiresReauth() async throws {
        let me = try await register("mvauthreplay")
        let app = client(info(app: "dev.scalecode.IntegLabA"))
        let login = try await app.login(username: me.email, password: me.password)
        let second = try await app.refresh(refreshToken: login.tokens.refreshToken)
        _ = try await app.refresh(refreshToken: second.refreshToken)   // successor used

        let replay = await expectError { _ = try await app.refresh(refreshToken: login.tokens.refreshToken) }
        XCTAssertEqual(replay?.requiresReauth, true)
    }

    /// A lost rotation reply: the server rotated, the client never saw the
    /// new pair and retries with the old token. mvServer forgives this once
    /// (A2 grace window) — the client must accept the forgiven pair.
    func testLostRotationReplyIsForgivenOnce() async throws {
        let me = try await register("mvauthgrace")
        let app = client(info(app: "dev.scalecode.IntegLabA"))
        let login = try await app.login(username: me.email, password: me.password)
        _ = try await app.refresh(refreshToken: login.tokens.refreshToken)        // reply "lost"
        let forgiven = try await app.refresh(refreshToken: login.tokens.refreshToken)
        XCTAssertFalse(forgiven.refreshToken.isEmpty)
        _ = try await app.refresh(refreshToken: forgiven.refreshToken)            // and it works
    }

    /// The access token is not a refresh token, and vice versa (MVCALE-171).
    func testTokensAreNotInterchangeable() async throws {
        let me = try await register("mvauthswap")
        let app = client(info(app: "dev.scalecode.IntegLabA"))
        let login = try await app.login(username: me.email, password: me.password)

        let asRefresh = await expectError { _ = try await app.refresh(refreshToken: login.tokens.accessToken) }
        XCTAssertEqual(asRefresh?.requiresReauth, true)

        do {
            _ = try await app.searchUsers(query: "a", accessToken: login.tokens.refreshToken)
            throw XCTSkip("this mvServer accepts a refresh token as an access token: it predates MVCALE-171 (c15d3b8). Rebuild the local stack.")
        } catch let e as MvAuthError {
            XCTAssertEqual(e.code401, true)
        }
    }
}

private extension MvAuthError {
    var code401: Bool { if case .serverError(401, _) = self { return true }; return false }
}
