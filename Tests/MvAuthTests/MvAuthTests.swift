import XCTest
@testable import MvAuth

final class MvAuthTests: XCTestCase {

    // MARK: TokenSet

    func testTokenSetExpiry() {
        let now = Date()
        let tokens = TokenSet(
            accessToken: "a",
            refreshToken: "r",
            accessTokenExpiry: now.addingTimeInterval(60 * 10),       // 10 min
            refreshTokenExpiry: now.addingTimeInterval(60 * 60 * 24)  // 1 day
        )
        XCTAssertFalse(tokens.isAccessTokenExpired)
        XCTAssertFalse(tokens.isRefreshTokenExpired)
        XCTAssertFalse(tokens.shouldRefreshAccessToken) // 10 min away > 5 min window

        let nearExpiry = TokenSet(
            accessToken: "a",
            refreshToken: "r",
            accessTokenExpiry: now.addingTimeInterval(60 * 2),   // 2 min
            refreshTokenExpiry: now.addingTimeInterval(60 * 60)
        )
        XCTAssertTrue(nearExpiry.shouldRefreshAccessToken)

        let pastExpiry = TokenSet(
            accessToken: "a",
            refreshToken: "r",
            accessTokenExpiry: now.addingTimeInterval(-60),
            refreshTokenExpiry: now.addingTimeInterval(60 * 60)
        )
        XCTAssertTrue(pastExpiry.isAccessTokenExpired)
        XCTAssertFalse(pastExpiry.isRefreshTokenExpired)
    }

    // MARK: ClientInfo handshake

    func testClientInfoHandshakeDict() {
        let info = ClientInfo(
            userAgent: "Test/1.0 ios",
            appBuild: "42",
            language: "en",
            platform: "ios",
            timeZone: "America/Chicago",
            deviceID: "DEVICE-1234",
            appIdentifier: "dev.scalecode.TraxLab"
        )
        let dict = info.handshakeDict(sessionID: nil)
        XCTAssertEqual(dict["ver"] as? String, "0.1.0")
        XCTAssertEqual(dict["ua"] as? String, "Test/1.0 ios")
        XCTAssertEqual(dict["clientBuild"] as? String, "42")
        XCTAssertEqual(dict["lang"] as? String, "en")
        XCTAssertEqual(dict["platform"] as? String, "ios")
        XCTAssertEqual(dict["tz"] as? String, "America/Chicago")
        XCTAssertEqual(dict["dev"] as? String, "DEVICE-1234:dev.scalecode.TraxLab")
        XCTAssertNil(dict["sid"])

        XCTAssertEqual(info.handshakeDict(sessionID: "sess-1")["sid"] as? String, "sess-1")
        XCTAssertNil(info.handshakeDict(sessionID: "")["sid"])
    }

    func testClientInfoNoDeviceIDOmitsKey() {
        let info = ClientInfo(
            userAgent: "Test/1.0",
            appBuild: "1",
            language: "en",
            platform: "macos",
            timeZone: "UTC",
            deviceID: nil
        )
        XCTAssertNil(info.handshakeDict(sessionID: nil)["dev"])
        XCTAssertNil(info.effectiveDeviceID)
        XCTAssertNil(ClientInfo.test(deviceID: "").effectiveDeviceID)
    }

    // MARK: Device ID scoping (the shared vendor id collision)

    /// Every app from one team shares one identifierForVendor. mvServer must
    /// see a different `dev` per app, or one app's login revokes another's session.
    func testAppsSharingAVendorIDGetDistinctServerDeviceIDs() {
        let vendor = "5E1F0000-AAAA-BBBB-CCCC-000000000001"
        let trax = ClientInfo.test(deviceID: vendor, app: "dev.scalecode.TraxLab").effectiveDeviceID
        let pix = ClientInfo.test(deviceID: vendor, app: "dev.scalecode.PixLab").effectiveDeviceID
        XCTAssertNotEqual(trax, pix)
        XCTAssertNotEqual(trax, vendor, "the raw vendor id is what an unscoped app sends")
        XCTAssertNotEqual(pix, vendor)
        XCTAssertEqual(trax, ClientInfo.test(deviceID: vendor, app: "dev.scalecode.TraxLab").effectiveDeviceID,
                       "stable across launches")
    }

    func testScopingIsIdempotentAndCanBeDisabled() {
        var info = ClientInfo.test(deviceID: "V:dev.scalecode.TestLab", app: "dev.scalecode.TestLab")
        XCTAssertEqual(info.effectiveDeviceID, "V:dev.scalecode.TestLab", "already scoped: not doubled")

        info = ClientInfo.test(deviceID: "V", app: nil)
        XCTAssertEqual(info.effectiveDeviceID, "V", "no app identifier: sent as given")

        info = ClientInfo.test(deviceID: "V", app: "dev.scalecode.TestLab")
        info.scopesDeviceIDToApp = false
        XCTAssertEqual(info.effectiveDeviceID, "V")
    }

    /// The default app identifier is the running bundle's — existing apps
    /// that build ClientInfo with the raw vendor id get scoping for free.
    func testExistingInitializerScopesByDefault() {
        let info = ClientInfo(
            protocolVersion: "0.1.0", userAgent: "TraxLab/1.0 iOS", appBuild: "1", language: "en",
            platform: "ios", timeZone: "UTC", deviceID: "VENDOR"
        )
        XCTAssertEqual(info.appIdentifier, Bundle.main.bundleIdentifier)
        if let bundleID = Bundle.main.bundleIdentifier {
            XCTAssertEqual(info.effectiveDeviceID, "VENDOR:" + bundleID)
        }
    }

    func testScopedDeviceIDFitsServerColumns() {
        let longBundle = String(repeating: "a", count: 155)  // Apple's bundle id limit
        let dev = ClientInfo.test(deviceID: UUID().uuidString, app: longBundle).effectiveDeviceID!
        XCTAssertLessThanOrEqual(dev.count, 255, "device_tokens.device_id is varchar(255)")
    }

    func testPersistedDeviceIDIsStablePerInstall() {
        let suite = "MvAuthTests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let first = ClientInfo.persistedDeviceID(defaults: defaults)
        XCTAssertEqual(ClientInfo.persistedDeviceID(defaults: defaults), first)
        XCTAssertNotNil(UUID(uuidString: first))
        let other = UserDefaults(suiteName: suite + ".other")!
        defer { other.removePersistentDomain(forName: suite + ".other") }
        XCTAssertNotEqual(ClientInfo.persistedDeviceID(defaults: other), first)
    }

    @MainActor
    func testCurrentAlwaysHasADeviceID() {
        let info = ClientInfo.current(appName: "Demo")
        XCTAssertNotNil(info.effectiveDeviceID)
        XCTAssertTrue(info.userAgent.hasPrefix("Demo/"))
    }

    // MARK: Expiry parsing (Go time.Time JSON)

    func testParsesGoNanosecondTimestamps() {
        let date = ExpiryParser.parse("2026-11-26T15:04:05.123456789Z")!
        XCTAssertEqual(date.timeIntervalSince1970, 1_795_705_445.123456789, accuracy: 1e-6)
    }

    func testParsesEveryFractionLengthGoProduces() {
        let base: TimeInterval = 1_795_705_445
        XCTAssertEqual(ExpiryParser.parse("2026-11-26T15:04:05Z")!.timeIntervalSince1970, base)
        XCTAssertEqual(ExpiryParser.parse("2026-11-26T15:04:05.5Z")!.timeIntervalSince1970, base + 0.5, accuracy: 5e-7)
        XCTAssertEqual(ExpiryParser.parse("2026-11-26T15:04:05.123Z")!.timeIntervalSince1970, base + 0.123, accuracy: 5e-7)
        XCTAssertEqual(ExpiryParser.parse("2026-11-26T15:04:05.000001Z")!.timeIntervalSince1970, base + 0.000001, accuracy: 5e-7)
    }

    func testParsesNumericOffsets() {
        // A server whose clock isn't UTC encodes its local offset.
        let utc = ExpiryParser.parse("2026-11-26T15:04:05.25Z")!
        XCTAssertEqual(ExpiryParser.parse("2026-11-26T09:04:05.25-06:00"), utc)
        XCTAssertEqual(ExpiryParser.parse("2026-11-26T20:34:05.25+05:30"), utc)
        XCTAssertEqual(ExpiryParser.parse("2026-11-26t15:04:05.25z"), utc)
    }

    func testRoundTripsGoEncoder() {
        for offset in [0, -21_600, 19_800] {
            let date = GoTime.sample(86_400)
            let parsed = ExpiryParser.parse(GoTime.format(date, offsetSeconds: offset))!
            XCTAssertEqual(parsed.timeIntervalSince1970, date.timeIntervalSince1970, accuracy: 1e-6, "offset \(offset)")
        }
    }

    func testAcceptsUnixSeconds() {
        XCTAssertEqual(ExpiryParser.parse(1_795_705_445)?.timeIntervalSince1970, 1_795_705_445)
        XCTAssertEqual(ExpiryParser.parse(1_795_705_445.5)?.timeIntervalSince1970, 1_795_705_445.5)
    }

    func testRejectsGarbageTimestamps() {
        let bad: [Any?] = [
            nil, true, false, 0, -5, "", "tomorrow", "2026-11-26", "2026-11-26T15:04:05",
            "2026-11-26T15:04:05.Z", "2026-11-26T15:04:05.1234567890Z", "2026-11-26T15:04:05.12a4Z",
            "2026-13-40T99:99:99Z", ["2026-11-26T15:04:05Z"], Double.nan, Double.infinity,
        ]
        for value in bad {
            XCTAssertNil(ExpiryParser.parse(value), "\(String(describing: value))")
        }
    }

    // MARK: Error classification

    func testErrorClassification() {
        XCTAssertTrue(MvAuthError.refreshTokenExpired.requiresReauth)
        XCTAssertTrue(MvAuthError.serverError(code: 403, text: nil).requiresReauth)
        XCTAssertFalse(MvAuthError.serverError(code: 401, text: "token expired").requiresReauth)
        XCTAssertTrue(MvAuthError.serverError(code: 401, text: "token expired").isAccessTokenExpired)
        XCTAssertFalse(MvAuthError.serverError(code: 400, text: "missing refresh token").requiresReauth)
        XCTAssertFalse(MvAuthError.serverError(code: 400, text: nil).isTransient)
        for transient: MvAuthError in [.timeout, .connectionFailed("x"), .connectionClosed(code: 1006, reason: ""),
                                       .serverError(code: 429, text: nil), .serverError(code: 503, text: nil)] {
            XCTAssertTrue(transient.isTransient, "\(transient)")
            XCTAssertFalse(transient.requiresReauth, "\(transient)")
        }
        for other: MvAuthError in [.malformedResponse("x"), .handshakeFailed(reason: "x"), .underlying("x")] {
            XCTAssertFalse(other.isTransient, "\(other)")
            XCTAssertFalse(other.requiresReauth, "\(other)")
        }
    }
}
