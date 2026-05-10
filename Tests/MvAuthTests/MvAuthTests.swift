import XCTest
@testable import MvAuth

final class MvAuthTests: XCTestCase {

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

    func testClientInfoHandshakeDict() {
        let info = ClientInfo(
            userAgent: "Test/1.0 ios",
            appBuild: "42",
            language: "en",
            platform: "ios",
            timeZone: "America/Chicago",
            deviceID: "DEVICE-1234"
        )
        let dict = info.handshakeDict(sessionID: nil)
        XCTAssertEqual(dict["ver"] as? String, "0.1.0")
        XCTAssertEqual(dict["ua"] as? String, "Test/1.0 ios")
        XCTAssertEqual(dict["clientBuild"] as? String, "42")
        XCTAssertEqual(dict["lang"] as? String, "en")
        XCTAssertEqual(dict["platform"] as? String, "ios")
        XCTAssertEqual(dict["tz"] as? String, "America/Chicago")
        XCTAssertEqual(dict["dev"] as? String, "DEVICE-1234")
        XCTAssertNil(dict["sid"])

        let dictWithSid = info.handshakeDict(sessionID: "sess-1")
        XCTAssertEqual(dictWithSid["sid"] as? String, "sess-1")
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
        let dict = info.handshakeDict(sessionID: nil)
        XCTAssertNil(dict["dev"])
    }
}
