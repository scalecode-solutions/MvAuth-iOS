import Foundation

#if canImport(UIKit)
import UIKit
#endif

/// Metadata sent in the `hi` handshake to mvServer.
///
/// mvServer stores these on the session (`realtime/session.go` `SetClientInfo`)
/// and writes `ua`/`clientBuild` onto the user's row at login. `ver` is read
/// but not validated. Be honest — the values end up in mvServer's auth event
/// log.
///
/// ## Device ID scoping
///
/// mvServer treats `(user, dev)` as **one device with one session**:
///
/// - a password login revokes every refresh token for that user + device,
/// - a token login keeps only the newest token family for that device,
/// - a device-scoped `logout` revokes that device's refresh tokens *and*
///   deletes its push registration.
///
/// On iOS, `identifierForVendor` is identical for every app signed by the
/// same team, so every app the team ships shares it. Sending it raw makes those
/// apps revoke each other's sessions. So by default the handshake sends
/// `"<deviceID>:<appIdentifier>"`, which is stable per app per device and
/// distinct between apps. Set `scopesDeviceIDToApp = false` only if the app
/// is meant to share a server-side device identity with another app.
public struct ClientInfo: Sendable, Equatable {
    public var protocolVersion: String   // mvServer wire-protocol version (currently "0.1.0")
    public var userAgent: String         // e.g. "MyApp/1.4.2 iOS"
    public var appBuild: String          // e.g. "127" (CFBundleVersion)
    public var language: String          // BCP-47 like "en"
    public var platform: String          // "ios", "ipados", "macos"
    public var timeZone: String          // IANA tz id, "America/Chicago"
    public var deviceID: String?         // base device id; see "Device ID scoping"
    /// Suffix used to scope `deviceID` to this app. Defaults to the main
    /// bundle identifier.
    public var appIdentifier: String?
    /// When true (the default), the handshake sends `deviceID` scoped to
    /// `appIdentifier`. See "Device ID scoping".
    public var scopesDeviceIDToApp: Bool

    public init(
        protocolVersion: String = "0.1.0",
        userAgent: String,
        appBuild: String,
        language: String,
        platform: String,
        timeZone: String,
        deviceID: String?,
        appIdentifier: String? = Bundle.main.bundleIdentifier,
        scopesDeviceIDToApp: Bool = true
    ) {
        self.protocolVersion = protocolVersion
        self.userAgent = userAgent
        self.appBuild = appBuild
        self.language = language
        self.platform = platform
        self.timeZone = timeZone
        self.deviceID = deviceID
        self.appIdentifier = appIdentifier
        self.scopesDeviceIDToApp = scopesDeviceIDToApp
    }

    /// The device id mvServer will see as `dev`, or nil when there is none.
    public var effectiveDeviceID: String? {
        guard let deviceID, !deviceID.isEmpty else { return nil }
        guard scopesDeviceIDToApp, let app = appIdentifier, !app.isEmpty else { return deviceID }
        let suffix = ":" + app
        return deviceID.hasSuffix(suffix) ? deviceID : deviceID + suffix
    }

    /// Convenience that pulls reasonable defaults from the running app.
    ///
    /// The base device id is `identifierForVendor` on iOS. Where there is
    /// none (macOS, or iOS before first unlock), a random id is generated
    /// once and kept in `UserDefaults`, so the app always identifies as the
    /// same device. Without one, every token login on mvServer would mint a
    /// new, never-used refresh token.
    /// - Parameter appName: short name used in the user-agent string, e.g. "MinimalDemo"
    @MainActor
    public static func current(appName: String) -> ClientInfo {
        let bundle = Bundle.main
        let version = bundle.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0"
        let build = bundle.infoDictionary?["CFBundleVersion"] as? String ?? "unknown"
        let language = Locale.current.language.languageCode?.identifier ?? "en"
        let tz = TimeZone.current.identifier

        var platform = "macos"
        var vendorID: String? = nil
        #if canImport(UIKit)
        platform = UIDevice.current.systemName.lowercased()
        vendorID = UIDevice.current.identifierForVendor?.uuidString
        #endif

        return ClientInfo(
            userAgent: "\(appName)/\(version) \(platform)",
            appBuild: build,
            language: language,
            platform: platform,
            timeZone: tz,
            deviceID: vendorID ?? persistedDeviceID()
        )
    }

    static let persistedDeviceIDKey = "MvAuth.deviceID"

    /// A random device id generated once per app install and kept in
    /// `defaults`.
    static func persistedDeviceID(defaults: UserDefaults = .standard) -> String {
        if let existing = defaults.string(forKey: persistedDeviceIDKey), !existing.isEmpty {
            return existing
        }
        let fresh = UUID().uuidString
        defaults.set(fresh, forKey: persistedDeviceIDKey)
        return fresh
    }

    /// Serialized into the dictionary mvServer expects under `hi`
    /// (`wire/types_client.go` `MsgClientHi`).
    func handshakeDict(sessionID: String?) -> [String: Any] {
        var dict: [String: Any] = [
            "ver": protocolVersion,
            "ua": userAgent,
            "lang": language,
            "clientBuild": appBuild,
            "platform": platform,
            "tz": timeZone
        ]
        if let dev = effectiveDeviceID { dict["dev"] = dev }
        if let sessionID, !sessionID.isEmpty { dict["sid"] = sessionID }
        return dict
    }
}
