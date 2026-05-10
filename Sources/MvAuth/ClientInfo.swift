import Foundation

#if canImport(UIKit)
import UIKit
#endif

/// Metadata sent in the `hi` handshake to mvServer.
///
/// mvServer uses these fields for analytics, per-device token tracking, and
/// session resumption. The values aren't validated server-side, but be honest
/// — they end up in mvServer's auth event log.
public struct ClientInfo: Sendable, Equatable {
    public var protocolVersion: String   // mvServer wire-protocol version (currently "0.1.0")
    public var userAgent: String         // e.g. "Clingy/1.4.2 iOS"
    public var appBuild: String          // e.g. "127" (CFBundleVersion)
    public var language: String          // BCP-47 like "en"
    public var platform: String          // "ios", "ipados", "macos"
    public var timeZone: String          // IANA tz id, "America/Chicago"
    public var deviceID: String?         // identifierForVendor on iOS, nil otherwise

    public init(
        protocolVersion: String = "0.1.0",
        userAgent: String,
        appBuild: String,
        language: String,
        platform: String,
        timeZone: String,
        deviceID: String?
    ) {
        self.protocolVersion = protocolVersion
        self.userAgent = userAgent
        self.appBuild = appBuild
        self.language = language
        self.platform = platform
        self.timeZone = timeZone
        self.deviceID = deviceID
    }

    /// Convenience that pulls reasonable defaults from the running app.
    /// - Parameter appName: short name used in the user-agent string, e.g. "MinimalDemo"
    public static func current(appName: String) -> ClientInfo {
        let bundle = Bundle.main
        let version = bundle.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0"
        let build = bundle.infoDictionary?["CFBundleVersion"] as? String ?? "unknown"
        let language = Locale.current.language.languageCode?.identifier ?? "en"
        let tz = TimeZone.current.identifier

        var platform = "macos"
        var deviceID: String? = nil
        #if canImport(UIKit)
        platform = UIDevice.current.systemName.lowercased()
        deviceID = UIDevice.current.identifierForVendor?.uuidString
        #endif

        return ClientInfo(
            userAgent: "\(appName)/\(version) \(platform)",
            appBuild: build,
            language: language,
            platform: platform,
            timeZone: tz,
            deviceID: deviceID
        )
    }

    /// Serialized into the dictionary mvServer expects under `hi`.
    func handshakeDict(sessionID: String?) -> [String: Any] {
        var dict: [String: Any] = [
            "ver": protocolVersion,
            "ua": userAgent,
            "lang": language,
            "clientBuild": appBuild,
            "platform": platform,
            "tz": timeZone
        ]
        if let deviceID { dict["dev"] = deviceID }
        if let sessionID { dict["sid"] = sessionID }
        return dict
    }
}
