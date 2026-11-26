import Foundation

/// Internal: parses the expiry timestamps mvServer sends.
///
/// mvServer puts Go `time.Time` values straight into JSON, which Go encodes
/// as RFC 3339 with up to **nine** fractional digits and trailing zeros
/// trimmed: `2026-11-26T15:04:05.123456789Z`, `2026-11-26T15:04:05Z`, or with
/// a numeric offset like `-06:00` when the server's clock isn't UTC.
/// `ISO8601DateFormatter` handles at most millisecond precision reliably, so
/// the fraction is split off and added back as a `TimeInterval`.
enum ExpiryParser {
    static func parse(_ raw: Any?) -> Date? {
        switch raw {
        case let s as String:
            return parseRFC3339(s)
        case let n as NSNumber where CFGetTypeID(n) != CFBooleanGetTypeID():
            let seconds = n.doubleValue
            guard seconds.isFinite, seconds > 0 else { return nil }
            return Date(timeIntervalSince1970: seconds)
        default:
            return nil
        }
    }

    static func parseRFC3339(_ s: String) -> Date? {
        // Split "<date>T<time>[.<fraction>]<zone>".
        guard let tIndex = s.firstIndex(where: { $0 == "T" || $0 == "t" }) else { return nil }
        let afterT = s[s.index(after: tIndex)...]
        guard let zoneStart = afterT.firstIndex(where: { $0 == "Z" || $0 == "z" || $0 == "+" || $0 == "-" }) else {
            return nil
        }
        let clock = afterT[..<zoneStart]
        let zone = afterT[zoneStart...]

        var whole = clock
        var fraction: TimeInterval = 0
        if let dot = clock.firstIndex(of: ".") {
            let digits = clock[clock.index(after: dot)...]
            guard !digits.isEmpty, digits.count <= 9, digits.allSatisfy(\.isASCIIDigit),
                  let value = Double("0." + digits) else { return nil }
            fraction = value
            whole = clock[..<dot]
        }

        let normalized = String(s[..<tIndex]) + "T" + whole + zone.uppercased()
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        guard let base = formatter.date(from: normalized) else { return nil }
        return base.addingTimeInterval(fraction)
    }
}

private extension Character {
    var isASCIIDigit: Bool { ("0"..."9").contains(self) }
}
