import Foundation
@testable import MvAuth

/// A scripted socket. Whatever the client sends goes to `handler`, which can
/// push frames back, close the socket, throw (a failed send), or do nothing
/// (a silent server).
final class FakeTransport: WSTransport, @unchecked Sendable {
    typealias Handler = @Sendable (_ message: [String: Any], _ socket: FakeTransport) throws -> Void

    private let lock = NSLock()
    private let continuation: AsyncThrowingStream<String, Error>.Continuation
    private var iterator: AsyncThrowingStream<String, Error>.AsyncIterator
    private var handler: Handler
    private var _sent: [[String: Any]] = []
    private var _closeInfo: (code: Int, reason: String)?
    private var _cancelled = false
    private var _resumed = false

    init(handler: @escaping Handler = { _, _ in }) {
        let (stream, continuation) = AsyncThrowingStream.makeStream(of: String.self)
        self.continuation = continuation
        self.iterator = stream.makeAsyncIterator()
        self.handler = handler
    }

    func setHandler(_ handler: @escaping Handler) {
        lock.lock(); self.handler = handler; lock.unlock()
    }

    // MARK: WSTransport

    func resume() { lock.lock(); _resumed = true; lock.unlock() }

    func send(_ text: String) async throws {
        let message = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any] ?? [:]
        let handler = lock.withLock {
            _sent.append(message)
            return self.handler
        }
        try handler(message, self)
    }

    func receive() async throws -> String {
        guard let next = try await iterator.next() else {
            throw URLError(.networkConnectionLost)
        }
        return next
    }

    func cancel() {
        lock.lock(); _cancelled = true; lock.unlock()
        continuation.finish(throwing: URLError(.cancelled))
    }

    var closeInfo: (code: Int, reason: String)? {
        lock.lock(); defer { lock.unlock() }
        return _closeInfo
    }

    // MARK: Test controls

    var sent: [[String: Any]] { lock.lock(); defer { lock.unlock() }; return _sent }
    var isCancelled: Bool { lock.lock(); defer { lock.unlock() }; return _cancelled }
    var isResumed: Bool { lock.lock(); defer { lock.unlock() }; return _resumed }

    /// Push a raw frame to the client.
    func push(_ text: String) { continuation.yield(text) }

    /// Push a JSON object frame to the client.
    func push(json: [String: Any]) {
        let data = try! JSONSerialization.data(withJSONObject: json)
        push(String(decoding: data, as: UTF8.self))
    }

    /// Push a `ctrl` reply, shaped like mvServer's `wire.CtrlSuccess`/`CtrlError`.
    func reply(to id: String, code: Int, text: String? = nil, params: [String: Any]? = nil) {
        var ctrl: [String: Any] = ["id": id, "code": code, "ts": GoTime.format(Date())]
        ctrl["text"] = text ?? (code == 200 ? "ok" : nil)
        if let params { ctrl["params"] = params }
        push(json: ["ctrl": ctrl])
    }

    /// The server closes the socket with a close frame.
    func closeFromServer(code: Int, reason: String) {
        lock.lock(); _closeInfo = (code, reason); lock.unlock()
        continuation.finish(throwing: URLError(.networkConnectionLost))
    }

    /// The connection dies without a close frame.
    func fail(_ error: Error = URLError(.networkConnectionLost)) {
        continuation.finish(throwing: error)
    }
}

/// Go's `time.Time` JSON encoding: RFC 3339, up to nine fractional digits,
/// trailing zeros trimmed (`time.RFC3339Nano`).
enum GoTime {
    static func format(_ date: Date, offsetSeconds: Int = 0) -> String {
        let shifted = date.addingTimeInterval(TimeInterval(offsetSeconds))
        let whole = floor(shifted.timeIntervalSince1970)
        var nanos = Int(((shifted.timeIntervalSince1970 - whole) * 1e9).rounded())
        var wholeDate = Date(timeIntervalSince1970: whole)
        if nanos >= 1_000_000_000 { nanos -= 1_000_000_000; wholeDate = wholeDate.addingTimeInterval(1) }

        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "yyyy-MM-dd'T'HH:mm:ss"
        var s = f.string(from: wholeDate)
        if nanos > 0 {
            var frac = String(format: "%09d", nanos)
            while frac.hasSuffix("0") { frac.removeLast() }
            s += "." + frac
        }
        if offsetSeconds == 0 { return s + "Z" }
        let sign = offsetSeconds < 0 ? "-" : "+"
        let a = abs(offsetSeconds)
        return s + String(format: "%@%02d:%02d", sign, a / 3600, (a % 3600) / 60)
    }

    /// A date with a nanosecond-ish fraction, so tests exercise all nine digits.
    static func sample(_ offsetFromNow: TimeInterval) -> Date {
        let base = floor(Date().timeIntervalSince1970 + offsetFromNow)
        return Date(timeIntervalSince1970: base + 0.123456789)
    }
}
