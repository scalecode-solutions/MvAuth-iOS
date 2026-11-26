import Foundation
import Synchronization
@testable import MvAuth

/// A scripted socket. Whatever the client sends goes to `handler`, which can
/// push frames back, close the socket, throw (a failed send), or do nothing
/// (a silent server).
///
/// Frames the server pushes wait in an inbox until the client's single read
/// loop asks for them; once the socket ends, the inbox drains first and then
/// every read throws the end (like `AsyncThrowingStream.finish(throwing:)`).
final class FakeTransport: WSTransport {
    typealias Handler = @Sendable (_ message: [String: Any], _ socket: FakeTransport) throws -> Void

    private struct State {
        var handler: Handler
        var sentTexts: [String] = []
        var closeInfo: (code: Int, reason: String)?
        var cancelled = false
        var resumed = false
        var inbox: [String] = []
        var end: (any Error)?
        var reader: CheckedContinuation<String, Error>?
    }

    private let state: Mutex<State>

    init(handler: @escaping Handler = { _, _ in }) {
        state = Mutex(State(handler: handler))
    }

    func setHandler(_ handler: @escaping Handler) {
        state.withLock { $0.handler = handler }
    }

    // MARK: WSTransport

    func resume() { state.withLock { $0.resumed = true } }

    func send(_ text: String) async throws {
        let handler = state.withLock { state in
            state.sentTexts.append(text)
            return state.handler
        }
        try handler(Self.object(text), self)
    }

    func receive() async throws -> String {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<String, Error>) in
                let ready = state.withLock { state -> Result<String, Error>? in
                    if !state.inbox.isEmpty { return .success(state.inbox.removeFirst()) }
                    if Task.isCancelled { state.end = state.end ?? URLError(.networkConnectionLost) }
                    if let end = state.end { return .failure(end) }
                    state.reader = cont
                    return nil
                }
                if let ready { cont.resume(with: ready) }
            }
        } onCancel: {
            // A cancelled read ends the stream, as AsyncThrowingStream's does.
            finish(URLError(.networkConnectionLost))
        }
    }

    func cancel() {
        state.withLock { $0.cancelled = true }
        finish(URLError(.cancelled))
    }

    var closeInfo: (code: Int, reason: String)? {
        state.withLock { $0.closeInfo }
    }

    // MARK: Test controls

    var sent: [[String: Any]] { state.withLock { $0.sentTexts }.map(Self.object) }
    var isCancelled: Bool { state.withLock { $0.cancelled } }
    var isResumed: Bool { state.withLock { $0.resumed } }

    /// Push a raw frame to the client.
    func push(_ text: String) {
        let reader = state.withLock { state -> CheckedContinuation<String, Error>? in
            guard state.end == nil else { return nil }   // dropped after the end
            if let reader = state.reader {
                state.reader = nil
                return reader
            }
            state.inbox.append(text)
            return nil
        }
        reader?.resume(returning: text)
    }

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
        state.withLock { $0.closeInfo = (code, reason) }
        finish(URLError(.networkConnectionLost))
    }

    /// The connection dies without a close frame.
    func fail(_ error: Error = URLError(.networkConnectionLost)) {
        finish(error)
    }

    /// End the stream: the first end wins; a waiting read gets it unless
    /// frames are still queued.
    private func finish(_ error: any Error) {
        let (reader, end) = state.withLock { state -> (CheckedContinuation<String, Error>?, any Error) in
            if state.end == nil { state.end = error }
            let end = state.end ?? error
            guard state.inbox.isEmpty, let reader = state.reader else { return (nil, end) }
            state.reader = nil
            return (reader, end)
        }
        reader?.resume(throwing: end)
    }

    private static func object(_ text: String) -> [String: Any] {
        (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any] ?? [:]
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
