import Foundation

/// Internal: the raw text-frame socket `WSSession` runs over.
///
/// Production uses `URLSessionWSTransport`; tests substitute a scripted
/// stand-in for mvServer so the request/response machinery can be driven
/// through timeouts, dropped sockets and hostile frames deterministically.
protocol WSTransport: AnyObject, Sendable {
    /// Begin the connection (HTTP upgrade). Must not block.
    func resume()
    /// Send one text frame.
    func send(_ text: String) async throws
    /// Receive the next text frame. Throws when the socket closes or fails.
    /// Called from a single read loop only.
    func receive() async throws -> String
    /// Tear the socket down. Idempotent.
    func cancel()
    /// The close code/reason if the peer closed the socket, else nil.
    var closeInfo: (code: Int, reason: String)? { get }
}

/// `URLSessionWebSocketTask`-backed transport.
final class URLSessionWSTransport: WSTransport, @unchecked Sendable {
    private let task: URLSessionWebSocketTask

    init(session: URLSession, url: URL) {
        self.task = session.webSocketTask(with: url)
    }

    func resume() { task.resume() }

    func send(_ text: String) async throws {
        try await task.send(.string(text))
    }

    func receive() async throws -> String {
        switch try await task.receive() {
        case .string(let s): return s
        case .data(let d): return String(decoding: d, as: UTF8.self)
        @unknown default: return ""
        }
    }

    func cancel() { task.cancel(with: .goingAway, reason: nil) }

    var closeInfo: (code: Int, reason: String)? {
        guard task.closeCode != .invalid else { return nil }
        let reason = task.closeReason.map { String(decoding: $0, as: UTF8.self) } ?? ""
        return (task.closeCode.rawValue, reason)
    }
}
