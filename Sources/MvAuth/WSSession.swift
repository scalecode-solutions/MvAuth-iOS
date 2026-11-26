import Foundation
import Synchronization

/// Internal: one mvServer `ctrl` reply, stripped of its envelope.
///
/// mvServer answers every client message with `{"ctrl":{id,code,text,params,ts}}`
/// (`wire/types_server.go` `MsgServerCtrl`). `params` is `{}` when absent.
///
/// The reply crosses from the socket's read loop to whoever sent the
/// message, so it holds `params` as JSON bytes (Sendable) and hands out a
/// fresh dictionary on each read.
struct CtrlReply: Sendable {
    let id: String
    let code: Int?
    let text: String?
    let paramsJSON: Data

    var params: [String: Any] {
        (try? JSONSerialization.jsonObject(with: paramsJSON)) as? [String: Any] ?? [:]
    }
}

/// Internal: one short-lived WebSocket session used by `MvAuthClient`.
///
/// Pairs each outgoing message with the `ctrl` reply carrying the same `id`.
///
/// Guarantees (each pinned by a test):
/// - The waiter is registered *before* the frame is sent, so a reply can
///   never arrive "too early" and be dropped.
/// - Every `send` finishes with exactly one outcome: the reply, `.timeout`,
///   a send failure, the socket closing, or the caller's cancellation —
///   whichever happens first. Nothing waits forever. (mvServer pings every
///   60 s and URLSession answers automatically, so a silent server would
///   otherwise keep a stuck request alive indefinitely.)
/// - Once the socket has failed or been closed, every later `send` fails
///   immediately with that same error.
/// - Only `ctrl` frames are matched. Presence pushes, data frames, garbage
///   and replies to unknown ids are ignored.
final class WSSession: Sendable {
    private struct Waiter: Sendable {
        let continuation: CheckedContinuation<CtrlReply, Error>
        let timeoutTask: Task<Void, Never>
    }

    private struct State {
        var pending: [String: Waiter] = [:]
        var terminalError: MvAuthError?
        var readTask: Task<Void, Never>?
        var started = false
    }

    private let transport: WSTransport
    private let timeout: TimeInterval
    private let state = Mutex(State())

    init(transport: WSTransport, timeout: TimeInterval) {
        self.transport = transport
        self.timeout = timeout
    }

    deinit {
        state.withLock { $0.readTask }?.cancel()
    }

    /// Start the connection and the read loop. The first `send` is queued by
    /// the transport until the upgrade completes; an upgrade failure surfaces
    /// through the read loop (or the send) as `.connectionFailed`.
    func start() {
        let first = state.withLock { state -> Bool in
            guard !state.started else { return false }
            state.started = true
            return true
        }
        guard first else { return }

        transport.resume()
        let transport = self.transport
        let task = Task { [weak self] in
            while !Task.isCancelled {
                let text: String
                do {
                    text = try await transport.receive()
                } catch {
                    self?.terminate(Self.socketError(error, transport: transport))
                    return
                }
                guard let self else { return }
                self.handleIncoming(text)
            }
        }
        state.withLock { $0.readTask = task }
    }

    /// Close the socket and fail anything still waiting. Idempotent.
    func close() {
        terminate(.connectionClosed(code: 1001, reason: "session closed"))
        transport.cancel()
        let task = state.withLock { state in
            defer { state.readTask = nil }
            return state.readTask
        }
        task?.cancel()
    }

    /// Send `message` and wait for the `ctrl` reply with the same `id`.
    func send(_ message: [String: Any]) async throws -> CtrlReply {
        guard let id = message["id"] as? String, !id.isEmpty else {
            throw MvAuthError.malformedResponse("outgoing message missing id")
        }
        let text: String
        do {
            let data = try JSONSerialization.data(withJSONObject: message)
            text = String(decoding: data, as: UTF8.self)
        } catch {
            throw MvAuthError.underlying(String(describing: error))
        }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<CtrlReply, Error>) in
                let refusal = state.withLock { state -> (any Error)? in
                    if let terminalError = state.terminalError { return terminalError }
                    // Checked under the lock: a cancellation that lands after this
                    // check runs `onCancel`, which blocks on the lock and then
                    // finds the waiter registered below.
                    if Task.isCancelled { return CancellationError() }
                    if state.pending[id] != nil {
                        return MvAuthError.malformedResponse("duplicate outgoing message id")
                    }
                    let timeoutTask = Task { [weak self, timeout] in
                        try? await Task.sleep(nanoseconds: UInt64(max(timeout, 0) * 1_000_000_000))
                        guard !Task.isCancelled else { return }
                        self?.resolve(id, with: .failure(MvAuthError.timeout))
                    }
                    state.pending[id] = Waiter(continuation: cont, timeoutTask: timeoutTask)
                    return nil
                }
                if let refusal {
                    cont.resume(throwing: refusal)
                    return
                }

                let transport = self.transport
                Task { [weak self] in
                    do {
                        try await transport.send(text)
                    } catch {
                        self?.resolve(id, with: .failure(Self.socketError(error, transport: transport)))
                    }
                }
            }
        } onCancel: { [weak self] in
            self?.resolve(id, with: .failure(CancellationError()))
        }
    }

    // MARK: - Internals

    /// Finish the waiter for `id`, if it is still waiting. Removal under the
    /// lock is what makes "exactly one outcome" hold: whoever removes the
    /// waiter resumes it; everyone else finds nothing.
    private func resolve(_ id: String, with result: Result<CtrlReply, Error>) {
        let waiter = state.withLock { $0.pending.removeValue(forKey: id) }
        guard let waiter else { return }
        waiter.timeoutTask.cancel()
        waiter.continuation.resume(with: result)
    }

    /// Mark the session dead and fail every waiter with `error`. The first
    /// terminal error wins and is what later sends see.
    private func terminate(_ error: MvAuthError) {
        let (finalError, waiters) = state.withLock { state in
            if state.terminalError == nil { state.terminalError = error }
            defer { state.pending.removeAll() }
            return (state.terminalError ?? error, Array(state.pending.values))
        }
        for waiter in waiters {
            waiter.timeoutTask.cancel()
            waiter.continuation.resume(throwing: finalError)
        }
    }

    private func handleIncoming(_ text: String) {
        guard let reply = Self.parseCtrl(text) else { return }
        resolve(reply.id, with: .success(reply))
    }

    /// Parse a frame into a `CtrlReply`, or nil for anything that is not a
    /// `ctrl` frame with a string id.
    static func parseCtrl(_ text: String) -> CtrlReply? {
        guard let data = text.data(using: .utf8),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let ctrl = obj["ctrl"] as? [String: Any],
              let id = ctrl["id"] as? String, !id.isEmpty
        else { return nil }
        let params = ctrl["params"] as? [String: Any] ?? [:]
        guard let paramsJSON = try? JSONSerialization.data(withJSONObject: params) else { return nil }
        return CtrlReply(
            id: id,
            code: intValue(ctrl["code"]),
            text: ctrl["text"] as? String,
            paramsJSON: paramsJSON
        )
    }

    /// JSON integers only — rejects booleans and strings, which `as? Int`
    /// would otherwise coerce through NSNumber.
    private static func intValue(_ raw: Any?) -> Int? {
        guard let n = raw as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        let d = n.doubleValue
        guard d == d.rounded(), abs(d) < 1e9 else { return nil }
        return n.intValue
    }

    private static func socketError(_ error: Error, transport: WSTransport) -> MvAuthError {
        if let e = error as? MvAuthError { return e }
        if let info = transport.closeInfo {
            return .connectionClosed(code: info.code, reason: info.reason)
        }
        return .connectionFailed(String(describing: error))
    }
}
