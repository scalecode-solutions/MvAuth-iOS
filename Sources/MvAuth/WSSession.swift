import Foundation

/// Internal: one-shot WebSocket session used by `MvAuthClient`.
///
/// Wraps `URLSessionWebSocketTask`, runs a single read loop, and pairs
/// outgoing messages with their responses by the `id` field that mvServer
/// echoes back on every `ctrl` reply.
actor WSSession {
    private let serverURL: URL
    private let urlSession: URLSession
    private let timeout: TimeInterval

    private var task: URLSessionWebSocketTask?
    private var pending: [String: CheckedContinuation<[String: Any], Error>] = [:]
    private var readTask: Task<Void, Never>?
    private var closed = false

    init(serverURL: URL, urlSession: URLSession, timeout: TimeInterval) {
        self.serverURL = serverURL
        self.urlSession = urlSession
        self.timeout = timeout
    }

    func connect() async throws {
        let task = urlSession.webSocketTask(with: serverURL)
        self.task = task
        task.resume()
        startReadLoop()
        // We don't wait for an explicit "open" event — URLSessionWebSocketTask
        // queues the first send until the upgrade completes. If the upgrade
        // fails the read loop will surface the error via the next send's
        // continuation.
    }

    func close() {
        guard !closed else { return }
        closed = true
        task?.cancel(with: .goingAway, reason: nil)
        readTask?.cancel()
        // Fail any pending continuations so callers don't hang.
        for (_, cont) in pending {
            cont.resume(throwing: MvAuthError.connectionClosed(code: 1001, reason: "session closed"))
        }
        pending.removeAll()
    }

    /// Send a message and await the matching `ctrl` reply (matched by `id`).
    func send(_ message: [String: Any]) async throws -> [String: Any] {
        guard let task else { throw MvAuthError.connectionFailed("no socket") }
        guard let id = message["id"] as? String else {
            throw MvAuthError.malformedResponse("outgoing message missing id")
        }

        let bodyData: Data
        do {
            bodyData = try JSONSerialization.data(withJSONObject: message)
        } catch {
            throw MvAuthError.underlying(String(describing: error))
        }
        guard let bodyString = String(data: bodyData, encoding: .utf8) else {
            throw MvAuthError.malformedResponse("non-utf8 outgoing payload")
        }

        // Park a continuation under the message id, then send.
        return try await withThrowingTaskGroup(of: [String: Any].self) { group in
            // Continuation-based wait for response.
            group.addTask { [self] in
                try await withCheckedThrowingContinuation { cont in
                    Task { await self.parkContinuation(id: id, cont: cont) }
                }
            }
            // Timeout watchdog.
            group.addTask { [timeout] in
                try await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
                throw MvAuthError.timeout
            }
            // Issue the send (in the same scope, runs concurrently).
            do {
                try await task.send(.string(bodyString))
            } catch {
                throw MvAuthError.underlying(String(describing: error))
            }

            let result = try await group.next()!
            group.cancelAll()
            return result
        }
    }

    // MARK: - Internals

    private func parkContinuation(id: String, cont: CheckedContinuation<[String: Any], Error>) {
        if closed {
            cont.resume(throwing: MvAuthError.connectionClosed(code: 1001, reason: "session closed"))
            return
        }
        pending[id] = cont
    }

    private func startReadLoop() {
        guard let task else { return }
        readTask = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    let msg = try await task.receive()
                    let text: String
                    switch msg {
                    case .string(let s): text = s
                    case .data(let d): text = String(data: d, encoding: .utf8) ?? ""
                    @unknown default: continue
                    }
                    await self?.handleIncoming(text)
                } catch {
                    await self?.failAll(error: error)
                    return
                }
            }
        }
    }

    private func handleIncoming(_ text: String) {
        guard let data = text.data(using: .utf8),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else { return }

        // mvServer wraps replies under "ctrl" — we strip that for callers,
        // matching the pattern Clingy's WebSocketManager already uses.
        let payload: [String: Any]
        if let ctrl = obj["ctrl"] as? [String: Any] {
            payload = ctrl
        } else {
            payload = obj
        }

        guard let id = payload["id"] as? String,
              let cont = pending.removeValue(forKey: id) else {
            // Unsolicited messages (server-initiated) are ignored — auth
            // flow doesn't care about them.
            return
        }
        cont.resume(returning: payload)
    }

    private func failAll(error: Error) {
        for (_, cont) in pending {
            cont.resume(throwing: MvAuthError.underlying(String(describing: error)))
        }
        pending.removeAll()
    }
}
