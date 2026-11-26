import XCTest
@testable import MvAuth

/// The socket layer under hostile conditions. Each test is a guarantee from
/// `WSSession`'s doc comment; most were hangs or dropped replies before.
final class WSSessionTests: XCTestCase {

    private func makeSession(
        timeout: TimeInterval = 5,
        handler: @escaping FakeTransport.Handler
    ) -> (WSSession, FakeTransport) {
        let transport = FakeTransport(handler: handler)
        let session = WSSession(transport: transport, timeout: timeout)
        session.start()
        return (session, transport)
    }

    private func elapsed(_ body: () async throws -> Void) async rethrows -> Duration {
        let clock = ContinuousClock()
        let start = clock.now
        try await body()
        return clock.now - start
    }

    private func assertThrows(
        _ expected: MvAuthError,
        file: StaticString = #filePath, line: UInt = #line,
        _ body: () async throws -> Void
    ) async {
        do {
            try await body()
            XCTFail("expected \(expected), got success", file: file, line: line)
        } catch let error as MvAuthError {
            XCTAssertEqual(error, expected, file: file, line: line)
        } catch {
            XCTFail("expected \(expected), got \(error)", file: file, line: line)
        }
    }

    // MARK: Happy path

    func testMatchesReplyByID() async throws {
        let (ws, transport) = makeSession { msg, socket in
            socket.reply(to: msg["id"] as! String, code: 200, params: ["echo": msg["n"] as! Int])
        }
        let reply = try await ws.send(["id": "a", "n": 7])
        XCTAssertEqual(reply.id, "a")
        XCTAssertEqual(reply.code, 200)
        XCTAssertEqual(reply.text, "ok")
        XCTAssertEqual(reply.params["echo"] as? Int, 7)
        XCTAssertTrue(transport.isResumed)
    }

    /// The server answers inside `send`, before the send has even returned.
    /// The old session registered its waiter in a detached Task and could
    /// miss this reply.
    func testReplyArrivingBeforeSendReturnsIsNotDropped() async throws {
        let (ws, _) = makeSession(timeout: 1) { msg, socket in
            socket.reply(to: msg["id"] as! String, code: 200)
        }
        for i in 0..<200 {
            let reply = try await ws.send(["id": "early-\(i)"])
            XCTAssertEqual(reply.code, 200)
        }
    }

    func testConcurrentSendsAnsweredOutOfOrderEachGetTheirOwnReply() async throws {
        let (ws, _) = makeSession { msg, socket in
            let id = msg["id"] as! String
            let n = msg["n"] as! Int
            Task {
                try? await Task.sleep(nanoseconds: UInt64.random(in: 0...20_000_000))
                socket.reply(to: id, code: 200, params: ["n": n])
            }
        }
        try await withThrowingTaskGroup(of: (Int, Int).self) { group in
            for n in 0..<50 {
                group.addTask {
                    let reply = try await ws.send(["id": "c-\(n)", "n": n])
                    return (n, reply.params["n"] as! Int)
                }
            }
            for try await (sent, got) in group {
                XCTAssertEqual(sent, got)
            }
        }
    }

    // MARK: Nothing waits forever

    /// The old session's timeout could never fire: the task group waited for
    /// a continuation nothing would resume. Against mvServer (which pings
    /// every 60 s) that meant waiting indefinitely.
    func testSilentServerTimesOutOnSchedule() async {
        let (ws, _) = makeSession(timeout: 0.2) { _, _ in }
        let took = await elapsed {
            await assertThrows(.timeout) { _ = try await ws.send(["id": "x"]) }
        }
        XCTAssertLessThan(took, .seconds(2))
        XCTAssertGreaterThanOrEqual(took, .milliseconds(150))
    }

    func testSendFailureThrowsPromptlyInsteadOfTimingOut() async {
        let (ws, _) = makeSession(timeout: 30) { _, _ in throw URLError(.cannotConnectToHost) }
        let took = await elapsed {
            do {
                _ = try await ws.send(["id": "x"])
                XCTFail("expected failure")
            } catch let error as MvAuthError {
                guard case .connectionFailed = error else { return XCTFail("got \(error)") }
            } catch { XCTFail("got \(error)") }
        }
        XCTAssertLessThan(took, .seconds(2))
    }

    func testServerClosingMidRequestFailsWithCloseCode() async {
        let (ws, _) = makeSession(timeout: 30) { _, socket in
            socket.closeFromServer(code: 4001, reason: "going away")
        }
        let took = await elapsed {
            await assertThrows(.connectionClosed(code: 4001, reason: "going away")) {
                _ = try await ws.send(["id": "x"])
            }
        }
        XCTAssertLessThan(took, .seconds(2))
    }

    func testConnectionDroppedWithoutCloseFrameIsConnectionFailed() async {
        let (ws, transport) = makeSession(timeout: 30) { _, _ in }
        let task = Task { try await ws.send(["id": "x"]) }
        try? await Task.sleep(nanoseconds: 50_000_000)
        transport.fail()
        do {
            _ = try await task.value
            XCTFail("expected failure")
        } catch let error as MvAuthError {
            guard case .connectionFailed = error else { return XCTFail("got \(error)") }
        } catch { XCTFail("got \(error)") }
    }

    /// The old `failAll` didn't mark the session dead, so a send after the
    /// socket failed waited forever.
    func testSendAfterSocketDiedFailsImmediately() async {
        let (ws, transport) = makeSession(timeout: 30) { _, _ in }
        transport.closeFromServer(code: 1011, reason: "server error")
        try? await Task.sleep(nanoseconds: 50_000_000) // let the read loop see it
        let took = await elapsed {
            await assertThrows(.connectionClosed(code: 1011, reason: "server error")) {
                _ = try await ws.send(["id": "late"])
            }
        }
        XCTAssertLessThan(took, .milliseconds(500))
    }

    /// The first terminal error is the one every later send sees: a local
    /// close after the server already closed doesn't overwrite why it died.
    func testFirstTerminalErrorSticksAcrossClose() async {
        let (ws, transport) = makeSession(timeout: 30) { _, _ in }
        let pending = Task { try await ws.send(["id": "before"]) }
        transport.closeFromServer(code: 1011, reason: "server error")
        // Whether the send registered before or after the read loop saw the
        // close, it fails with 1011 only once terminate() has run. No sleep.
        await assertThrows(.connectionClosed(code: 1011, reason: "server error")) {
            _ = try await pending.value
        }
        ws.close()
        await assertThrows(.connectionClosed(code: 1011, reason: "server error")) {
            _ = try await ws.send(["id": "after-close"])
        }
    }

    func testCloseFailsPendingRequestAndLaterSends() async {
        let (ws, transport) = makeSession(timeout: 30) { _, _ in }
        let task = Task { try await ws.send(["id": "x"]) }
        try? await Task.sleep(nanoseconds: 50_000_000)
        ws.close()
        do {
            _ = try await task.value
            XCTFail("expected failure")
        } catch let error as MvAuthError {
            XCTAssertEqual(error, .connectionClosed(code: 1001, reason: "session closed"))
        } catch { XCTFail("got \(error)") }
        XCTAssertTrue(transport.isCancelled)
        await assertThrows(.connectionClosed(code: 1001, reason: "session closed")) {
            _ = try await ws.send(["id": "y"])
        }
        ws.close() // idempotent
    }

    func testCallerCancellationEndsTheWaitPromptly() async {
        let (ws, _) = makeSession(timeout: 30) { _, _ in }
        let task = Task { try await ws.send(["id": "x"]) }
        try? await Task.sleep(nanoseconds: 50_000_000)
        let took = await elapsed {
            task.cancel()
            do {
                _ = try await task.value
                XCTFail("expected cancellation")
            } catch is CancellationError {
            } catch { XCTFail("got \(error)") }
        }
        XCTAssertLessThan(took, .milliseconds(500))
    }

    func testAlreadyCancelledCallerFailsWithoutWaiting() async {
        let (ws, transport) = makeSession(timeout: 30) { _, _ in }
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await ws.send(["id": "x"])
        }
        do {
            _ = try await task.value
            XCTFail("expected cancellation")
        } catch is CancellationError {
        } catch { XCTFail("got \(error)") }
        XCTAssertTrue(transport.sent.isEmpty, "nothing should be sent for a cancelled caller")
    }

    // MARK: Hostile frames

    func testIgnoresEverythingExceptMatchingCtrlFrames() async throws {
        let (ws, _) = makeSession(timeout: 2) { msg, socket in
            let id = msg["id"] as! String
            socket.push("not json at all")
            socket.push("[1,2,3]")
            socket.push(json: [:])
            socket.push(json: ["id": id, "code": 500])                               // top-level id: old code matched this
            socket.push(json: ["pres": ["what": "on", "src": "someone"]])           // presence push after login
            socket.push(json: ["data": ["id": id, "content": "hi"]])                // nested id in a data frame
            socket.push(json: ["ctrl": ["id": "someone-else", "code": 500]])        // reply to another id
            socket.push(json: ["ctrl": ["code": 500]])                              // ctrl without id
            socket.push(json: ["ctrl": ["id": 42, "code": 500]])                    // non-string id
            socket.reply(to: id, code: 200, params: ["real": true])
        }
        let reply = try await ws.send(["id": "target"])
        XCTAssertEqual(reply.code, 200)
        XCTAssertEqual(reply.params["real"] as? Bool, true)
    }

    func testDuplicateRepliesResolveOnceAndSessionStaysUsable() async throws {
        let (ws, _) = makeSession(timeout: 2) { msg, socket in
            let id = msg["id"] as! String
            socket.reply(to: id, code: 200, params: ["n": 1])
            socket.reply(to: id, code: 500, params: ["n": 2])
            socket.reply(to: id, code: 401)
        }
        let first = try await ws.send(["id": "dup"])
        XCTAssertEqual(first.params["n"] as? Int, 1)
        let second = try await ws.send(["id": "next"])
        XCTAssertEqual(second.code, 200)
    }

    func testLateReplyAfterTimeoutIsIgnored() async throws {
        let transport = FakeTransport()
        let ws = WSSession(transport: transport, timeout: 0.1)
        ws.start()
        transport.setHandler { _, _ in } // silent
        await assertThrows(.timeout) { _ = try await ws.send(["id": "slow"]) }
        transport.reply(to: "slow", code: 200)                        // arrives too late
        transport.setHandler { msg, socket in socket.reply(to: msg["id"] as! String, code: 200, params: ["fresh": true]) }
        let reply = try await ws.send(["id": "after"])
        XCTAssertEqual(reply.params["fresh"] as? Bool, true)
    }

    func testCodeMustBeAJSONInteger() {
        XCTAssertEqual(WSSession.parseCtrl(#"{"ctrl":{"id":"a","code":200}}"#)?.code, 200)
        XCTAssertNil(WSSession.parseCtrl(#"{"ctrl":{"id":"a","code":true}}"#)?.code)
        XCTAssertNil(WSSession.parseCtrl(#"{"ctrl":{"id":"a","code":"200"}}"#)?.code)
        XCTAssertNil(WSSession.parseCtrl(#"{"ctrl":{"id":"a","code":200.5}}"#)?.code)
        XCTAssertNil(WSSession.parseCtrl(#"{"ctrl":{"id":"a"}}"#)?.code)
        XCTAssertTrue(WSSession.parseCtrl(#"{"ctrl":{"id":"a","code":200}}"#)!.params.isEmpty)
    }

    func testRejectsBadOutgoingMessages() async {
        let (ws, transport) = makeSession { _, _ in }
        await assertThrows(.malformedResponse("outgoing message missing id")) { _ = try await ws.send(["hi": [:]]) }
        await assertThrows(.malformedResponse("outgoing message missing id")) { _ = try await ws.send(["id": ""]) }
        XCTAssertTrue(transport.sent.isEmpty)
    }

    func testReusedInFlightIDIsRejectedNotMisrouted() async throws {
        let (ws, _) = makeSession(timeout: 2) { _, _ in }
        let first = Task { try await ws.send(["id": "same"]) }
        try await Task.sleep(nanoseconds: 50_000_000)
        await assertThrows(.malformedResponse("duplicate outgoing message id")) { _ = try await ws.send(["id": "same"]) }
        first.cancel()
        _ = try? await first.value
    }

    /// `CtrlReply` carries `params` as JSON bytes so it can cross from the
    /// read loop to the sender. The round trip must keep what the parsers
    /// tell apart: JSON booleans vs numbers, nested lists, null.
    func testParamsSurviveTheJSONRoundTrip() throws {
        let frame = #"{"ctrl":{"id":"a","code":200,"params":{"b":true,"n":1,"d":1.5,"s":"x","z":null,"users":[{"id":"U-1"}],"o":{"k":false}}}}"#
        let params = try XCTUnwrap(WSSession.parseCtrl(frame)).params
        let b = try XCTUnwrap(params["b"] as? NSNumber)
        let n = try XCTUnwrap(params["n"] as? NSNumber)
        XCTAssertEqual(CFGetTypeID(b), CFBooleanGetTypeID(), "a JSON true stays a boolean")
        XCTAssertNotEqual(CFGetTypeID(n), CFBooleanGetTypeID(), "a JSON 1 stays a number")
        XCTAssertEqual(n.intValue, 1)
        XCTAssertEqual(params["d"] as? Double, 1.5)
        XCTAssertEqual(params["s"] as? String, "x")
        XCTAssertTrue(params["z"] is NSNull)
        XCTAssertEqual((params["users"] as? [[String: Any]])?.first?["id"] as? String, "U-1")
        XCTAssertEqual((params["o"] as? [String: Any])?["k"] as? Bool, false)
    }
}
