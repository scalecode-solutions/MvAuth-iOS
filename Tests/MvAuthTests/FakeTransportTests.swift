import XCTest
@testable import MvAuth

/// The fake socket has to behave like the real one where `WSSession`
/// depends on it, or the session tests pin a socket that doesn't exist.
final class FakeTransportTests: XCTestCase {
    /// Frames already received are read before the failure, like
    /// URLSessionWebSocketTask (and AsyncThrowingStream.finish(throwing:)).
    func testQueuedFramesDrainBeforeTheEnd() async throws {
        let transport = FakeTransport()
        transport.push("one")
        transport.push("two")
        transport.fail(URLError(.timedOut))
        transport.push("dropped")   // after the end: never read

        let first = try await transport.receive()
        let second = try await transport.receive()
        XCTAssertEqual([first, second], ["one", "two"])
        do {
            _ = try await transport.receive()
            XCTFail("expected the end")
        } catch let error as URLError {
            XCTAssertEqual(error.code, .timedOut, "the first end wins")
        }
        transport.cancel()   // a later end doesn't replace it
        do {
            _ = try await transport.receive()
            XCTFail("expected the end")
        } catch let error as URLError {
            XCTAssertEqual(error.code, .timedOut)
        }
    }
}
