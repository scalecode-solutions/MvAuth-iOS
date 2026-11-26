import Foundation
import XCTest

/// The package compiles in Swift 6 language mode with no way around the
/// checker: no unchecked Sendable conformances, no unsafe nonisolated
/// storage, no runtime isolation assertions, no hand-rolled NSLock. Shared
/// mutable state goes in a `Mutex`; values that cross isolation are Sendable.
final class NoEscapeHatchesTests: XCTestCase {
    private static let banned = [
        "@unchecked Sendable",
        "nonisolated(unsafe)",
        "assumeIsolated",
        "NSLock",
        "@preconcurrency",
    ]

    func testNoEscapeHatchesInSourcesOrTests() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        var hits: [String] = []
        var scanned = 0
        for dir in ["Sources", "Tests"] {
            let base = root.appendingPathComponent(dir)
            let files = FileManager.default.enumerator(at: base, includingPropertiesForKeys: nil)
            while let url = files?.nextObject() as? URL {
                guard url.pathExtension == "swift" else { continue }
                if url.lastPathComponent == URL(fileURLWithPath: #filePath).lastPathComponent { continue }  // names them
                scanned += 1
                let lines = try String(contentsOf: url, encoding: .utf8).components(separatedBy: "\n")
                for (n, line) in lines.enumerated() {
                    for word in Self.banned where line.contains(word) {
                        hits.append("\(dir)/\(url.lastPathComponent):\(n + 1): \(word)")
                    }
                }
            }
        }
        XCTAssertGreaterThan(scanned, 10, "the scan found the package's files")
        XCTAssertEqual(hits, [])
    }
}
