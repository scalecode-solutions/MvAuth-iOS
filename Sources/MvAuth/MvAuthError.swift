import Foundation

/// Errors thrown by `MvAuthClient`.
public enum MvAuthError: Error, Equatable, Sendable {
    /// `URLSession` couldn't establish the WebSocket connection.
    case connectionFailed(String)
    /// The WebSocket closed unexpectedly mid-flow.
    case connectionClosed(code: Int, reason: String)
    /// We received bytes but couldn't decode them as JSON.
    case malformedResponse(String)
    /// mvServer's `ctrl.code` was non-200 (e.g., 401 for bad credentials).
    case serverError(code: Int, text: String?)
    /// The handshake response didn't include the fields we expected.
    case handshakeFailed(reason: String)
    /// Login or refresh exceeded the configured timeout.
    case timeout
    /// The refresh token has expired; full re-auth needed.
    case refreshTokenExpired
    /// Generic catch-all wrapping a `URLError` or similar.
    case underlying(String)
}
