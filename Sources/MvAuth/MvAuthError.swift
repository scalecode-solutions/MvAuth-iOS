import Foundation

/// Errors thrown by `MvAuthClient`.
///
/// The case list is deliberately unchanged from 0.1: apps switch over it
/// exhaustively. Use the classification properties below instead of matching
/// codes and text yourself.
public enum MvAuthError: Error, Equatable, Sendable {
    /// The WebSocket couldn't be established, or a frame couldn't be sent.
    case connectionFailed(String)
    /// The WebSocket closed mid-flow (or the session was closed locally).
    case connectionClosed(code: Int, reason: String)
    /// mvServer's reply was missing fields or had the wrong types.
    case malformedResponse(String)
    /// mvServer's `ctrl.code` was not a success (e.g. 401 bad credentials,
    /// 429 rate limited).
    case serverError(code: Int, text: String?)
    /// The `hi` handshake was rejected.
    case handshakeFailed(reason: String)
    /// No reply within the configured timeout.
    case timeout
    /// The refresh token has expired; full re-auth needed.
    case refreshTokenExpired
    /// Generic catch-all, including misuse caught before any network call.
    case underlying(String)
}

extension MvAuthError {
    /// mvServer's text for an expired *access* token on a token login
    /// (`handlers/login_token.go`).
    static let accessTokenExpiredText = "token expired"

    /// True when the stored session is unusable and the user must sign in
    /// again.
    ///
    /// - `refresh()` failures: every 401 is final. mvServer rejects with
    ///   `token_expired`, `token_invalid`, `token_not_found`, `token_revoked`,
    ///   `token_reuse` or a missing user (`handlers/refresh.go`); none of
    ///   them succeeds on retry.
    /// - `login()` failures: 401 means the credentials are wrong.
    /// - Calls that sign in with an access token (`searchUsers`, `logout`):
    ///   an *expired* access token is not final — refresh and retry.
    ///   See `isAccessTokenExpired`.
    ///
    /// Rate limiting, timeouts and connection failures are never final.
    public var requiresReauth: Bool {
        switch self {
        case .refreshTokenExpired:
            return true
        case .serverError(let code, let text):
            guard code == 401 || code == 403 else { return false }
            return !(code == 401 && text == Self.accessTokenExpiredText)
        default:
            return false
        }
    }

    /// True when a token login was refused only because the access token
    /// expired. Refresh, then retry.
    public var isAccessTokenExpired: Bool {
        if case .serverError(401, let text) = self { return text == Self.accessTokenExpiredText }
        return false
    }

    /// True for mvServer's 429 (too many login or refresh attempts). Back off
    /// and retry later; the session is still valid.
    public var isRateLimited: Bool {
        if case .serverError(429, _) = self { return true }
        return false
    }

    /// True when retrying later may succeed without user action: network
    /// trouble, timeouts, rate limiting and server-side faults (5xx).
    public var isTransient: Bool {
        switch self {
        case .connectionFailed, .connectionClosed, .timeout:
            return true
        case .serverError(let code, _):
            return code == 429 || (500...599).contains(code)
        default:
            return false
        }
    }
}
