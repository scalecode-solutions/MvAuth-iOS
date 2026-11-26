import Foundation
import Observation

/// A signed-in mvServer session: logs in, persists the tokens, hands out a
/// valid access token, and signs out. This is the shared version of the
/// `AuthModel` every Lab app carries.
///
///     let session = MvAuthSession(
///         client: MvAuthClient(serverURL: url, clientInfo: .current(appName: "TraxLab")),
///         store: KeychainTokenStore()
///     )
///     try await session.login(username: email, password: password)
///     let token = await session.accessToken()   // refreshed when needed
///
/// ## Refreshing
///
/// mvServer rotates the refresh token on every refresh and treats a second
/// use of the old one as theft. So every caller asking for a token at the
/// same time shares **one** refresh, and the rotated pair is saved to the
/// store before anyone gets the new token.
///
/// ## When the session ends by itself
///
/// Only when the server says so: the refresh token expired or was revoked
/// (`MvAuthError.requiresReauth`). A timeout, a dropped connection, a 429 or
/// a 5xx keeps the session; callers get the current access token while it is
/// still valid, and the next call tries the refresh again.
@MainActor
@Observable
public final class MvAuthSession {
    public enum State: Equatable, Sendable {
        case loggedOut
        case loggingIn
        case loggedIn(UserProfile)
    }

    /// Thrown by `validAccessToken` when there is no session.
    public struct NotLoggedIn: Error, Equatable, Sendable {
        public init() {}
    }

    public let client: MvAuthClient

    /// The stored session. `nil` when logged out.
    private var current: MvAuthStoredSession?
    /// Number of `login` calls running.
    private var loginsRunning = 0

    /// The last server or network error a login or refresh hit. Cleared by
    /// the next success.
    public private(set) var lastError: MvAuthError?
    /// The last error the token store threw. The session keeps working in
    /// memory when this is set, but won't survive a relaunch.
    public private(set) var storeError: (any Error)?

    @ObservationIgnored private let store: any MvAuthTokenStore
    @ObservationIgnored private var refreshTask: Task<RefreshResult, Error>?
    /// The refresh token `refreshTask` is spending.
    @ObservationIgnored private var refreshTaskToken: String?
    /// Bumped whenever `current` is replaced or cleared (not on rotation),
    /// so a result that belongs to an older session is never applied.
    @ObservationIgnored private var sessionGeneration = 0
    /// Bumped by `logout`, so a login that started before it is discarded.
    @ObservationIgnored private var logoutGeneration = 0
    /// Logins run one after another, so the server and this object agree on
    /// which one came last (each password login revokes the one before it).
    @ObservationIgnored private var loginChain: Task<Void, Never>?

    /// Restores a saved session from `store`, unless its refresh token has
    /// already expired.
    public init(client: MvAuthClient, store: any MvAuthTokenStore = InMemoryTokenStore()) {
        self.client = client
        self.store = store
        do {
            if let saved = try store.load() {
                if saved.tokens.isRefreshTokenExpired {
                    try store.clear()
                } else {
                    current = saved
                }
            }
        } catch {
            storeError = error
        }
    }

    // MARK: - State

    public var state: State {
        if let current { return .loggedIn(current.profile) }
        return loginsRunning > 0 ? .loggingIn : .loggedOut
    }

    public var isLoggedIn: Bool { current != nil }
    /// True while a `login` is running, even if a session already exists.
    public var isLoggingIn: Bool { loginsRunning > 0 }
    public var profile: UserProfile? { current?.profile }
    /// The stored tokens. Prefer `accessToken()`, which refreshes them.
    public var tokens: TokenSet? { current?.tokens }

    // MARK: - Login

    /// Log in with a password and replace any current session.
    ///
    /// On failure the current session, if any, is kept. A login that is
    /// overtaken by `logout()` throws `CancellationError`, is not kept, and
    /// is signed out on the server.
    @discardableResult
    public func login(username: String, password: String) async throws -> UserProfile {
        let logoutsAtStart = logoutGeneration
        loginsRunning += 1
        defer { loginsRunning -= 1 }

        let previous = loginChain
        let client = self.client
        let attempt = Task { () async throws -> LoginResult in
            await previous?.value
            return try await client.login(username: username, password: password)
        }
        loginChain = Task { _ = try? await attempt.value }

        let result: LoginResult
        do {
            result = try await attempt.value
        } catch {
            if logoutsAtStart == logoutGeneration, let e = error as? MvAuthError { lastError = e }
            throw error
        }
        guard logoutsAtStart == logoutGeneration else {
            // The server already made a session for this login. Don't leave
            // it alive for 30 days with nobody holding its tokens.
            try? await client.logout(accessToken: result.tokens.accessToken)
            throw CancellationError()
        }
        replaceSession(with: MvAuthStoredSession(tokens: result.tokens, profile: result.profile))
        lastError = nil
        return result.profile
    }

    // MARK: - Access token

    /// A valid access token, or nil when logged out or when no valid token
    /// can be had right now. See `validAccessToken(replacing:)`.
    public func accessToken() async -> String? {
        try? await validAccessToken()
    }

    /// A valid access token, refreshed first when it is within five minutes
    /// of expiry.
    ///
    /// - Parameter rejected: an access token a server just refused (for
    ///   example a 401 from a Kit's own API). If it is still the current
    ///   one, it is refreshed even though it hasn't expired. Callers that got
    ///   a 401 at the same time share one refresh.
    /// - Throws: `NotLoggedIn` with no session; an `MvAuthError` with
    ///   `requiresReauth` when the server ended the session (it is cleared);
    ///   otherwise the refresh error, but only when there is no usable token
    ///   to fall back on.
    public func validAccessToken(replacing rejected: String? = nil) async throws -> String {
        guard let session = current else { throw NotLoggedIn() }
        let tokens = session.tokens
        let isRejected = rejected != nil && rejected == tokens.accessToken
        guard isRejected || tokens.shouldRefreshAccessToken else { return tokens.accessToken }

        if tokens.isRefreshTokenExpired {
            endSession(error: .refreshTokenExpired)
            throw MvAuthError.refreshTokenExpired
        }

        let generation = sessionGeneration
        let spent = tokens.refreshToken
        let task = sharedRefresh(spending: spent)
        let outcome: Result<RefreshResult, Error>
        do { outcome = .success(try await task.value) } catch { outcome = .failure(error) }
        if refreshTask == task {
            refreshTask = nil
            refreshTaskToken = nil
        }

        // Logged out, or logged in again, while the refresh ran.
        guard generation == sessionGeneration else {
            guard current != nil else { throw NotLoggedIn() }
            return try await validAccessToken()
        }

        switch outcome {
        case .success(let result):
            // Callers sharing the refresh each get here; only the first applies it.
            if let now = current, now.tokens.refreshToken == spent {
                saveSession(MvAuthStoredSession(tokens: result.tokens, profile: result.updating(now.profile)))
            }
            lastError = nil
            guard let now = current else { throw NotLoggedIn() }
            return now.tokens.accessToken

        case .failure(let error):
            guard let e = error as? MvAuthError else { throw error }
            lastError = e
            if e.requiresReauth {
                endSession(error: e)
                throw e
            }
            if !isRejected && !tokens.isAccessTokenExpired { return tokens.accessToken }
            throw e
        }
    }

    // MARK: - Logout

    /// End the session here, then tell mvServer.
    ///
    /// The local session is cleared first and always. The server call is best
    /// effort: it needs a valid access token, so an expired one is refreshed
    /// first.
    ///
    /// - Parameter everywhere: also sign the account out on every other
    ///   device and in every other app, Clingy included.
    /// - Returns: true if mvServer confirmed the logout.
    @discardableResult
    public func logout(everywhere: Bool = false) async -> Bool {
        logoutGeneration += 1
        guard let session = current else { return false }
        let pending = refreshTask
        let pendingToken = refreshTaskToken
        endSession(error: nil)
        lastError = nil

        var access: String? = session.tokens.isAccessTokenExpired ? nil : session.tokens.accessToken
        if access == nil {
            if let pending, pendingToken == session.tokens.refreshToken {
                access = try? await pending.value.tokens.accessToken
            } else if !session.tokens.isRefreshTokenExpired {
                access = try? await client.refreshSession(refreshToken: session.tokens.refreshToken).tokens.accessToken
            }
        }
        guard let access else { return false }
        do {
            try await client.logout(accessToken: access, allDevices: everywhere)
            return true
        } catch {
            return false
        }
    }

    // MARK: - Internals

    private func sharedRefresh(spending refreshToken: String) -> Task<RefreshResult, Error> {
        if let refreshTask, refreshTaskToken == refreshToken { return refreshTask }
        let client = self.client
        let task = Task { try await client.refreshSession(refreshToken: refreshToken) }
        refreshTask = task
        refreshTaskToken = refreshToken
        return task
    }

    /// A different session: drop the in-flight refresh of the old one.
    private func replaceSession(with session: MvAuthStoredSession) {
        sessionGeneration += 1
        refreshTask = nil
        refreshTaskToken = nil
        saveSession(session)
    }

    /// Same session, new tokens (a rotation).
    private func saveSession(_ session: MvAuthStoredSession) {
        current = session
        do {
            try store.save(session)
            storeError = nil
        } catch {
            storeError = error
        }
    }

    private func endSession(error: MvAuthError?) {
        sessionGeneration += 1
        refreshTask = nil
        refreshTaskToken = nil
        current = nil
        if let error { lastError = error }
        do {
            try store.clear()
            storeError = nil
        } catch {
            storeError = error
        }
    }
}
