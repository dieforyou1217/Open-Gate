using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using OpenGate.Activity;
using OpenGate.Server.Configuration;

namespace OpenGate.Authentication
{
    // Minimal OAuth 2.1 + OpenID Connect authorization server for
    // owner-approved MCP clients (ChatGPT via the public Tailscale
    // Funnel). This file is the core: owner-secret and bearer-token
    // state whose SHA-256 hashes (never the tokens) are persisted in
    // the configuration Auth section. Each approved client keeps its
    // own registration and token pair in Auth.Clients, so activating a
    // new client never revokes tokens another client is still using;
    // the flat Auth fields mirror the most recently issued client.
    // Endpoint mapping lives in Discovery.cs (metadata, JWKS,
    // userinfo), Authorization.cs (registration and the browser
    // authorize flow), and Token.cs (token grants). Loopback requests
    // are not gated here; the machine-local trust boundary is enforced
    // in Main's middleware.

    internal sealed partial class Service
    {
        private sealed class PendingCode
        {
            internal required string ClientID { get; init; }
            internal required string RedirectURI { get; init; }
            internal string? CodeChallenge { get; init; }
            internal string? Scope { get; init; }
            internal string? Nonce { get; init; }
            internal DateTime ExpiresAt { get; init; }
        }

        private readonly ConcurrentDictionary<string, PendingCode> Codes = new();
        private readonly ConcurrentDictionary<string, string> ClientSecretHashes = new();
        private readonly ConcurrentDictionary<string, string[]> ClientRedirectURIs = new();
        private readonly ConcurrentDictionary<string, string> ClientAuthMethods = new();
        private readonly ConcurrentDictionary<string, string[]> ClientGrantTypes = new();

        // The single pending (not yet owner-approved) registration. It
        // has no MCP access until a successful browser authorization
        // activates it; mirrors the persisted Pending* config fields.

        private string? PendingClientID;
        private string? PendingClientSecretHash;
        private string[] PendingRedirectURIs = [];
        private string? PendingAuthMethod;
        private string[] PendingGrantTypes = [];
        private string? PendingScope;
        private readonly Dictionary<string, int> CodeVerificationFailures = new();
        private readonly object CodeVerificationFailureLock = new();
        private const int MaxFailedAuthorizeAttempts = 5;
        private const int FailedAuthorizeWindowSeconds = 60;

        private readonly Dictionary<string, Queue<DateTime>> FailedAuthorizeAttemptsByClient =
            new();

        private readonly Queue<DateTime> GlobalFailedAuthorizeAttempts = new();
        private readonly Queue<DateTime> RegisterAttempts = new();
        private const int MaxGlobalFailedAuthorizeAttempts = 20;
        private const int MaxRegisterAttemptsPerMinute = 30;
        private readonly object AuthorizeAttemptLock = new();
        internal readonly object TokenIssuanceLock = new();
        internal const string McpPath = "/mcp";
        internal const string ReadScope = "mcp:read";

        // Write access is a separate scope: tokens granted only
        // mcp:read can read but never invoke Edit-File remotely.

        internal const string WriteScope = "mcp:write";
        internal const string GrantedScopeItemKey = "OpenGateGrantedScope";
        internal const string TrustedLoopbackItemKey = "OpenGateTrustedLoopback";
        internal const string OpenIDScope = "openid";

        // Stable subject identifier returned by userinfo and id_tokens:
        // this gateway has exactly one principal (the owner who approves
        // clients in the browser), so the subject is constant.

        internal const string OwnerSubject = "open-gate-owner";
        private const int IDTokenLifetimeSeconds = 3600;
        private static readonly object SigningKeyLock = new();
        private static RSA? CachedSigningKey;
        private static string? CachedSigningKeyID;
        private const int TokenLifetimeSeconds = 31536000;
        private const int AuthorizationCodeLifetimeMinutes = 10;
        private const int PreviousTokenGraceMinutes = 10;

        // Plaintext owner secret known for this session only (generated
        // at tunnel start or supplied via OPEN_GATE_ACCESS_SECRET). The
        // plaintext itself is never stored directly: configuration holds
        // its SHA-256 hash plus a DPAPI-encrypted copy for session restore.

        private static volatile string? SessionOwnerSecret;
        private static volatile bool OwnerSecretHashKnown;

        private static string HashSecret(string Secret)
        {
            return Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(Secret))
            );
        }

        private static string NewToken()
        {
            return Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        }

        // Owner-secret rotation invalidates every client credential:
        // persisted registrations, the pending slot, outstanding
        // codes, verification-failure counters, and all in-memory
        // caches are cleared together so no warm-cache path can
        // resurrect a revoked client through a still-live code.

        private void ClearAllClientState()
        {
            Codes.Clear();
            ClientSecretHashes.Clear();
            ClientRedirectURIs.Clear();
            ClientAuthMethods.Clear();
            ClientGrantTypes.Clear();
            PendingClientID = null;
            PendingClientSecretHash = null;
            PendingRedirectURIs = [];
            PendingAuthMethod = null;
            PendingGrantTypes = [];
            PendingScope = null;
            lock (CodeVerificationFailureLock)
            {
                CodeVerificationFailures.Clear();
            }
            lock (AuthorizeAttemptLock)
            {
                FailedAuthorizeAttemptsByClient.Clear();
                GlobalFailedAuthorizeAttempts.Clear();
            }
        }

        private static void ClearAllClientRegistrations(AuthSettings Auth)
        {
            Auth.RegisteredClientID = null;
            Auth.RegisteredClientSecretHash = null;
            Auth.RegisteredRedirectURIs = [];
            Auth.RegisteredAuthMethod = null;
            Auth.RegisteredGrantTypes = [];
            Auth.RegisteredScope = null;
            Auth.PendingClientID = null;
            Auth.PendingClientSecretHash = null;
            Auth.PendingRedirectURIs = [];
            Auth.PendingAuthMethod = null;
            Auth.PendingGrantTypes = [];
            Auth.PendingScope = null;
        }

        internal (string? Hash, string? NewPlaintext) EnsureOwnerSecret()
        {
            string? EnvSecret = Environment.GetEnvironmentVariable(
                "OPEN_GATE_ACCESS_SECRET"
            );
            if (!string.IsNullOrEmpty(EnvSecret))
            {
                SessionOwnerSecret = EnvSecret;
                OwnerSecretHashKnown = true;
                string EnvHash = HashSecret(EnvSecret);
                string? EnvEncrypted = ProtectSecret(EnvSecret);
                SettingsLoadResult Loaded = SettingsLoader.LoadOrCreateDetailed();
                if (
                    Loaded.IsUsable
                    && !string.Equals(
                        Loaded.Settings!.Auth.OwnerSecretHash,
                        EnvHash,
                        StringComparison.Ordinal
                    )
                )
                {
                    SettingsUpdateResult EnvUpdate = SettingsLoader.UpdateSettings(Settings =>
                    {
                        Settings.Auth.OwnerSecretHash = EnvHash;
                        Settings.Auth.AccessTokenHash = null;
                        Settings.Auth.RefreshTokenHash = null;
                        Settings.Auth.ClientID = null;
                        Settings.Auth.Clients = [];
                        ClearAllClientRegistrations(Settings.Auth);
                        Settings.Auth.PreviousAccessTokenHash = null;
                        Settings.Auth.PreviousRefreshTokenHash = null;
                        Settings.Auth.PreviousTokenValidUntilUnixSeconds = null;
                        Settings.Auth.AccessTokenIssuedAtUnixSeconds = null;
                        Settings.Auth.PreviousAccessTokenIssuedAtUnixSeconds = null;
                        if (EnvEncrypted != null)
                        {
                            Settings.Auth.OwnerSecretEncrypted = EnvEncrypted;
                        }
                    });
                    if (EnvUpdate.Status == SettingsUpdateStatus.SaveFailed)
                    {
                        App.Warning(
                            "OAuth owner secret could not be persisted: "
                            + (EnvUpdate.ErrorMessage ?? EnvUpdate.Status.ToString())
                        );
                    }
                    else
                    {
                        ClearAllClientState();
                    }
                }
                else
                {
                    // Hash already matches: seed the encrypted copy only
                    // when missing or stale (single write, only if needed).

                    PersistEncryptedSecret(EnvSecret);
                }
                return (EnvHash, null);
            }
            SettingsLoadResult Existing = SettingsLoader.LoadOrCreateDetailed();
            if (!Existing.IsUsable)
            {
                return (null, null);
            }
            if (!string.IsNullOrEmpty(Existing.Settings!.Auth.OwnerSecretHash))
            {
                OwnerSecretHashKnown = true;
                // Restore the session-known plaintext from its
                // DPAPI-encrypted copy when present, so the footer can
                // show the secret on every launch. The decrypted value
                // is trusted only if its hash matches the stored hash.

                string? Decrypted = UnprotectSecret(
                    Existing.Settings.Auth.OwnerSecretEncrypted
                );
                if (
                    Decrypted != null
                    && string.Equals(
                        HashSecret(Decrypted),
                        Existing.Settings.Auth.OwnerSecretHash,
                        StringComparison.Ordinal
                    )
                )
                {
                    SessionOwnerSecret = Decrypted;
                }
                return (Existing.Settings.Auth.OwnerSecretHash, null);
            }
            string Plaintext = NewToken()[..32];
            string Hash = HashSecret(Plaintext);
            string? Encrypted = ProtectSecret(Plaintext);
            SettingsUpdateResult Updated = SettingsLoader.UpdateSettings(Settings =>
            {
                Settings.Auth.OwnerSecretHash = Hash;
                Settings.Auth.AccessTokenHash = null;
                Settings.Auth.RefreshTokenHash = null;
                Settings.Auth.ClientID = null;
                Settings.Auth.Clients = [];
                ClearAllClientRegistrations(Settings.Auth);
                Settings.Auth.PreviousAccessTokenHash = null;
                Settings.Auth.PreviousRefreshTokenHash = null;
                Settings.Auth.PreviousTokenValidUntilUnixSeconds = null;
                Settings.Auth.AccessTokenIssuedAtUnixSeconds = null;
                Settings.Auth.PreviousAccessTokenIssuedAtUnixSeconds = null;
                if (Encrypted != null)
                {
                    Settings.Auth.OwnerSecretEncrypted = Encrypted;
                }
            });
            if (Updated.Status != SettingsUpdateStatus.Updated)
            {
                App.Warning(
                    "OAuth owner secret could not be persisted: "
                    + (Updated.ErrorMessage ?? Updated.Status.ToString())
                );
                return (null, null);
            }
            SessionOwnerSecret = Plaintext;
            OwnerSecretHashKnown = true;
            ClearAllClientState();
            return (Hash, Plaintext);
        }

        // The owner secret to show in the menu footer, when known for
        // this session: generated at tunnel start, remembered from an
        // earlier ensure call, or supplied via the environment. Null
        // when only the persisted hash is available (secret generated
        // in a previous session); the plaintext is never recoverable
        // from the hash.

        internal static string? OwnerSecretDisplay()
        {
            if (!string.IsNullOrEmpty(SessionOwnerSecret))
            {
                return SessionOwnerSecret;
            }
            string? EnvSecret = Environment.GetEnvironmentVariable(
                "OPEN_GATE_ACCESS_SECRET"
            );
            return string.IsNullOrEmpty(EnvSecret) ? null : EnvSecret;
        }

        // True when a persisted owner-secret hash is known to exist (even
        // if its plaintext is not known this session), so the footer can
        // distinguish "set in a previous session" from "not set yet".

        internal static bool HasPersistedOwnerSecret => OwnerSecretHashKnown;

        internal bool ValidateOwnerSecret(string? SubmittedSecret)
        {
            if (string.IsNullOrEmpty(SubmittedSecret))
            {
                return false;
            }
            (string? Hash, _) = EnsureOwnerSecret();
            if (string.IsNullOrEmpty(Hash))
            {
                return false;
            }
            try
            {
                bool Valid = CryptographicOperations.FixedTimeEquals(
                    Convert.FromHexString(Hash),
                    SHA256.HashData(Encoding.UTF8.GetBytes(SubmittedSecret))
                );
                if (Valid)
                {
                    // The caller just proved knowledge of the secret:
                    // remember it for the session and seed the encrypted
                    // copy so future launches can display it too.

                    SessionOwnerSecret = SubmittedSecret;
                    PersistEncryptedSecret(SubmittedSecret);
                }
                return Valid;
            }
            catch (Exception Ex) when (Ex is FormatException or ArgumentException)
            {
                return false;
            }
        }

        private static bool TokenMatchesHash(string? Token, string? StoredHash)
        {
            if (string.IsNullOrEmpty(Token) || string.IsNullOrEmpty(StoredHash))
            {
                return false;
            }
            try
            {
                return CryptographicOperations.FixedTimeEquals(
                    Convert.FromHexString(StoredHash),
                    SHA256.HashData(Encoding.UTF8.GetBytes(Token))
                );
            }
            catch (Exception Ex) when (Ex is FormatException or ArgumentException)
            {
                return false;
            }
        }

        private static bool PreviousTokenStillValid(AuthSettings Auth)
        {
            return Auth.PreviousTokenValidUntilUnixSeconds.HasValue
                && DateTimeOffset.UtcNow.ToUnixTimeSeconds()
                    <= Auth.PreviousTokenValidUntilUnixSeconds.Value;
        }

        internal bool ValidateAccessToken(string? Token)
        {
            if (string.IsNullOrEmpty(Token))
            {
                return false;
            }
            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
            if (!Loaded.IsUsable)
            {
                return false;
            }
            AuthSettings Auth = Loaded.Settings!.Auth;
            long NowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            // Legacy tokens issued before issuance timestamps were
            // recorded have no trustworthy issuance time: treat them as
            // expired for access purposes. A refresh-token exchange can
            // still redeem a legacy pair once, migrating it onto
            // timestamped tokens. Absence of a timestamp is never proof
            // a token is unexpired, and impossible timestamps (zero,
            // negative, or far-future) fail closed as expired.

            bool CurrentExpired =
                !Auth.AccessTokenIssuedAtUnixSeconds.HasValue
                || Auth.AccessTokenIssuedAtUnixSeconds.Value <= 0
                || Auth.AccessTokenIssuedAtUnixSeconds.Value > NowUnix + 300
                || NowUnix > Auth.AccessTokenIssuedAtUnixSeconds.Value + TokenLifetimeSeconds;
            if (!CurrentExpired && TokenMatchesHash(Token, Auth.AccessTokenHash))
            {
                return true;
            }
            // The previous token stays valid for a short grace window
            // after rotation so a client racing its own refresh does not
            // see a valid in-flight token suddenly rejected — but grace
            // must never revive a token whose own lifetime has elapsed
            // (or whose issuance time is missing/implausible).

            bool PreviousExpired =
                !Auth.PreviousAccessTokenIssuedAtUnixSeconds.HasValue
                || Auth.PreviousAccessTokenIssuedAtUnixSeconds.Value <= 0
                || Auth.PreviousAccessTokenIssuedAtUnixSeconds.Value > NowUnix + 300
                || NowUnix
                    > Auth.PreviousAccessTokenIssuedAtUnixSeconds.Value + TokenLifetimeSeconds;
            if (
                !PreviousExpired
                && PreviousTokenStillValid(Auth)
                && TokenMatchesHash(Token, Auth.PreviousAccessTokenHash)
            )
            {
                return true;
            }
            // Dynamic registry: tokens belonging to other approved
            // clients stay valid until their own expiry, so activating
            // a new client never locks out an existing connector. The
            // mirrored latest client is decided by the legacy fields
            // above (its record duplicates them), so it is skipped here.

            if (Auth.Clients != null)
            {
                foreach (ClientRecord Record in Auth.Clients)
                {
                    if (string.Equals(Record.ClientID, Auth.ClientID, StringComparison.Ordinal))
                    {
                        continue;
                    }
                    if (RecordTokenValid(Token, Record, NowUnix))
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        // Scope granted to a currently valid access token (flat mirror
        // or per-client record), for scope-gated endpoints such as
        // userinfo. False when the token is invalid or expired.

        internal bool TryGetTokenGrantedScope(string? Token, out string GrantedScope)
        {
            GrantedScope = string.Empty;
            if (string.IsNullOrEmpty(Token))
            {
                return false;
            }
            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
            if (!Loaded.IsUsable)
            {
                return false;
            }
            AuthSettings Auth = Loaded.Settings!.Auth;
            long NowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            bool IsExpired(long? IssuedAt) =>
                !IssuedAt.HasValue
                || IssuedAt.Value <= 0
                || IssuedAt.Value > NowUnix + 300
                || NowUnix > IssuedAt.Value + TokenLifetimeSeconds;
            string MirrorScope = string.IsNullOrWhiteSpace(Auth.GrantedScope)
                ? ReadScope
                : Auth.GrantedScope.Trim();
            if (
                !IsExpired(Auth.AccessTokenIssuedAtUnixSeconds)
                && TokenMatchesHash(Token, Auth.AccessTokenHash)
            )
            {
                GrantedScope = MirrorScope;
                return true;
            }
            if (
                !IsExpired(Auth.PreviousAccessTokenIssuedAtUnixSeconds)
                && PreviousTokenStillValid(Auth)
                && TokenMatchesHash(Token, Auth.PreviousAccessTokenHash)
            )
            {
                GrantedScope = MirrorScope;
                return true;
            }
            if (Auth.Clients != null)
            {
                foreach (ClientRecord Record in Auth.Clients)
                {
                    if (
                        Record == null
                        || string.Equals(Record.ClientID, Auth.ClientID, StringComparison.Ordinal)
                    )
                    {
                        continue;
                    }
                    if (RecordTokenValid(Token, Record, NowUnix))
                    {
                        GrantedScope = string.IsNullOrWhiteSpace(Record.GrantedScope)
                            ? ReadScope
                            : Record.GrantedScope.Trim();
                        return true;
                    }
                }
            }
            return false;
        }

        // True when every requested scope token lies within the scope
        // set registered for this client. Clients registered before
        // scope persistence fall back to the server-supported set; an
        // empty request means the default ReadScope.

        internal bool IsScopeRegistered(string ClientID, string? RequestedScope)
        {
            // OAuth scopes are space-delimited, but tolerate comma
            // separators too: some clients join them for transport.

            string[] Requested = string.IsNullOrWhiteSpace(RequestedScope)
                ? [ReadScope]
                : RequestedScope.Split(
                    [' ', ','],
                    StringSplitOptions.RemoveEmptyEntries
                );
            string[] Allowed;
            EnsurePendingLoaded();
            if (PendingClientID == ClientID && !string.IsNullOrWhiteSpace(PendingScope))
            {
                Allowed = PendingScope.Split(
                    ' ',
                    StringSplitOptions.RemoveEmptyEntries
                );
            }
            else
            {
                string? Stored = null;
                SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
                if (Loaded.IsUsable)
                {
                    AuthSettings Auth = Loaded.Settings!.Auth;
                    if (
                        string.Equals(
                            Auth.RegisteredClientID,
                            ClientID,
                            StringComparison.Ordinal
                        )
                        && !string.IsNullOrWhiteSpace(Auth.RegisteredScope)
                    )
                    {
                        Stored = Auth.RegisteredScope;
                    }
                    else if (Auth.Clients != null)
                    {
                        ClientRecord? Record = Auth.Clients.FirstOrDefault(Entry =>
                            Entry != null
                            && string.Equals(
                                Entry.ClientID,
                                ClientID,
                                StringComparison.Ordinal
                            )
                        );
                        if (
                            Record != null
                            && !string.IsNullOrWhiteSpace(Record.GrantedScope)
                        )
                        {
                            Stored = Record.GrantedScope;
                        }
                    }
                }
                Allowed = Stored != null
                    ? Stored.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    : [ReadScope, OpenIDScope];
            }
            // Read/openid were always grantable by owner approval on
            // the consent screen (which displays the requested scope);
            // registrations that omitted an explicit scope historically
            // stored only the mcp:read default, so rejecting openid
            // here breaks reconnecting clients. The same applies to a
            // brand-new pending client requesting mcp:write (its
            // registration defaulted to mcp:read): write access is
            // owner-gated at the consent screen either way, so the
            // full server-supported set is always approvable there.
            // Standard OIDC profile/email/offline_access tokens are
            // likewise approvable (the server only acts on openid);
            // rejecting them broke real clients whose authorize
            // requests include them. Scope tokens outside this set
            // still require the stored registration scope to contain them.

            Allowed = Allowed
                .Union([
                    ReadScope,
                    OpenIDScope,
                    WriteScope,
                    "profile",
                    "email",
                    "offline_access",
                ])
                .ToArray();
            return Requested.All(Scope => Allowed.Contains(Scope));
        }

        private static bool RecordTokenValid(string Token, ClientRecord Record, long NowUnix)
        {
            bool CurrentExpired =
                !Record.AccessTokenIssuedAtUnixSeconds.HasValue
                || Record.AccessTokenIssuedAtUnixSeconds.Value <= 0
                || Record.AccessTokenIssuedAtUnixSeconds.Value > NowUnix + 300
                || NowUnix > Record.AccessTokenIssuedAtUnixSeconds.Value + TokenLifetimeSeconds;
            if (!CurrentExpired && TokenMatchesHash(Token, Record.AccessTokenHash))
            {
                return true;
            }
            bool PreviousExpired =
                !Record.PreviousAccessTokenIssuedAtUnixSeconds.HasValue
                || Record.PreviousAccessTokenIssuedAtUnixSeconds.Value <= 0
                || Record.PreviousAccessTokenIssuedAtUnixSeconds.Value > NowUnix + 300
                || NowUnix
                    > Record.PreviousAccessTokenIssuedAtUnixSeconds.Value + TokenLifetimeSeconds;
            bool GraceValid =
                Record.PreviousTokenValidUntilUnixSeconds.HasValue
                && NowUnix <= Record.PreviousTokenValidUntilUnixSeconds.Value;
            return !PreviousExpired
                && GraceValid
                && TokenMatchesHash(Token, Record.PreviousAccessTokenHash);
        }

        private static bool RecordRefreshTokenValid(string Token, ClientRecord Record, long NowUnix)
        {
            if (TokenMatchesHash(Token, Record.RefreshTokenHash))
            {
                return true;
            }
            bool GraceValid =
                Record.PreviousTokenValidUntilUnixSeconds.HasValue
                && NowUnix <= Record.PreviousTokenValidUntilUnixSeconds.Value;
            return GraceValid && TokenMatchesHash(Token, Record.PreviousRefreshTokenHash);
        }

        private bool IssueTokens(
            string ClientID,
            string GrantedScope,
            out string AccessToken,
            out string RefreshToken,
            bool PresentedPreviousToken = false
        )
        {
            string NewAccessToken = NewToken();
            string NewRefreshToken = NewToken();
            AccessToken = NewAccessToken;
            RefreshToken = NewRefreshToken;
            string NewAccessHash = HashSecret(NewAccessToken);
            string NewRefreshHash = HashSecret(NewRefreshToken);
            long IssuedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            long GraceUntil = DateTimeOffset.UtcNow.AddMinutes(PreviousTokenGraceMinutes).ToUnixTimeSeconds();
            SettingsUpdateResult Issued = SettingsLoader.UpdateSettings(Settings =>
            {
                // Dynamic registry: upsert this client's own record so
                // other approved clients keep working tokens. The flat
                // fields mirror this client as the most recent.

                Settings.Auth.Clients ??= [];
                ClientRecord? Record = Settings.Auth.Clients.FirstOrDefault(Entry =>
                    Entry != null
                    && string.Equals(Entry.ClientID, ClientID, StringComparison.Ordinal)
                );
                if (Record == null)
                {
                    Record = new ClientRecord { ClientID = ClientID };
                    Settings.Auth.Clients.Add(Record);
                }
                bool WasMirrorClient = string.Equals(
                    Settings.Auth.ClientID,
                    ClientID,
                    StringComparison.Ordinal
                );
                if (!PresentedPreviousToken)
                {
                    // Keep the outgoing pair valid for a short grace
                    // window: a client that refreshes twice concurrently
                    // (or retries with the pre-rotation refresh token)
                    // must not be locked out with invalid_grant and
                    // forced into a full reconnect.

                    Record.PreviousAccessTokenHash = Record.AccessTokenHash;
                    Record.PreviousAccessTokenIssuedAtUnixSeconds =
                        Record.AccessTokenIssuedAtUnixSeconds;
                    Record.PreviousRefreshTokenHash = Record.RefreshTokenHash;
                    Record.PreviousTokenValidUntilUnixSeconds = GraceUntil;
                    if (WasMirrorClient)
                    {
                        Settings.Auth.PreviousAccessTokenHash = Settings.Auth.AccessTokenHash;
                        Settings.Auth.PreviousAccessTokenIssuedAtUnixSeconds =
                            Settings.Auth.AccessTokenIssuedAtUnixSeconds;
                        Settings.Auth.PreviousRefreshTokenHash = Settings.Auth.RefreshTokenHash;
                        Settings.Auth.PreviousTokenValidUntilUnixSeconds = GraceUntil;
                    }
                    else
                    {
                        // A different client becomes the mirror: its
                        // flat previous slot mirrors ITS OWN record
                        // previous pair, never the outgoing mirror
                        // client's pair (which would let the new mirror
                        // refresh with the old mirror's token).

                        Settings.Auth.PreviousAccessTokenHash = Record.PreviousAccessTokenHash;
                        Settings.Auth.PreviousAccessTokenIssuedAtUnixSeconds =
                            Record.PreviousAccessTokenIssuedAtUnixSeconds;
                        Settings.Auth.PreviousRefreshTokenHash = Record.PreviousRefreshTokenHash;
                        Settings.Auth.PreviousTokenValidUntilUnixSeconds =
                            Record.PreviousTokenValidUntilUnixSeconds;
                    }
                }
                // PresentedPreviousToken (reuse of a superseded pair): the
                // previous slots and their original grace deadlines are
                // preserved untouched, so a replayed token cannot extend
                // its own lineage — it dies at the original deadline
                // and the displaced current pair is dropped.

                Settings.Auth.ClientID = ClientID;
                Settings.Auth.GrantedScope = GrantedScope;
                Settings.Auth.AccessTokenHash = NewAccessHash;
                Settings.Auth.AccessTokenIssuedAtUnixSeconds = IssuedAt;
                Settings.Auth.RefreshTokenHash = NewRefreshHash;
                Record.AccessTokenHash = NewAccessHash;
                Record.AccessTokenIssuedAtUnixSeconds = IssuedAt;
                Record.RefreshTokenHash = NewRefreshHash;
                Record.GrantedScope = GrantedScope;
                if (string.Equals(Settings.Auth.RegisteredClientID, ClientID, StringComparison.Ordinal))
                {
                    Record.ClientSecretHash = Settings.Auth.RegisteredClientSecretHash;
                    Record.RedirectURIs = Settings.Auth.RegisteredRedirectURIs != null
                        ? [.. Settings.Auth.RegisteredRedirectURIs]
                        : [];
                    Record.AuthMethod = Settings.Auth.RegisteredAuthMethod;
                    Record.GrantTypes = Settings.Auth.RegisteredGrantTypes != null
                        ? [.. Settings.Auth.RegisteredGrantTypes]
                        : [];
                }
                // Prune records whose pair and grace have both expired.

                Settings.Auth.Clients.RemoveAll(Entry =>
                    Entry != null
                    && Entry.AccessTokenIssuedAtUnixSeconds.HasValue
                    && IssuedAt > Entry.AccessTokenIssuedAtUnixSeconds.Value + TokenLifetimeSeconds
                    && (
                        !Entry.PreviousTokenValidUntilUnixSeconds.HasValue
                        || IssuedAt > Entry.PreviousTokenValidUntilUnixSeconds.Value
                    )
                );
            });
            if (Issued.Status != SettingsUpdateStatus.Updated)
            {
                // The tokens were minted but cannot be validated after
                // persistence failed; callers must not return them. The
                // previously persisted pair remains untouched and valid.

                App.Error(
                    "OAuth tokens could not be persisted: "
                    + (Issued.ErrorMessage ?? Issued.Status.ToString())
                );
                return false;
            }
            return true;
        }

        private static bool ValidateRefreshToken(string? Token, AuthSettings Auth)
        {
            if (TokenMatchesHash(Token, Auth.RefreshTokenHash))
            {
                return true;
            }
            return PreviousTokenStillValid(Auth)
                && TokenMatchesHash(Token, Auth.PreviousRefreshTokenHash);
        }

        internal static bool ScopeIncludesOpenID(string? Scope)
        {
            return !string.IsNullOrWhiteSpace(Scope)
                && Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    .Contains(OpenIDScope);
        }

        // The owner's email, when configured (environment override first,
        // then Auth.OwnerEmail). Returned by userinfo and id_tokens so
        // clients such as ChatGPT can fetch it for authorization domain
        // claiming; never invented when unset.

        internal static string? ResolveOwnerEmail()
        {
            string? EnvEmail = Environment.GetEnvironmentVariable("OPEN_GATE_OWNER_EMAIL")?.Trim();
            if (!string.IsNullOrEmpty(EnvEmail) && EnvEmail.Contains('@'))
            {
                return EnvEmail;
            }
            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
            if (Loaded.IsUsable)
            {
                string? Configured = Loaded.Settings!.Auth.OwnerEmail?.Trim();
                if (!string.IsNullOrEmpty(Configured) && Configured.Contains('@'))
                {
                    return Configured;
                }
            }
            return null;
        }

        private static RSA? GetOrCreateSigningKey()
        {
            lock (SigningKeyLock)
            {
                if (CachedSigningKey != null)
                {
                    return CachedSigningKey;
                }
                SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
                if (
                    Loaded.IsUsable
                    && !string.IsNullOrEmpty(Loaded.Settings!.Auth.IDTokenSigningKeyEncrypted)
                )
                {
                    try
                    {
                        string? DerBase64 = UnprotectSecret(
                            Loaded.Settings.Auth.IDTokenSigningKeyEncrypted
                        );
                        if (!string.IsNullOrEmpty(DerBase64))
                        {
                            RSA Imported = RSA.Create();
                            Imported.ImportPkcs8PrivateKey(
                                Convert.FromBase64String(DerBase64),
                                out _
                            );
                            CachedSigningKey = Imported;
                            CachedSigningKeyID = ComputeSigningKeyID(Imported);
                            return CachedSigningKey;
                        }
                    }
                    catch (Exception Ex)
                    when (Ex is CryptographicException or FormatException or ArgumentException)
                    {
                        App.Warning(
                            "Stored ID-token signing key could not be loaded; a new key will be generated: "
                            + Ex.Message
                        );
                    }
                }
                RSA Generated = RSA.Create(2048);
                try
                {
                    string DerBase64 = Convert.ToBase64String(Generated.ExportPkcs8PrivateKey());
                    string? Encrypted = ProtectSecret(DerBase64);
                    if (Encrypted != null)
                    {
                        SettingsUpdateResult Updated = SettingsLoader.UpdateSettings(Settings =>
                            Settings.Auth.IDTokenSigningKeyEncrypted = Encrypted
                        );
                        if (Updated.Status != SettingsUpdateStatus.Updated)
                        {
                            App.Warning(
                                "ID-token signing key could not be persisted; ID tokens will only verify during this session."
                            );
                        }
                    }
                }
                catch (Exception Ex) when (Ex is CryptographicException or ArgumentException)
                {
                    App.Warning(
                        "ID-token signing key could not be persisted; ID tokens will only verify during this session: "
                        + Ex.Message
                    );
                }
                CachedSigningKey = Generated;
                CachedSigningKeyID = ComputeSigningKeyID(Generated);
                return CachedSigningKey;
            }
        }

        private static string ComputeSigningKeyID(RSA Key)
        {
            return Convert.ToHexStringLower(SHA256.HashData(Key.ExportSubjectPublicKeyInfo()))[..16];
        }

        internal static (string Kid, byte[] Modulus, byte[] Exponent)? GetSigningPublicKey()
        {
            RSA? Key = GetOrCreateSigningKey();
            if (Key == null || CachedSigningKeyID == null)
            {
                return null;
            }
            RSAParameters Parameters = Key.ExportParameters(false);
            if (Parameters.Modulus == null || Parameters.Exponent == null)
            {
                return null;
            }
            return (CachedSigningKeyID, Parameters.Modulus, Parameters.Exponent);
        }

        private static string Base64URLEncode(byte[] Bytes)
        {
            return Convert.ToBase64String(Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        internal static string? CreateIDToken(string ClientID, string Issuer, string? Nonce)
        {
            RSA? Key = GetOrCreateSigningKey();
            if (Key == null || CachedSigningKeyID == null)
            {
                return null;
            }
            long IssuedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            Dictionary<string, object?> Header = new()
            {
                ["alg"] = "RS256",
                ["typ"] = "JWT",
                ["kid"] = CachedSigningKeyID,
            };
            Dictionary<string, object?> Claims = new()
            {
                ["iss"] = Issuer,
                ["sub"] = OwnerSubject,
                ["aud"] = ClientID,
                ["iat"] = IssuedAt,
                ["exp"] = IssuedAt + IDTokenLifetimeSeconds,
            };
            if (!string.IsNullOrWhiteSpace(Nonce))
            {
                Claims["nonce"] = Nonce;
            }
            string? Email = ResolveOwnerEmail();
            if (Email != null)
            {
                Claims["email"] = Email;
                Claims["email_verified"] = true;
            }
            string SigningInput =
                Base64URLEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(Header)))
                + "."
                + Base64URLEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(Claims)));
            byte[] Signature = Key.SignData(
                Encoding.ASCII.GetBytes(SigningInput),
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            );
            return SigningInput + "." + Base64URLEncode(Signature);
        }

        private bool ValidateClientSecret(string? ClientID, string? ClientSecret)
        {
            if (string.IsNullOrEmpty(ClientID) || string.IsNullOrEmpty(ClientSecret))
            {
                return false;
            }
            if (
                !ClientSecretHashes.TryGetValue(ClientID, out string? StoredHash)
                || string.IsNullOrEmpty(StoredHash)
            )
            {
                // Fall back to the persisted registration (survives
                // server restarts) before giving up: first the mirrored
                // latest client, then any dynamic-registry client.

                SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
                if (
                    Loaded.IsUsable
                    && string.Equals(
                        Loaded.Settings!.Auth.RegisteredClientID,
                        ClientID,
                        StringComparison.Ordinal
                    )
                    && !string.IsNullOrEmpty(Loaded.Settings.Auth.RegisteredClientSecretHash)
                )
                {
                    StoredHash = Loaded.Settings.Auth.RegisteredClientSecretHash;
                    ClientSecretHashes[ClientID] = StoredHash;
                }
                if (string.IsNullOrEmpty(StoredHash) && Loaded.IsUsable && Loaded.Settings!.Auth.Clients != null)
                {
                    ClientRecord? Record = Loaded.Settings.Auth.Clients.FirstOrDefault(Entry =>
                        string.Equals(Entry.ClientID, ClientID, StringComparison.Ordinal)
                    );
                    if (!string.IsNullOrEmpty(Record?.ClientSecretHash))
                    {
                        StoredHash = Record.ClientSecretHash;
                        ClientSecretHashes[ClientID] = StoredHash;
                    }
                }
                if (string.IsNullOrEmpty(StoredHash))
                {
                    return false;
                }
            }
            try
            {
                return CryptographicOperations.FixedTimeEquals(
                    Convert.FromHexString(StoredHash),
                    SHA256.HashData(Encoding.UTF8.GetBytes(ClientSecret))
                );
            }
            catch (Exception Ex) when (Ex is FormatException or ArgumentException)
            {
                return false;
            }
        }

        internal string? ResolveRegisteredAuthMethod(string ClientID)
        {
            if (TryResolveCIMDClient(ClientID, out Metadata? CIMDInfo))
            {
                return CIMDInfo!.AuthMethod;
            }
            if (ClientAuthMethods.TryGetValue(ClientID, out string? Method))
            {
                return Method;
            }
            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
            if (
                Loaded.IsUsable
                && string.Equals(
                    Loaded.Settings!.Auth.RegisteredClientID,
                    ClientID,
                    StringComparison.Ordinal
                )
            )
            {
                // Registrations persisted before the auth method was
                // recorded fail closed (null) here: an unknown method is
                // never silently downgraded to public. The browser
                // authorization flow re-establishes the method explicitly
                // (ActivateLegacyClient) with owner approval.

                string? Resolved = Loaded.Settings.Auth.RegisteredAuthMethod;
                if (Resolved != null)
                {
                    ClientAuthMethods[ClientID] = Resolved;
                }
                return Resolved;
            }
            if (Loaded.IsUsable && Loaded.Settings!.Auth.Clients != null)
            {
                ClientRecord? Record = Loaded.Settings.Auth.Clients.FirstOrDefault(Entry =>
                    string.Equals(Entry.ClientID, ClientID, StringComparison.Ordinal)
                );
                if (!string.IsNullOrEmpty(Record?.AuthMethod))
                {
                    ClientAuthMethods[ClientID] = Record.AuthMethod;
                    return Record.AuthMethod;
                }
            }
            return null;
        }

        // Enforces the client's registered token-endpoint authentication
        // method. Confidential clients must authenticate with a valid
        // secret via their registered method (Basic or POST, never both);
        // public (none) clients must present their client_id and no
        // secret at all.

        internal bool AuthenticateClient(
            string ExpectedClientID,
            string? BasicId,
            string? BasicSecret,
            string? FormId,
            string? FormSecret,
            out string ErrorDescription,
            string? ClientAssertion = null,
            string? ClientAssertionType = null,
            string? AssertionAudience = null
        )
        {
            ErrorDescription = "Client authentication failed.";
            string? Method = ResolveRegisteredAuthMethod(ExpectedClientID);
            if (Method == null)
            {
                // Unknown or revoked client, or a legacy registration
                // whose method was never established: fail closed.

                return false;
            }
            bool HasBasic = BasicId != null;
            bool HasPostSecret = !string.IsNullOrEmpty(FormSecret);
            if (HasBasic && HasPostSecret)
            {
                ErrorDescription = "Conflicting client authentication methods.";
                return false;
            }
            if (Method == "private_key_jwt")
            {
                if (HasBasic || HasPostSecret)
                {
                    ErrorDescription = "Conflicting client authentication methods.";
                    return false;
                }
                if (string.IsNullOrEmpty(FormId) || FormId != ExpectedClientID)
                {
                    ErrorDescription = "Client identity missing or does not match.";
                    return false;
                }
                if (
                    !TryResolveCIMDClient(ExpectedClientID, out Metadata? CIMDInfo)
                    || CIMDInfo == null
                )
                {
                    return false;
                }
                return VerifyCIMDClientAssertion(
                    CIMDInfo,
                    ClientAssertion,
                    ClientAssertionType,
                    AssertionAudience ?? string.Empty,
                    out ErrorDescription
                );
            }
            if (Method == "none")
            {
                if (HasBasic || HasPostSecret)
                {
                    ErrorDescription = "Public client must not present a client secret.";
                    return false;
                }
                if (string.IsNullOrEmpty(FormId) || FormId != ExpectedClientID)
                {
                    ErrorDescription = "Client identity missing or does not match.";
                    return false;
                }
                return true;
            }
            if (Method == "client_secret_basic")
            {
                if (!HasBasic || HasPostSecret || BasicId != ExpectedClientID)
                {
                    return false;
                }
                return ValidateClientSecret(ExpectedClientID, BasicSecret);
            }
            if (Method == "client_secret_post")
            {
                if (HasBasic || !HasPostSecret || FormId != ExpectedClientID)
                {
                    return false;
                }
                return ValidateClientSecret(ExpectedClientID, FormSecret);
            }
            return false;
        }

        // Persists a newly registered client into the pending slot only.
        // A pending registration has no MCP access and does not disturb
        // the currently active client until the owner approves it in
        // the browser authorization flow (PersistActivation).

        internal bool PersistPendingRegistration(
            string ClientID,
            string SecretHash,
            List<string> RedirectURIs,
            string AuthMethod,
            List<string> GrantTypes,
            string Scope
        )
        {
            SettingsUpdateResult Updated = SettingsLoader.UpdateSettings(Settings =>
            {
                Settings.Auth.PendingClientID = ClientID;
                Settings.Auth.PendingClientSecretHash = SecretHash;
                Settings.Auth.PendingRedirectURIs = [.. RedirectURIs];
                Settings.Auth.PendingAuthMethod = AuthMethod;
                Settings.Auth.PendingGrantTypes = [.. GrantTypes];
                Settings.Auth.PendingScope = Scope;
            });
            if (Updated.Status != SettingsUpdateStatus.Updated)
            {
                App.Warning(
                    "OAuth pending registration could not be persisted: "
                    + (Updated.ErrorMessage ?? Updated.Status.ToString())
                );
                return false;
            }
            return true;
        }

        // Atomically activates the pending client as a registered
        // client: installs its registration (mirrored in both the flat
        // fields and its dynamic registry record), clears the pending
        // slot, and resets the legacy token mirror until first issuance.
        // Other approved clients keep their registrations and tokens —
        // activating a new client never revokes them; only an owner
        // secret rotation clears every client. In-memory mirror state
        // is swapped by the caller only after this succeeds.

        internal bool PersistActivation(
            string ClientID,
            string SecretHash,
            List<string> RedirectURIs,
            string AuthMethod,
            List<string> GrantTypes,
            string Scope
        )
        {
            SettingsUpdateResult Updated = SettingsLoader.UpdateSettings(Settings =>
            {
                Settings.Auth.RegisteredClientID = ClientID;
                Settings.Auth.RegisteredClientSecretHash = SecretHash;
                Settings.Auth.RegisteredRedirectURIs = [.. RedirectURIs];
                Settings.Auth.RegisteredAuthMethod = AuthMethod;
                Settings.Auth.RegisteredGrantTypes = [.. GrantTypes];
                Settings.Auth.RegisteredScope = Scope;
                Settings.Auth.PendingClientID = null;
                Settings.Auth.PendingClientSecretHash = null;
                Settings.Auth.PendingRedirectURIs = [];
                Settings.Auth.PendingAuthMethod = null;
                Settings.Auth.PendingGrantTypes = [];
                Settings.Auth.PendingScope = null;
                Settings.Auth.ClientID = null;
                Settings.Auth.AccessTokenHash = null;
                Settings.Auth.AccessTokenIssuedAtUnixSeconds = null;
                Settings.Auth.RefreshTokenHash = null;
                Settings.Auth.PreviousAccessTokenHash = null;
                Settings.Auth.PreviousAccessTokenIssuedAtUnixSeconds = null;
                Settings.Auth.PreviousRefreshTokenHash = null;
                Settings.Auth.PreviousTokenValidUntilUnixSeconds = null;
                Settings.Auth.Clients ??= [];
                ClientRecord? Record = Settings.Auth.Clients.FirstOrDefault(Entry =>
                    string.Equals(Entry.ClientID, ClientID, StringComparison.Ordinal)
                );
                if (Record == null)
                {
                    Record = new ClientRecord { ClientID = ClientID };
                    Settings.Auth.Clients.Add(Record);
                }
                Record.ClientSecretHash = SecretHash;
                Record.RedirectURIs = [.. RedirectURIs];
                Record.AuthMethod = AuthMethod;
                Record.GrantTypes = [.. GrantTypes];
            });
            if (Updated.Status != SettingsUpdateStatus.Updated)
            {
                App.Warning(
                    "OAuth client activation could not be persisted: "
                    + (Updated.ErrorMessage ?? Updated.Status.ToString())
                );
                return false;
            }
            return true;
        }

        // Re-seeds the in-memory registration dictionaries from the
        // persisted single-client registration (used to roll back a
        // failed registration replacement).

        internal void RestorePersistedRegistration()
        {
            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
            if (
                !Loaded.IsUsable
                || string.IsNullOrEmpty(Loaded.Settings!.Auth.RegisteredClientID)
            )
            {
                return;
            }
            string PersistedId = Loaded.Settings.Auth.RegisteredClientID;
            if (!string.IsNullOrEmpty(Loaded.Settings.Auth.RegisteredClientSecretHash))
            {
                ClientSecretHashes[PersistedId] = Loaded.Settings.Auth.RegisteredClientSecretHash;
            }
            if (Loaded.Settings.Auth.RegisteredRedirectURIs != null)
            {
                ClientRedirectURIs[PersistedId] = [.. Loaded.Settings.Auth.RegisteredRedirectURIs];
            }
            if (!string.IsNullOrEmpty(Loaded.Settings.Auth.RegisteredAuthMethod))
            {
                ClientAuthMethods[PersistedId] = Loaded.Settings.Auth.RegisteredAuthMethod;
            }
            if (Loaded.Settings.Auth.RegisteredGrantTypes != null)
            {
                ClientGrantTypes[PersistedId] = [.. Loaded.Settings.Auth.RegisteredGrantTypes];
            }
        }

        internal void EnsurePendingLoaded()
        {
            if (PendingClientID != null)
            {
                return;
            }
            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
            if (
                Loaded.IsUsable
                && !string.IsNullOrEmpty(Loaded.Settings!.Auth.PendingClientID)
            )
            {
                PendingClientID = Loaded.Settings.Auth.PendingClientID;
                PendingClientSecretHash = Loaded.Settings.Auth.PendingClientSecretHash;
                PendingRedirectURIs =
                    Loaded.Settings.Auth.PendingRedirectURIs != null
                        ? [.. Loaded.Settings.Auth.PendingRedirectURIs]
                        : [];
                PendingAuthMethod = Loaded.Settings.Auth.PendingAuthMethod;
                PendingGrantTypes =
                    Loaded.Settings.Auth.PendingGrantTypes != null
                        ? [.. Loaded.Settings.Auth.PendingGrantTypes]
                        : [];
                PendingScope = Loaded.Settings.Auth.PendingScope;
            }
        }

        internal string[]? ResolveRegisteredGrants(string ClientID)
        {
            if (TryResolveCIMDClient(ClientID, out Metadata? CIMDInfo))
            {
                return CIMDInfo!.GrantTypes;
            }
            if (ClientGrantTypes.TryGetValue(ClientID, out string[]? Grants))
            {
                return Grants;
            }
            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
            if (
                Loaded.IsUsable
                && string.Equals(
                    Loaded.Settings!.Auth.RegisteredClientID,
                    ClientID,
                    StringComparison.Ordinal
                )
                && Loaded.Settings.Auth.RegisteredGrantTypes != null
            )
            {
                Grants = [.. Loaded.Settings.Auth.RegisteredGrantTypes];
                ClientGrantTypes[ClientID] = Grants;
                return Grants;
            }
            if (Loaded.IsUsable && Loaded.Settings!.Auth.Clients != null)
            {
                ClientRecord? Record = Loaded.Settings.Auth.Clients.FirstOrDefault(Entry =>
                    string.Equals(Entry.ClientID, ClientID, StringComparison.Ordinal)
                );
                if (Record?.GrantTypes != null)
                {
                    Grants = [.. Record.GrantTypes];
                    ClientGrantTypes[ClientID] = Grants;
                    return Grants;
                }
            }
            return null;
        }

        internal bool IsPersistedActiveClient(string ClientID)
        {
            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
            return Loaded.IsUsable
                && string.Equals(
                    Loaded.Settings!.Auth.RegisteredClientID,
                    ClientID,
                    StringComparison.Ordinal
                );
        }

        // Activates the pending client after owner approval in the
        // browser: persists it as a registered client alongside any
        // previously approved clients (their tokens stay valid), then
        // swaps the in-memory mirrors for this client and clears
        // outstanding authorization codes.
        // Caller must hold TokenIssuanceLock.

        internal bool ActivatePendingClient(string ClientID)
        {
            if (
                PendingClientID != ClientID
                || PendingClientSecretHash == null
                || PendingAuthMethod == null
            )
            {
                return false;
            }
            if (
                !PersistActivation(
                    ClientID,
                    PendingClientSecretHash,
                    [.. PendingRedirectURIs],
                    PendingAuthMethod,
                    [.. PendingGrantTypes],
                    PendingScope ?? ReadScope
                )
            )
            {
                return false;
            }
            ClientSecretHashes[ClientID] = PendingClientSecretHash;
            ClientRedirectURIs[ClientID] = PendingRedirectURIs;
            ClientAuthMethods[ClientID] = PendingAuthMethod;
            ClientGrantTypes[ClientID] = PendingGrantTypes;
            PendingClientID = null;
            PendingClientSecretHash = null;
            PendingRedirectURIs = [];
            PendingAuthMethod = null;
            PendingGrantTypes = [];
            PendingScope = null;
            Codes.Clear();
            return true;
        }

        // Re-establishes method/grants for a legacy persisted client
        // whose registration predates those fields, when the owner
        // approves it again in the browser. Tokens are preserved (the
        // same client continues); token expiry migration still applies
        // through the refresh grant.

        internal bool ActivateLegacyClient(string ClientID)
        {
            // A legacy registration with a stored client secret was a
            // confidential client: reactivation must not silently
            // downgrade it to a public client (auth method "none"),
            // which would discard the secret requirement entirely.

            string LegacyMethod = "none";
            bool Matched = false;
            SettingsUpdateResult Updated = SettingsLoader.UpdateSettings(Settings =>
            {
                if (Settings.Auth.RegisteredClientID == ClientID)
                {
                    Matched = true;
                    LegacyMethod = string.IsNullOrEmpty(
                        Settings.Auth.RegisteredClientSecretHash
                    )
                        ? "none"
                        : "client_secret_basic";
                    Settings.Auth.RegisteredAuthMethod = LegacyMethod;
                    Settings.Auth.RegisteredGrantTypes =
                    [
                        "authorization_code",
                        "refresh_token",
                    ];
                }
            });
            if (!Matched)
            {
                // The registration changed under us (e.g. owner-secret
                // rotation cleared it): caching a guessed method for a
                // client that no longer matches would misdirect later
                // authentication, so fail without caching anything.

                return false;
            }
            if (Updated.Status != SettingsUpdateStatus.Updated)
            {
                App.Warning(
                    "Legacy OAuth client activation could not be persisted: "
                    + (Updated.ErrorMessage ?? Updated.Status.ToString())
                );
                return false;
            }
            ClientAuthMethods[ClientID] = LegacyMethod;
            ClientGrantTypes[ClientID] = ["authorization_code", "refresh_token"];
            return true;
        }

        private bool TryGetRegisteredRedirectURIs(string ClientID, out string[]? RedirectURIs)
        {
            if (TryResolveCIMDClient(ClientID, out Metadata? CIMDInfo))
            {
                RedirectURIs = CIMDInfo!.RedirectURIs;
                return true;
            }
            if (ClientRedirectURIs.TryGetValue(ClientID, out RedirectURIs))
            {
                return true;
            }
            EnsurePendingLoaded();
            if (PendingClientID == ClientID)
            {
                RedirectURIs = PendingRedirectURIs;
                return true;
            }
            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
            if (
                Loaded.IsUsable
                && string.Equals(
                    Loaded.Settings!.Auth.RegisteredClientID,
                    ClientID,
                    StringComparison.Ordinal
                )
                && Loaded.Settings.Auth.RegisteredRedirectURIs != null
            )
            {
                RedirectURIs = [.. Loaded.Settings.Auth.RegisteredRedirectURIs];
                ClientRedirectURIs[ClientID] = RedirectURIs;
                if (!string.IsNullOrEmpty(Loaded.Settings.Auth.RegisteredClientSecretHash))
                {
                    ClientSecretHashes.TryAdd(
                        ClientID,
                        Loaded.Settings.Auth.RegisteredClientSecretHash
                    );
                }
                if (!string.IsNullOrEmpty(Loaded.Settings.Auth.RegisteredAuthMethod))
                {
                    ClientAuthMethods.TryAdd(
                        ClientID,
                        Loaded.Settings.Auth.RegisteredAuthMethod
                    );
                }
                return true;
            }
            if (
                Loaded.IsUsable
                && string.Equals(
                    Loaded.Settings!.Auth.PendingClientID,
                    ClientID,
                    StringComparison.Ordinal
                )
                && Loaded.Settings.Auth.PendingRedirectURIs != null
            )
            {
                PendingClientID = ClientID;
                PendingClientSecretHash = Loaded.Settings.Auth.PendingClientSecretHash;
                PendingRedirectURIs = [.. Loaded.Settings.Auth.PendingRedirectURIs];
                PendingAuthMethod = Loaded.Settings.Auth.PendingAuthMethod;
                PendingGrantTypes =
                    Loaded.Settings.Auth.PendingGrantTypes != null
                        ? [.. Loaded.Settings.Auth.PendingGrantTypes]
                        : [];
                RedirectURIs = PendingRedirectURIs;
                return true;
            }
            if (Loaded.IsUsable && Loaded.Settings!.Auth.Clients != null)
            {
                ClientRecord? Record = Loaded.Settings.Auth.Clients.FirstOrDefault(Entry =>
                    string.Equals(Entry.ClientID, ClientID, StringComparison.Ordinal)
                );
                if (Record?.RedirectURIs != null)
                {
                    RedirectURIs = [.. Record.RedirectURIs];
                    ClientRedirectURIs[ClientID] = RedirectURIs;
                    if (!string.IsNullOrEmpty(Record.ClientSecretHash))
                    {
                        ClientSecretHashes.TryAdd(ClientID, Record.ClientSecretHash);
                    }
                    if (!string.IsNullOrEmpty(Record.AuthMethod))
                    {
                        ClientAuthMethods.TryAdd(ClientID, Record.AuthMethod);
                    }
                    if (Record.GrantTypes != null)
                    {
                        ClientGrantTypes.TryAdd(ClientID, [.. Record.GrantTypes]);
                    }
                    return true;
                }
            }
            RedirectURIs = null;
            return false;
        }

        internal bool IsRedirectURIRegistered(string ClientID, string RedirectURI)
        {
            return TryGetRegisteredRedirectURIs(ClientID, out string[]? Registered)
                && Registered!.Any(Entry => RedirectMatches(Entry, RedirectURI));
        }

        private static bool RedirectMatches(string Registered, string Submitted)
        {
            if (string.Equals(Registered, Submitted, StringComparison.Ordinal))
            {
                return true;
            }
            // RFC 8252 loopback agility: http loopback redirect URIs may
            // vary the port; scheme, host, path, and query must still match.

            if (
                !Uri.TryCreate(Registered, UriKind.Absolute, out Uri? RegisteredURI)
                || !Uri.TryCreate(Submitted, UriKind.Absolute, out Uri? SubmittedURI)
            )
            {
                return false;
            }
            if (
                !string.Equals(RegisteredURI.Scheme, "http", StringComparison.OrdinalIgnoreCase)
                || !string.Equals(SubmittedURI.Scheme, "http", StringComparison.OrdinalIgnoreCase)
                || !IsLoopbackHost(RegisteredURI.Host)
                || !IsLoopbackHost(SubmittedURI.Host)
            )
            {
                return false;
            }
            return string.Equals(
                    RegisteredURI.Host,
                    SubmittedURI.Host,
                    StringComparison.OrdinalIgnoreCase
                )
                && string.Equals(
                    RegisteredURI.AbsolutePath,
                    SubmittedURI.AbsolutePath,
                    StringComparison.Ordinal
                )
                && string.Equals(RegisteredURI.Query, SubmittedURI.Query, StringComparison.Ordinal);
        }

        private static bool IsLoopbackHost(string Host)
        {
            return Host is "localhost" or "127.0.0.1" or "::1";
        }

        // Counts failed PKCE verifications per authorization code and
        // burns the code after repeated failures, so a stolen code
        // cannot be probed at the token endpoint without limit.

        private const int MaxCodeVerificationFailures = 3;

        internal void RecordCodeVerificationFailure(string Code)
        {
            lock (CodeVerificationFailureLock)
            {
                int Count = CodeVerificationFailures.GetValueOrDefault(Code) + 1;
                if (Count >= MaxCodeVerificationFailures)
                {
                    _ = Codes.TryRemove(Code, out _);
                    CodeVerificationFailures.Remove(Code);
                }
                else
                {
                    CodeVerificationFailures[Code] = Count;
                }
            }
        }

        internal void ClearCodeVerificationFailures(string Code)
        {
            lock (CodeVerificationFailureLock)
            {
                CodeVerificationFailures.Remove(Code);
            }
        }

        // Atomically counts one authorize attempt against the
        // per-client bucket (all clients) and the global bucket
        // (approved clients only, so an attacker registering fresh
        // pending clients cannot lock out legitimate approvals).
        // Counting happens before secret validation, so parallel
        // guesses cannot all pass a check-then-record race.

        internal bool TryRegisterAuthorizeAttempt(string ClientID)
        {
            if (string.IsNullOrEmpty(ClientID))
            {
                return false;
            }
            bool ApprovedClient = IsApprovedClient(ClientID);
            lock (AuthorizeAttemptLock)
            {
                if (
                    !FailedAuthorizeAttemptsByClient.TryGetValue(
                        ClientID,
                        out Queue<DateTime>? Queue
                    )
                )
                {
                    Queue = new Queue<DateTime>();
                    FailedAuthorizeAttemptsByClient[ClientID] = Queue;
                }
                PruneFailedAuthorizeAttempts(Queue);
                PruneFailedAuthorizeAttempts(GlobalFailedAuthorizeAttempts);
                if (Queue.Count >= MaxFailedAuthorizeAttempts)
                {
                    return false;
                }
                if (
                    ApprovedClient
                    && GlobalFailedAuthorizeAttempts.Count >= MaxGlobalFailedAuthorizeAttempts
                )
                {
                    return false;
                }
                Queue.Enqueue(DateTime.UtcNow);
                if (ApprovedClient)
                {
                    GlobalFailedAuthorizeAttempts.Enqueue(DateTime.UtcNow);
                }
                SweepExpiredAuthorizeBuckets();
                return true;
            }
        }

        private bool IsApprovedClient(string ClientID)
        {
            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
            if (!Loaded.IsUsable)
            {
                return false;
            }
            AuthSettings Auth = Loaded.Settings!.Auth;
            if (
                string.Equals(Auth.RegisteredClientID, ClientID, StringComparison.Ordinal)
            )
            {
                return true;
            }
            return Auth.Clients != null
                && Auth.Clients.Any(Entry =>
                    Entry != null
                    && string.Equals(Entry.ClientID, ClientID, StringComparison.Ordinal)
                );
        }

        internal bool IsRegisterRateLimited()
        {
            lock (AuthorizeAttemptLock)
            {
                PruneFailedAuthorizeAttempts(RegisterAttempts);
                return RegisterAttempts.Count >= MaxRegisterAttemptsPerMinute;
            }
        }

        internal void RecordRegisterAttempt()
        {
            lock (AuthorizeAttemptLock)
            {
                PruneFailedAuthorizeAttempts(RegisterAttempts);
                RegisterAttempts.Enqueue(DateTime.UtcNow);
            }
        }

        // Bounds rate-limit storage: expired per-client buckets are
        // dropped during sweeps triggered by new failures, so rotation
        // through many client IDs cannot accumulate state forever.

        private void SweepExpiredAuthorizeBuckets()
        {
            if (FailedAuthorizeAttemptsByClient.Count <= 1024)
            {
                return;
            }
            List<string> ExpiredKeys = [];
            foreach (KeyValuePair<string, Queue<DateTime>> Entry in
                FailedAuthorizeAttemptsByClient)
            {
                PruneFailedAuthorizeAttempts(Entry.Value);
                if (Entry.Value.Count == 0)
                {
                    ExpiredKeys.Add(Entry.Key);
                }
            }
            foreach (string Key in ExpiredKeys)
            {
                FailedAuthorizeAttemptsByClient.Remove(Key);
            }
        }

        internal void ClearFailedAuthorizeAttempts(string ClientID)
        {
            lock (AuthorizeAttemptLock)
            {
                FailedAuthorizeAttemptsByClient.Remove(ClientID);
            }
        }

        private static void PruneFailedAuthorizeAttempts(Queue<DateTime> Queue)
        {
            DateTime Cutoff = DateTime.UtcNow.AddSeconds(-FailedAuthorizeWindowSeconds);
            while (Queue.Count > 0 && Queue.Peek() < Cutoff)
            {
                _ = Queue.Dequeue();
            }
        }

        // Persists a DPAPI-encrypted copy of the owner secret (bound to
        // the current Windows user) so later launches can display it in
        // the footer without the plaintext ever touching disk. Skips the
        // write when the stored copy already decrypts to the same value.

        private static void PersistEncryptedSecret(string Plaintext)
        {
            try
            {
                SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();
                if (!Loaded.IsUsable)
                {
                    return;
                }
                if (
                    string.Equals(
                        UnprotectSecret(Loaded.Settings!.Auth.OwnerSecretEncrypted),
                        Plaintext,
                        StringComparison.Ordinal
                    )
                )
                {
                    return;
                }
                string? Encrypted = ProtectSecret(Plaintext);
                if (Encrypted == null)
                {
                    App.Warning(
                        "Owner secret could not be encrypted for session restore; "
                        + "it will only be shown this session."
                    );
                    return;
                }
                SettingsUpdateResult Updated = SettingsLoader.UpdateSettings(Settings =>
                    Settings.Auth.OwnerSecretEncrypted = Encrypted
                );
                if (Updated.Status == SettingsUpdateStatus.SaveFailed)
                {
                    App.Warning(
                        "Encrypted owner secret could not be persisted: "
                        + (Updated.ErrorMessage ?? Updated.Status.ToString())
                    );
                }
            }
            catch (Exception Ex)
            {
                App.Warning("Encrypted owner secret could not be persisted: " + Ex.Message);
            }
        }

        private const uint CryptProtectUiForbidden = 0x00000001;

        [StructLayout(LayoutKind.Sequential)]
        private struct DataBlob
        {
            public uint CbData;
            public nint PbData;
        }

        private static string? ProtectSecret(string Plaintext)
        {
            byte[] PlainBytes = Encoding.UTF8.GetBytes(Plaintext);
            nint PlainPtr = Marshal.AllocHGlobal(PlainBytes.Length);
            try
            {
                Marshal.Copy(PlainBytes, 0, PlainPtr, PlainBytes.Length);
                DataBlob Input = new() { CbData = (uint)PlainBytes.Length, PbData = PlainPtr };
                if (
                    !CryptProtectData(
                        ref Input,
                        nint.Zero,
                        nint.Zero,
                        nint.Zero,
                        nint.Zero,
                        CryptProtectUiForbidden,
                        out DataBlob Output
                    )
                )
                {
                    return null;
                }
                try
                {
                    byte[] Buffer = new byte[Output.CbData];
                    Marshal.Copy(Output.PbData, Buffer, 0, Buffer.Length);
                    return Convert.ToBase64String(Buffer);
                }
                finally
                {
                    _ = LocalFree(Output.PbData);
                }
            }
            catch (Exception)
            {
                return null;
            }
            finally
            {
                Marshal.FreeHGlobal(PlainPtr);
            }
        }

        private static string? UnprotectSecret(string? EncryptedBase64)
        {
            if (string.IsNullOrEmpty(EncryptedBase64))
            {
                return null;
            }
            byte[] EncryptedBytes;
            try
            {
                EncryptedBytes = Convert.FromBase64String(EncryptedBase64);
            }
            catch (FormatException)
            {
                return null;
            }
            nint EncryptedPtr = Marshal.AllocHGlobal(EncryptedBytes.Length);
            try
            {
                Marshal.Copy(EncryptedBytes, 0, EncryptedPtr, EncryptedBytes.Length);
                DataBlob Input = new()
                {
                    CbData = (uint)EncryptedBytes.Length,
                    PbData = EncryptedPtr,
                };
                if (
                    !CryptUnprotectData(
                        ref Input,
                        nint.Zero,
                        nint.Zero,
                        nint.Zero,
                        nint.Zero,
                        CryptProtectUiForbidden,
                        out DataBlob Output
                    )
                )
                {
                    return null;
                }
                try
                {
                    byte[] Buffer = new byte[Output.CbData];
                    Marshal.Copy(Output.PbData, Buffer, 0, Buffer.Length);
                    return Encoding.UTF8.GetString(Buffer);
                }
                finally
                {
                    _ = LocalFree(Output.PbData);
                }
            }
            catch (Exception)
            {
                return null;
            }
            finally
            {
                Marshal.FreeHGlobal(EncryptedPtr);
            }
        }

        [LibraryImport("crypt32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool CryptProtectData(
            ref DataBlob PDataIn,
            nint SzDataDescr,
            nint POptionalEntropy,
            nint PvReserved,
            nint PPromptStruct,
            uint DFlags,
            out DataBlob PDataOut
        );

        [LibraryImport("crypt32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool CryptUnprotectData(
            ref DataBlob PDataIn,
            nint SzDataDescr,
            nint POptionalEntropy,
            nint PvReserved,
            nint PPromptStruct,
            uint DFlags,
            out DataBlob PDataOut
        );

        [LibraryImport("kernel32.dll")]
        private static partial nint LocalFree(nint HMem);

        internal static void MapEndpoints(WebApplication App, Service Service)
        {
            MapDiscoveryEndpoints(App, Service);
            MapAuthorizationEndpoints(App, Service);
            MapTokenEndpoints(App, Service);
        }
    }
}
