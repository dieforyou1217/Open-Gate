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

        internal readonly Lock TokenIssuanceLock = new();
        internal const string MCPPath = "/mcp";
        internal const string OpenIDScope = "openid";
        internal const string ReadScope = "mcp:read";
        internal const string WriteScope = "mcp:write";
        internal const string GrantedScopeItemKey = "OpenGateGrantedScope";
        internal const string TrustedLoopbackItemKey = "OpenGateTrustedLoopback";
        internal const string OwnerSubject = "open-gate-owner";
        internal const string FullAccessScope = ReadScope + " " + WriteScope;
        private readonly ConcurrentDictionary<string, PendingCode> Codes = new();
        private string? PendingScope;
        private static readonly Lock SigningKeyLock = new();
        private string? PendingClientID;
        private readonly ConcurrentDictionary<string, string[]> ClientGrantTypes = new();
        private readonly Queue<DateTime> RegisterAttempts = new();
        private static RSA? CachedSigningKey;
        private string[] PendingGrantTypes = [];
        private readonly ConcurrentDictionary<string, string> ClientSecretHashes = new();
        private readonly ConcurrentDictionary<string, string[]> ClientRedirectURIs = new();
        private static string? CachedSigningKeyID;
        private static volatile string? SessionOwnerSecret;
        private string[] PendingRedirectURIs = [];
        private const int TokenLifetimeSeconds = 31536000;
        private readonly Lock AuthorizeAttemptLock = new();
        private static volatile bool OwnerSecretHashKnown;
        private const int IDTokenLifetimeSeconds = 3600;
        private string? PendingClientSecretHash;
        private readonly Dictionary<string, int> CodeVerificationFailures = [];
        private const int PreviousTokenGraceMinutes = 10;
        private const int MaxFailedAuthorizeAttempts = 5;
        private readonly ConcurrentDictionary<string, string> ClientAuthenticationMethods = new();
        private string? PendingAuthenticationMethod;
        private readonly Lock CodeVerificationFailureLock = new();
        private const int MaxRegisterAttemptsPerMinute = 30;
        private const int FailedAuthorizeWindowSeconds = 60;
        private readonly Queue<DateTime> GlobalFailedAuthorizeAttempts = new();
        private readonly Dictionary<string, Queue<DateTime>> FailedAuthorizeAttemptsByClient =
            [];
        private const int AuthorizationCodeLifetimeMinutes = 10;
        private const int MaxGlobalFailedAuthorizeAttempts = 20;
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

        private void ClearAllClientState()

        {
            Codes.Clear();
            ClientSecretHashes.Clear();
            ClientRedirectURIs.Clear();
            ClientAuthenticationMethods.Clear();
            ClientGrantTypes.Clear();

            using (TokenIssuanceLock.EnterScope())

            {

                PendingClientID = null;
                PendingClientSecretHash = null;
                PendingRedirectURIs = [];
                PendingAuthenticationMethod = null;
                PendingGrantTypes = [];
                PendingScope = null;

            }

            using (CodeVerificationFailureLock.EnterScope())

            {
                CodeVerificationFailures.Clear();
            }

            using (AuthorizeAttemptLock.EnterScope())

            {
                FailedAuthorizeAttemptsByClient.Clear();
                GlobalFailedAuthorizeAttempts.Clear();
            }

        }

        private static void ClearAllClientRegistrations(AuthenticationSettings Authentication)

        {
            Authentication.RegisteredClientID = null;
            Authentication.RegisteredClientSecretHash = null;
            Authentication.RegisteredRedirectURIs = [];
            Authentication.RegisteredAuthenticationMethod = null;
            Authentication.RegisteredGrantTypes = [];
            Authentication.RegisteredScope = null;
            Authentication.PendingClientID = null;
            Authentication.PendingClientSecretHash = null;
            Authentication.PendingRedirectURIs = [];
            Authentication.PendingAuthenticationMethod = null;
            Authentication.PendingGrantTypes = [];
            Authentication.PendingScope = null;

        }

        internal (string? Hash, string? NewPlaintext) EnsureOwnerSecret()

        {
            string? EnvironmentSecret = Environment.GetEnvironmentVariable(
                "OPEN_GATE_ACCESS_SECRET"
            );

            if (!string.IsNullOrEmpty(EnvironmentSecret))

            {
                SessionOwnerSecret = EnvironmentSecret;
                OwnerSecretHashKnown = true;

                string EnvironmentHash = HashSecret(EnvironmentSecret);
                string? EnvironmentEncrypted = ProtectSecret(EnvironmentSecret);
                SettingsLoadResult Loaded = SettingsLoader.LoadOrCreateDetailed();

                if (
                    Loaded.IsUsable
                    && !string.Equals(
                        Loaded.Settings!.Authentication.OwnerSecretHash,
                        EnvironmentHash,
                        StringComparison.Ordinal
                    )
                )

                {
                    SettingsUpdateResult EnvironmentUpdate = SettingsLoader.UpdateSettings(Settings =>
                    {
                        Settings.Authentication.OwnerSecretHash = EnvironmentHash;
                        Settings.Authentication.AccessTokenHash = null;
                        Settings.Authentication.RefreshTokenHash = null;
                        Settings.Authentication.ClientID = null;
                        Settings.Authentication.Clients = [];

                        ClearAllClientRegistrations(Settings.Authentication);

                        Settings.Authentication.PreviousAccessTokenHash = null;
                        Settings.Authentication.PreviousRefreshTokenHash = null;
                        Settings.Authentication.PreviousTokenValidUntilUnixSeconds = null;
                        Settings.Authentication.AccessTokenIssuedAtUnixSeconds = null;
                        Settings.Authentication.PreviousAccessTokenIssuedAtUnixSeconds = null;

                        if (EnvironmentEncrypted != null)

                        {
                            Settings.Authentication.OwnerSecretEncrypted = EnvironmentEncrypted;

                        }

                    });

                    if (EnvironmentUpdate.Status == SettingsUpdateStatus.SaveFailed)

                    {
                        App.Warning(
                            "OAuth owner secret could not be persisted: "
                            + (EnvironmentUpdate.ErrorMessage ?? EnvironmentUpdate.Status.ToString())
                        );
                    }
                    else

                    {
                        ClearAllClientState();
                    }

                }
                else

                {
                    PersistEncryptedSecret(EnvironmentSecret);
                }

                return (EnvironmentHash, null);

            }

            SettingsLoadResult Existing = SettingsLoader.LoadOrCreateDetailed();

            if (!Existing.IsUsable)

            {
                return (null, null);

            }

            if (!string.IsNullOrEmpty(Existing.Settings!.Authentication.OwnerSecretHash))

            {
                OwnerSecretHashKnown = true;

                string? Decrypted = UnprotectSecret(
                    Existing.Settings.Authentication.OwnerSecretEncrypted
                );

                if (
                    Decrypted != null
                    && string.Equals(
                        HashSecret(Decrypted),
                        Existing.Settings.Authentication.OwnerSecretHash,
                        StringComparison.Ordinal
                    )
                )

                {
                    SessionOwnerSecret = Decrypted;

                }

                return (Existing.Settings.Authentication.OwnerSecretHash, null);

            }

            string Plaintext = NewToken()[..32];
            string Hash = HashSecret(Plaintext);
            string? Encrypted = ProtectSecret(Plaintext);
            SettingsUpdateResult Updated = SettingsLoader.UpdateSettings(Settings =>
            {
                Settings.Authentication.OwnerSecretHash = Hash;
                Settings.Authentication.AccessTokenHash = null;
                Settings.Authentication.RefreshTokenHash = null;
                Settings.Authentication.ClientID = null;
                Settings.Authentication.Clients = [];

                ClearAllClientRegistrations(Settings.Authentication);

                Settings.Authentication.PreviousAccessTokenHash = null;
                Settings.Authentication.PreviousRefreshTokenHash = null;
                Settings.Authentication.PreviousTokenValidUntilUnixSeconds = null;
                Settings.Authentication.AccessTokenIssuedAtUnixSeconds = null;
                Settings.Authentication.PreviousAccessTokenIssuedAtUnixSeconds = null;

                if (Encrypted != null)

                {
                    Settings.Authentication.OwnerSecretEncrypted = Encrypted;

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

        internal static string? OwnerSecretDisplay()

        {
            if (!string.IsNullOrEmpty(SessionOwnerSecret))

            {
                return SessionOwnerSecret;

            }

            string? EnvironmentSecret = Environment.GetEnvironmentVariable(
                "OPEN_GATE_ACCESS_SECRET"
            );

            return string.IsNullOrEmpty(EnvironmentSecret) ? null : EnvironmentSecret;

        }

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

        private static bool PreviousTokenStillValid(AuthenticationSettings Authentication)

        {
            return Authentication.PreviousTokenValidUntilUnixSeconds.HasValue
                && DateTimeOffset.UtcNow.ToUnixTimeSeconds()
                    <= Authentication.PreviousTokenValidUntilUnixSeconds.Value;

        }

        internal static IEnumerable<KeyValuePair<string, JsonElement>> FindArguments(
            IDictionary<string, JsonElement> Arguments,
            string Name
        )

        {
            foreach (KeyValuePair<string, JsonElement> Argument in Arguments)

            {

                if (string.Equals(Argument.Key, Name, StringComparison.OrdinalIgnoreCase))

                {

                    yield return Argument;

                }

            }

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

            AuthenticationSettings Authentication = Loaded.Settings!.Authentication;
            long NowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            bool CurrentExpired =
                !Authentication.AccessTokenIssuedAtUnixSeconds.HasValue
                || Authentication.AccessTokenIssuedAtUnixSeconds.Value <= 0
                || Authentication.AccessTokenIssuedAtUnixSeconds.Value > NowUnix + 300
                || NowUnix > Authentication.AccessTokenIssuedAtUnixSeconds.Value + TokenLifetimeSeconds;

            if (!CurrentExpired && TokenMatchesHash(Token, Authentication.AccessTokenHash))

            {
                return true;

            }

            bool PreviousExpired =
                !Authentication.PreviousAccessTokenIssuedAtUnixSeconds.HasValue
                || Authentication.PreviousAccessTokenIssuedAtUnixSeconds.Value <= 0
                || Authentication.PreviousAccessTokenIssuedAtUnixSeconds.Value > NowUnix + 300
                || NowUnix
                    > Authentication.PreviousAccessTokenIssuedAtUnixSeconds.Value + TokenLifetimeSeconds;

            if (
                !PreviousExpired
                && PreviousTokenStillValid(Authentication)
                && TokenMatchesHash(Token, Authentication.PreviousAccessTokenHash)
            )

            {
                return true;

            }

            if (Authentication.Clients != null)

            {
                foreach (ClientRecord Record in Authentication.Clients)

                {
                    if (string.Equals(Record.ClientID, Authentication.ClientID, StringComparison.Ordinal))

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

            AuthenticationSettings Authentication = Loaded.Settings!.Authentication;
            long NowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            bool IsExpired(long? IssuedAt)

            {
                return !IssuedAt.HasValue
                    || IssuedAt.Value <= 0
                    || IssuedAt.Value > NowUnix + 300
                    || NowUnix > IssuedAt.Value + TokenLifetimeSeconds;

            }

            string MirrorScope = string.IsNullOrWhiteSpace(Authentication.GrantedScope)
                ? ReadScope
                : Authentication.GrantedScope.Trim();

            if (
                !IsExpired(Authentication.AccessTokenIssuedAtUnixSeconds)
                && TokenMatchesHash(Token, Authentication.AccessTokenHash)
            )

            {
                GrantedScope = MirrorScope;

                return true;

            }

            if (
                !IsExpired(Authentication.PreviousAccessTokenIssuedAtUnixSeconds)
                && PreviousTokenStillValid(Authentication)
                && TokenMatchesHash(Token, Authentication.PreviousAccessTokenHash)
            )

            {
                GrantedScope = MirrorScope;

                return true;

            }

            if (Authentication.Clients != null)

            {
                foreach (ClientRecord Record in Authentication.Clients)

                {
                    if (
                        Record == null
                        || string.Equals(Record.ClientID, Authentication.ClientID, StringComparison.Ordinal)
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

        internal bool IsScopeRegistered(string ClientID, string? RequestedScope)

        {
            string[] Requested = string.IsNullOrWhiteSpace(RequestedScope)
                ? [ReadScope]
                : RequestedScope.Split(
                    [' ', ','],
                    StringSplitOptions.RemoveEmptyEntries
                );
            string[] Allowed;

            string? PendingScopeForClient;

            using (TokenIssuanceLock.EnterScope())

            {
                EnsurePendingLoaded();
                PendingScopeForClient = PendingClientID == ClientID ? PendingScope : null;

            }

            if (!string.IsNullOrWhiteSpace(PendingScopeForClient))

            {
                Allowed = PendingScopeForClient.Split(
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
                    AuthenticationSettings Authentication = Loaded.Settings!.Authentication;

                    if (
                        string.Equals(
                            Authentication.RegisteredClientID,
                            ClientID,
                            StringComparison.Ordinal
                        )
                        && !string.IsNullOrWhiteSpace(Authentication.RegisteredScope)
                    )

                    {
                        Stored = Authentication.RegisteredScope;

                    }
                    else if (Authentication.Clients != null)

                    {
                        ClientRecord? Record = Authentication.Clients.FirstOrDefault(Entry =>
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
                    : [ReadScope, WriteScope, OpenIDScope];

            }

            Allowed = [.. Allowed.Union([ReadScope, WriteScope, OpenIDScope])];

            return Requested.All(Scope => Allowed.Contains(Scope));

        }

        internal static string EnsureWriteScope(string? Requested)

        {
            string[] RequestedScopes = string.IsNullOrWhiteSpace(Requested)
                ? []
                : Requested.Split([' ', ','], StringSplitOptions.RemoveEmptyEntries);
            List<string> Effective = [.. RequestedScopes];

            foreach (string Required in new[] { ReadScope, WriteScope })

            {
                if (!Effective.Contains(Required, StringComparer.Ordinal))

                {
                    Effective.Add(Required);
                }

            }

            return string.Join(" ", Effective);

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

        private static bool ScopeSetsEqual(string? OldScope, string NewScope)

        {
            string[] OldParts = string.IsNullOrWhiteSpace(OldScope)
                ? [ReadScope]
                : OldScope.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            string[] NewParts = string.IsNullOrWhiteSpace(NewScope)
                ? [ReadScope]
                : NewScope.Split(' ', StringSplitOptions.RemoveEmptyEntries);

            return OldParts.ToHashSet(StringComparer.Ordinal).SetEquals(NewParts);

        }

        private bool IssueTokens(
            string ClientID,
            string GrantedScope,
            out string AccessToken,
            out string RefreshToken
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
                Settings.Authentication.Clients ??= [];

                ClientRecord? Record = Settings.Authentication.Clients.FirstOrDefault(Entry =>
                    Entry != null
                    && string.Equals(Entry.ClientID, ClientID, StringComparison.Ordinal)
                );

                if (Record == null)

                {
                    Record = new ClientRecord { ClientID = ClientID };

                    Settings.Authentication.Clients.Add(Record);
                }

                bool WasMirrorClient = string.Equals(
                    Settings.Authentication.ClientID,
                    ClientID,
                    StringComparison.Ordinal
                );

                if (ScopeSetsEqual(Record.GrantedScope, GrantedScope))
                {

                    Record.PreviousAccessTokenHash = Record.AccessTokenHash;
                    Record.PreviousAccessTokenIssuedAtUnixSeconds =
                        Record.AccessTokenIssuedAtUnixSeconds;
                    Record.PreviousRefreshTokenHash = Record.RefreshTokenHash;
                    Record.PreviousTokenValidUntilUnixSeconds = GraceUntil;

                }
                else
                {

                    Record.PreviousAccessTokenHash = null;
                    Record.PreviousAccessTokenIssuedAtUnixSeconds = null;
                    Record.PreviousRefreshTokenHash = null;
                    Record.PreviousTokenValidUntilUnixSeconds = null;

                }

                if (WasMirrorClient && ScopeSetsEqual(Settings.Authentication.GrantedScope, GrantedScope))

                {
                    Settings.Authentication.PreviousAccessTokenHash = Settings.Authentication.AccessTokenHash;
                    Settings.Authentication.PreviousAccessTokenIssuedAtUnixSeconds =
                        Settings.Authentication.AccessTokenIssuedAtUnixSeconds;
                    Settings.Authentication.PreviousRefreshTokenHash = Settings.Authentication.RefreshTokenHash;
                    Settings.Authentication.PreviousTokenValidUntilUnixSeconds = GraceUntil;

                }
                else if (WasMirrorClient)

                {

                    Settings.Authentication.PreviousAccessTokenHash = null;
                    Settings.Authentication.PreviousAccessTokenIssuedAtUnixSeconds = null;
                    Settings.Authentication.PreviousRefreshTokenHash = null;
                    Settings.Authentication.PreviousTokenValidUntilUnixSeconds = null;

                }
                else

                {
                    Settings.Authentication.PreviousAccessTokenHash = Record.PreviousAccessTokenHash;

                    Settings.Authentication.PreviousAccessTokenIssuedAtUnixSeconds =
                        Record.PreviousAccessTokenIssuedAtUnixSeconds;
                    Settings.Authentication.PreviousRefreshTokenHash = Record.PreviousRefreshTokenHash;
                    Settings.Authentication.PreviousTokenValidUntilUnixSeconds =
                        Record.PreviousTokenValidUntilUnixSeconds;

                }

                Settings.Authentication.ClientID = ClientID;
                Settings.Authentication.GrantedScope = GrantedScope;
                Settings.Authentication.AccessTokenHash = NewAccessHash;
                Settings.Authentication.AccessTokenIssuedAtUnixSeconds = IssuedAt;
                Settings.Authentication.RefreshTokenHash = NewRefreshHash;
                Record.AccessTokenHash = NewAccessHash;
                Record.AccessTokenIssuedAtUnixSeconds = IssuedAt;
                Record.RefreshTokenHash = NewRefreshHash;
                Record.GrantedScope = GrantedScope;

                if (string.Equals(Settings.Authentication.RegisteredClientID, ClientID, StringComparison.Ordinal))

                {
                    Record.ClientSecretHash = Settings.Authentication.RegisteredClientSecretHash;
                    Record.RedirectURIs = Settings.Authentication.RegisteredRedirectURIs != null
                        ? [.. Settings.Authentication.RegisteredRedirectURIs]
                        : [];
                    Record.AuthenticationMethod = Settings.Authentication.RegisteredAuthenticationMethod;
                    Record.GrantTypes = Settings.Authentication.RegisteredGrantTypes != null
                        ? [.. Settings.Authentication.RegisteredGrantTypes]
                        : [];

                }

                _ = Settings.Authentication.Clients.RemoveAll(Entry =>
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
                App.Error(
                    "OAuth tokens could not be persisted: "
                    + (Issued.ErrorMessage ?? Issued.Status.ToString())
                );

                return false;

            }

            return true;

        }

        private static bool ValidateRefreshToken(string? Token, AuthenticationSettings Authentication)

        {
            return TokenMatchesHash(Token, Authentication.RefreshTokenHash)
                || (PreviousTokenStillValid(Authentication)
                && TokenMatchesHash(Token, Authentication.PreviousRefreshTokenHash));

        }

        internal static bool ScopeIncludesOpenID(string? Scope)

        {
            return !string.IsNullOrWhiteSpace(Scope)
                && Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    .Contains(OpenIDScope);

        }

        internal static string? ResolveOwnerEmail()

        {
            string? EnvironmentEmail = Environment.GetEnvironmentVariable("OPEN_GATE_OWNER_EMAIL")?.Trim();

            if (!string.IsNullOrEmpty(EnvironmentEmail) && EnvironmentEmail.Contains('@'))

            {
                return EnvironmentEmail;

            }

            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();

            if (Loaded.IsUsable)

            {
                string? Configured = Loaded.Settings!.Authentication.OwnerEmail?.Trim();

                if (!string.IsNullOrEmpty(Configured) && Configured.Contains('@'))

                {
                    return Configured;

                }

            }

            return null;

        }

        private static RSA? GetOrCreateSigningKey()

        {
            using (SigningKeyLock.EnterScope())

            {
                if (CachedSigningKey != null)

                {
                    return CachedSigningKey;

                }

                SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();

                if (
                    Loaded.IsUsable
                    && !string.IsNullOrEmpty(Loaded.Settings!.Authentication.IDTokenSigningKeyEncrypted)
                )

                {
                    try

                    {
                        string? DerBase64 = UnprotectSecret(
                            Loaded.Settings.Authentication.IDTokenSigningKeyEncrypted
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
                            Settings.Authentication.IDTokenSigningKeyEncrypted = Encrypted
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

            return Parameters.Modulus == null || Parameters.Exponent == null
                ? null
                : (CachedSigningKeyID, Parameters.Modulus, Parameters.Exponent);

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
                SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();

                if (
                    Loaded.IsUsable
                    && string.Equals(
                        Loaded.Settings!.Authentication.RegisteredClientID,
                        ClientID,
                        StringComparison.Ordinal
                    )
                    && !string.IsNullOrEmpty(Loaded.Settings.Authentication.RegisteredClientSecretHash)
                )

                {
                    StoredHash = Loaded.Settings.Authentication.RegisteredClientSecretHash;
                    ClientSecretHashes[ClientID] = StoredHash;

                }

                if (string.IsNullOrEmpty(StoredHash) && Loaded.IsUsable && Loaded.Settings!.Authentication.Clients != null)

                {
                    ClientRecord? Record = Loaded.Settings.Authentication.Clients.FirstOrDefault(Entry =>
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

        internal string? ResolveRegisteredAuthenticationMethod(string ClientID)

        {
            if (TryResolveCIMDClient(ClientID, out Metadata? CIMDInfo))

            {
                return CIMDInfo!.AuthenticationMethod;

            }

            if (ClientAuthenticationMethods.TryGetValue(ClientID, out string? Method))

            {
                return Method;

            }

            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();

            if (
                Loaded.IsUsable
                && string.Equals(
                    Loaded.Settings!.Authentication.RegisteredClientID,
                    ClientID,
                    StringComparison.Ordinal
                )
            )

            {
                string? Resolved = Loaded.Settings.Authentication.RegisteredAuthenticationMethod;

                if (Resolved != null)

                {
                    ClientAuthenticationMethods[ClientID] = Resolved;

                }

                return Resolved;

            }

            if (Loaded.IsUsable && Loaded.Settings!.Authentication.Clients != null)

            {
                ClientRecord? Record = Loaded.Settings.Authentication.Clients.FirstOrDefault(Entry =>
                    string.Equals(Entry.ClientID, ClientID, StringComparison.Ordinal)
                );

                if (!string.IsNullOrEmpty(Record?.AuthenticationMethod))

                {
                    ClientAuthenticationMethods[ClientID] = Record.AuthenticationMethod;

                    return Record.AuthenticationMethod;

                }

            }

            return null;

        }

        internal bool AuthenticateClient(
            string ExpectedClientID,
            string? BasicID,
            string? BasicSecret,
            string? FormID,
            string? FormSecret,
            out string ErrorDescription,
            string? ClientAssertion = null,
            string? ClientAssertionType = null,
            string? AssertionAudience = null
        )

        {
            ErrorDescription = "Client authentication failed.";

            string? Method = ResolveRegisteredAuthenticationMethod(ExpectedClientID);

            if (Method == null)

            {
                return false;

            }

            bool HasBasic = BasicID != null;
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

                if (string.IsNullOrEmpty(FormID) || FormID != ExpectedClientID)

                {
                    ErrorDescription = "Client identity missing or does not match.";

                    return false;

                }

                return TryResolveCIMDClient(ExpectedClientID, out Metadata? CIMDInfo)
                    && CIMDInfo != null && VerifyCIMDClientAssertion(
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

                if (string.IsNullOrEmpty(FormID) || FormID != ExpectedClientID)

                {
                    ErrorDescription = "Client identity missing or does not match.";

                    return false;

                }

                return true;

            }

            return Method == "client_secret_basic"
                ? HasBasic && !HasPostSecret && BasicID == ExpectedClientID && ValidateClientSecret(ExpectedClientID, BasicSecret)
                : Method == "client_secret_post" && !HasBasic && HasPostSecret && FormID == ExpectedClientID && ValidateClientSecret(ExpectedClientID, FormSecret);

        }

        internal bool PersistPendingRegistration(
            string ClientID,
            string SecretHash,
            List<string> RedirectURIs,
            string AuthenticationMethod,
            List<string> GrantTypes,
            string Scope
        )

        {
            SettingsUpdateResult Updated = SettingsLoader.UpdateSettings(Settings =>
            {
                Settings.Authentication.PendingClientID = ClientID;
                Settings.Authentication.PendingClientSecretHash = SecretHash;
                Settings.Authentication.PendingRedirectURIs = [.. RedirectURIs];
                Settings.Authentication.PendingAuthenticationMethod = AuthenticationMethod;
                Settings.Authentication.PendingGrantTypes = [.. GrantTypes];
                Settings.Authentication.PendingScope = Scope;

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

        internal bool PersistActivation(
            string ClientID,
            string SecretHash,
            List<string> RedirectURIs,
            string AuthenticationMethod,
            List<string> GrantTypes,
            string Scope
        )

        {
            SettingsUpdateResult Updated = SettingsLoader.UpdateSettings(Settings =>
            {
                Settings.Authentication.RegisteredClientID = ClientID;
                Settings.Authentication.RegisteredClientSecretHash = SecretHash;
                Settings.Authentication.RegisteredRedirectURIs = [.. RedirectURIs];
                Settings.Authentication.RegisteredAuthenticationMethod = AuthenticationMethod;
                Settings.Authentication.RegisteredGrantTypes = [.. GrantTypes];
                Settings.Authentication.RegisteredScope = Scope;
                Settings.Authentication.PendingClientID = null;
                Settings.Authentication.PendingClientSecretHash = null;
                Settings.Authentication.PendingRedirectURIs = [];
                Settings.Authentication.PendingAuthenticationMethod = null;
                Settings.Authentication.PendingGrantTypes = [];
                Settings.Authentication.PendingScope = null;
                Settings.Authentication.ClientID = null;
                Settings.Authentication.AccessTokenHash = null;
                Settings.Authentication.AccessTokenIssuedAtUnixSeconds = null;
                Settings.Authentication.RefreshTokenHash = null;
                Settings.Authentication.PreviousAccessTokenHash = null;
                Settings.Authentication.PreviousAccessTokenIssuedAtUnixSeconds = null;
                Settings.Authentication.PreviousRefreshTokenHash = null;
                Settings.Authentication.PreviousTokenValidUntilUnixSeconds = null;

                Settings.Authentication.Clients ??= [];

                ClientRecord? Record = Settings.Authentication.Clients.FirstOrDefault(Entry =>
                    string.Equals(Entry.ClientID, ClientID, StringComparison.Ordinal)
                );

                if (Record == null)

                {
                    Record = new ClientRecord { ClientID = ClientID };

                    Settings.Authentication.Clients.Add(Record);
                }

                Record.ClientSecretHash = SecretHash;
                Record.RedirectURIs = [.. RedirectURIs];
                Record.AuthenticationMethod = AuthenticationMethod;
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

        internal void RestorePersistedRegistration()

        {
            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();

            if (
                !Loaded.IsUsable
                || string.IsNullOrEmpty(Loaded.Settings!.Authentication.RegisteredClientID)
            )

            {
                return;

            }

            string PersistedID = Loaded.Settings.Authentication.RegisteredClientID;

            if (!string.IsNullOrEmpty(Loaded.Settings.Authentication.RegisteredClientSecretHash))

            {
                ClientSecretHashes[PersistedID] = Loaded.Settings.Authentication.RegisteredClientSecretHash;

            }

            if (Loaded.Settings.Authentication.RegisteredRedirectURIs != null)

            {
                ClientRedirectURIs[PersistedID] = [.. Loaded.Settings.Authentication.RegisteredRedirectURIs];

            }

            if (!string.IsNullOrEmpty(Loaded.Settings.Authentication.RegisteredAuthenticationMethod))

            {
                ClientAuthenticationMethods[PersistedID] = Loaded.Settings.Authentication.RegisteredAuthenticationMethod;

            }

            if (Loaded.Settings.Authentication.RegisteredGrantTypes != null)

            {
                ClientGrantTypes[PersistedID] = [.. Loaded.Settings.Authentication.RegisteredGrantTypes];

            }

        }

        internal void EnsurePendingLoaded()

        {
            using (TokenIssuanceLock.EnterScope())

            {
                if (PendingClientID != null)

                {
                    return;

                }

                SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();

                if (
                    Loaded.IsUsable
                    && !string.IsNullOrEmpty(Loaded.Settings!.Authentication.PendingClientID)
                )

                {
                    PendingClientID = Loaded.Settings.Authentication.PendingClientID;
                    PendingClientSecretHash = Loaded.Settings.Authentication.PendingClientSecretHash;
                    PendingRedirectURIs =
                        Loaded.Settings.Authentication.PendingRedirectURIs != null
                            ? [.. Loaded.Settings.Authentication.PendingRedirectURIs]
                            : [];
                    PendingAuthenticationMethod = Loaded.Settings.Authentication.PendingAuthenticationMethod;
                    PendingGrantTypes =
                        Loaded.Settings.Authentication.PendingGrantTypes != null
                            ? [.. Loaded.Settings.Authentication.PendingGrantTypes]
                            : [];
                    PendingScope = Loaded.Settings.Authentication.PendingScope;

                }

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
                    Loaded.Settings!.Authentication.RegisteredClientID,
                    ClientID,
                    StringComparison.Ordinal
                )
                && Loaded.Settings.Authentication.RegisteredGrantTypes != null
            )

            {
                Grants = [.. Loaded.Settings.Authentication.RegisteredGrantTypes];
                ClientGrantTypes[ClientID] = Grants;

                return Grants;

            }

            if (Loaded.IsUsable && Loaded.Settings!.Authentication.Clients != null)

            {
                ClientRecord? Record = Loaded.Settings.Authentication.Clients.FirstOrDefault(Entry =>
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
                    Loaded.Settings!.Authentication.RegisteredClientID,
                    ClientID,
                    StringComparison.Ordinal
                );

        }

        internal bool ActivatePendingClient(string ClientID)

        {
            if (
                PendingClientID != ClientID
                || PendingClientSecretHash == null
                || PendingAuthenticationMethod == null
            )

            {
                return false;

            }

            if (
                !PersistActivation(
                    ClientID,
                    PendingClientSecretHash,
                    [.. PendingRedirectURIs],
                    PendingAuthenticationMethod,
                    [.. PendingGrantTypes],
                    PendingScope ?? ReadScope
                )
            )

            {
                return false;

            }

            ClientSecretHashes[ClientID] = PendingClientSecretHash;
            ClientRedirectURIs[ClientID] = PendingRedirectURIs;
            ClientAuthenticationMethods[ClientID] = PendingAuthenticationMethod;
            ClientGrantTypes[ClientID] = PendingGrantTypes;
            PendingClientID = null;
            PendingClientSecretHash = null;
            PendingRedirectURIs = [];
            PendingAuthenticationMethod = null;
            PendingGrantTypes = [];
            PendingScope = null;

            Codes.Clear();

            return true;

        }

        internal bool ActivateLegacyClient(string ClientID)

        {
            string LegacyMethod = "none";
            bool Matched = false;
            SettingsUpdateResult Updated = SettingsLoader.UpdateSettings(Settings =>
            {
                Matched = false;
                LegacyMethod = "none";

                if (Settings.Authentication.RegisteredClientID == ClientID)

                {
                    Matched = true;
                    LegacyMethod = string.IsNullOrEmpty(
                        Settings.Authentication.RegisteredClientSecretHash
                    )
                        ? "none"
                        : "client_secret_basic";
                    Settings.Authentication.RegisteredAuthenticationMethod = LegacyMethod;
                    Settings.Authentication.RegisteredGrantTypes =
                    [
                        "authorization_code",
                        "refresh_token",
                    ];

                }

            });

            if (!Matched)

            {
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

            ClientAuthenticationMethods[ClientID] = LegacyMethod;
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

            using (TokenIssuanceLock.EnterScope())

            {
                EnsurePendingLoaded();

                if (PendingClientID == ClientID)

                {
                    RedirectURIs = PendingRedirectURIs;

                    return true;

                }

            }

            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();

            if (
                Loaded.IsUsable
                && string.Equals(
                    Loaded.Settings!.Authentication.RegisteredClientID,
                    ClientID,
                    StringComparison.Ordinal
                )
                && Loaded.Settings.Authentication.RegisteredRedirectURIs != null
            )

            {
                RedirectURIs = [.. Loaded.Settings.Authentication.RegisteredRedirectURIs];
                ClientRedirectURIs[ClientID] = RedirectURIs;

                if (!string.IsNullOrEmpty(Loaded.Settings.Authentication.RegisteredClientSecretHash))

                {
                    _ = ClientSecretHashes.TryAdd(
                        ClientID,
                        Loaded.Settings.Authentication.RegisteredClientSecretHash
                    );

                }

                if (!string.IsNullOrEmpty(Loaded.Settings.Authentication.RegisteredAuthenticationMethod))

                {
                    _ = ClientAuthenticationMethods.TryAdd(
                        ClientID,
                        Loaded.Settings.Authentication.RegisteredAuthenticationMethod
                    );

                }

                return true;

            }

            if (
                Loaded.IsUsable
                && string.Equals(
                    Loaded.Settings!.Authentication.PendingClientID,
                    ClientID,
                    StringComparison.Ordinal
                )
                && Loaded.Settings.Authentication.PendingRedirectURIs != null
            )

            {
                using (TokenIssuanceLock.EnterScope())

                {

                    PendingClientID = ClientID;
                    PendingClientSecretHash = Loaded.Settings.Authentication.PendingClientSecretHash;
                    PendingRedirectURIs = [.. Loaded.Settings.Authentication.PendingRedirectURIs];
                    PendingAuthenticationMethod = Loaded.Settings.Authentication.PendingAuthenticationMethod;
                    PendingGrantTypes =
                        Loaded.Settings.Authentication.PendingGrantTypes != null
                            ? [.. Loaded.Settings.Authentication.PendingGrantTypes]
                            : [];
                    RedirectURIs = PendingRedirectURIs;

                }

                return true;

            }

            if (Loaded.IsUsable && Loaded.Settings!.Authentication.Clients != null)

            {
                ClientRecord? Record = Loaded.Settings.Authentication.Clients.FirstOrDefault(Entry =>
                    string.Equals(Entry.ClientID, ClientID, StringComparison.Ordinal)
                );

                if (Record?.RedirectURIs != null)

                {
                    RedirectURIs = [.. Record.RedirectURIs];
                    ClientRedirectURIs[ClientID] = RedirectURIs;

                    if (!string.IsNullOrEmpty(Record.ClientSecretHash))

                    {
                        _ = ClientSecretHashes.TryAdd(ClientID, Record.ClientSecretHash);

                    }

                    if (!string.IsNullOrEmpty(Record.AuthenticationMethod))

                    {
                        _ = ClientAuthenticationMethods.TryAdd(ClientID, Record.AuthenticationMethod);

                    }

                    if (Record.GrantTypes != null)

                    {
                        _ = ClientGrantTypes.TryAdd(ClientID, [.. Record.GrantTypes]);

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
            return string.Equals(Registered, Submitted, StringComparison.Ordinal)
                || (Uri.TryCreate(Registered, UriKind.Absolute, out Uri? RegisteredURI)
                && Uri.TryCreate(Submitted, UriKind.Absolute, out Uri? SubmittedURI) && string.Equals(RegisteredURI.Scheme, "http", StringComparison.OrdinalIgnoreCase)
                && string.Equals(SubmittedURI.Scheme, "http", StringComparison.OrdinalIgnoreCase)
                && IsLoopbackHost(RegisteredURI.Host)
                && IsLoopbackHost(SubmittedURI.Host) && string.Equals(
                    RegisteredURI.Host,
                    SubmittedURI.Host,
                    StringComparison.OrdinalIgnoreCase
                )
                && string.Equals(
                    RegisteredURI.AbsolutePath,
                    SubmittedURI.AbsolutePath,
                    StringComparison.Ordinal
                )
                && string.Equals(RegisteredURI.Query, SubmittedURI.Query, StringComparison.Ordinal));

        }

        private static bool IsLoopbackHost(string Host)

        {
            return Host is "localhost" or "127.0.0.1" or "::1";

        }

        private const int MaxCodeVerificationFailures = 3;
        internal void RecordCodeVerificationFailure(string Code)

        {
            using (CodeVerificationFailureLock.EnterScope())

            {
                int Count = CodeVerificationFailures.GetValueOrDefault(Code) + 1;

                if (Count >= MaxCodeVerificationFailures)

                {
                    _ = Codes.TryRemove(Code, out _);
                    _ = CodeVerificationFailures.Remove(Code);

                }
                else

                {
                    CodeVerificationFailures[Code] = Count;

                }

            }

        }

        internal void ClearCodeVerificationFailures(string Code)

        {
            using (CodeVerificationFailureLock.EnterScope())

            {
                _ = CodeVerificationFailures.Remove(Code);

            }

        }

        internal bool TryRegisterAuthorizeAttempt(string ClientID)

        {
            if (string.IsNullOrEmpty(ClientID))

            {
                return false;

            }

            using (AuthorizeAttemptLock.EnterScope())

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
                    GlobalFailedAuthorizeAttempts.Count >= MaxGlobalFailedAuthorizeAttempts
                )

                {
                    return false;

                }

                Queue.Enqueue(DateTime.UtcNow);
                GlobalFailedAuthorizeAttempts.Enqueue(DateTime.UtcNow);

                SweepExpiredAuthorizeBuckets();

                return true;

            }

        }

        internal bool IsRegisterRateLimited()

        {
            using (AuthorizeAttemptLock.EnterScope())

            {
                PruneFailedAuthorizeAttempts(RegisterAttempts);

                return RegisterAttempts.Count >= MaxRegisterAttemptsPerMinute;

            }

        }

        internal void RecordRegisterAttempt()

        {
            using (AuthorizeAttemptLock.EnterScope())

            {
                PruneFailedAuthorizeAttempts(RegisterAttempts);
                RegisterAttempts.Enqueue(DateTime.UtcNow);
            }

        }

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
                _ = FailedAuthorizeAttemptsByClient.Remove(Key);

            }

        }

        internal void ClearFailedAuthorizeAttempts(string ClientID)

        {
            using (AuthorizeAttemptLock.EnterScope())

            {
                _ = FailedAuthorizeAttemptsByClient.Remove(ClientID);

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
                        UnprotectSecret(Loaded.Settings!.Authentication.OwnerSecretEncrypted),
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
                    Settings.Authentication.OwnerSecretEncrypted = Encrypted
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
            nint PlainPointer = Marshal.AllocHGlobal(PlainBytes.Length);

            try

            {
                Marshal.Copy(PlainBytes, 0, PlainPointer, PlainBytes.Length);

                DataBlob Input = new() { CbData = (uint)PlainBytes.Length, PbData = PlainPointer };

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
                Marshal.FreeHGlobal(PlainPointer);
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

            nint EncryptedPointer = Marshal.AllocHGlobal(EncryptedBytes.Length);

            try

            {
                Marshal.Copy(EncryptedBytes, 0, EncryptedPointer, EncryptedBytes.Length);

                DataBlob Input = new()

                {
                    CbData = (uint)EncryptedBytes.Length,
                    PbData = EncryptedPointer,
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
                Marshal.FreeHGlobal(EncryptedPointer);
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
