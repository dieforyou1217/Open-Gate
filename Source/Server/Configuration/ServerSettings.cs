using System.Text.Json.Serialization;

namespace OpenGate.Server.Configuration
{
    internal sealed class ServerSettings
    {
        internal const int DefaultPort = 8010;
        public int Port { get; set; } = DefaultPort;
        public LimitSettings Limits { get; set; } = new();
        public ReadFilePermissionSettings ReadFile { get; set; } = new();
        public EditFilePermissionSettings EditFile { get; set; } = new();
        public ToolSettings Tools { get; set; } = new();
        public AuthSettings Auth { get; set; } = new();
    }

    internal sealed class AuthSettings
    {
        public string? OwnerSecretHash { get; set; }
        public string? OwnerSecretEncrypted { get; set; }
        public string? AccessTokenHash { get; set; }
        public string? RefreshTokenHash { get; set; }
        public string? ClientID { get; set; }
        public string? PreviousAccessTokenHash { get; set; }
        public string? PreviousRefreshTokenHash { get; set; }
        public long? PreviousTokenValidUntilUnixSeconds { get; set; }
        public string? RegisteredClientID { get; set; }
        public string? RegisteredClientSecretHash { get; set; }

        [JsonPropertyName("RegisteredRedirectUris")]
        public List<string> RegisteredRedirectURIs { get; set; } = [];
        public long? AccessTokenIssuedAtUnixSeconds { get; set; }
        public long? PreviousAccessTokenIssuedAtUnixSeconds { get; set; }
        public string? RegisteredAuthMethod { get; set; }
        public List<string> RegisteredGrantTypes { get; set; } = [];

        // Scope requested at registration; authorization requests may
        // only ask for a subset of it (see IsScopeRegistered).

        public string? RegisteredScope { get; set; }
        public string? PendingClientID { get; set; }
        public string? PendingClientSecretHash { get; set; }

        [JsonPropertyName("PendingRedirectUris")]
        public List<string> PendingRedirectURIs { get; set; } = [];
        public string? PendingAuthMethod { get; set; }
        public List<string> PendingGrantTypes { get; set; } = [];
        public string? PendingScope { get; set; }
        public string? IDTokenSigningKeyEncrypted { get; set; }
        public string? OwnerEmail { get; set; }
        public string? GrantedScope { get; set; }

        // Dynamic per-client registry: every owner-approved client keeps
        // its own registration and token pair, so activating a new client
        // never revokes tokens another client is still using. The flat
        // fields above remain as a mirror of the most recently activated
        // client for backward compatibility. Rotating the owner secret
        // clears this list (and the legacy pair) entirely.

        public List<ClientRecord> Clients { get; set; } = [];
    }

    internal sealed class ClientRecord
    {
        public string? ClientID { get; set; }
        public string? ClientSecretHash { get; set; }

        [JsonPropertyName("RedirectUris")]
        public List<string> RedirectURIs { get; set; } = [];
        public string? AuthMethod { get; set; }
        public List<string> GrantTypes { get; set; } = [];
        public string? AccessTokenHash { get; set; }
        public string? RefreshTokenHash { get; set; }
        public string? PreviousAccessTokenHash { get; set; }
        public string? PreviousRefreshTokenHash { get; set; }
        public long? PreviousTokenValidUntilUnixSeconds { get; set; }
        public long? AccessTokenIssuedAtUnixSeconds { get; set; }
        public long? PreviousAccessTokenIssuedAtUnixSeconds { get; set; }
        public string? GrantedScope { get; set; }
    }
}
