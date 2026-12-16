using System.Text.Json;
using System.Text.Json.Serialization;

namespace OpenGate.Server.Configuration

{
    internal sealed class ServerSettings

    {
        public int Port { get; set; } = DefaultPort;
        public LimitSettings Limits { get; set; } = new();
        public ReadPdfPermissionSettings ReadPdf { get; set; } = new();
        public ReadFilePermissionSettings ReadFile { get; set; } = new();
        public EditFilePermissionSettings EditFile { get; set; } = new();
        public UndoEditPermissionSettings UndoEdit { get; set; } = new();
        public ReadImagePermissionSettings ReadImage { get; set; } = new();
        public EditSymbolPermissionSettings EditSymbol { get; set; } = new();
        public ReadNotebookPermissionSettings ReadNotebook { get; set; } = new();
        public EditNotebookPermissionSettings EditNotebook { get; set; } = new();
        public ReadStructuredPermissionSettings ReadStructured { get; set; } = new();
        public ListDirectoryPermissionSettings ListDirectory { get; set; } = new();
        public GrepPermissionSettings Grep { get; set; } = new();
        public WriteFilePermissionSettings WriteFile { get; set; } = new();
        public MoveFilePermissionSettings MoveFile { get; set; } = new();
        public RunCommandPermissionSettings RunCommand { get; set; } = new();
        public DeleteFilePermissionSettings DeleteFile { get; set; } = new();
        public ManageProcessPermissionSettings ManageProcess { get; set; } = new();
        public ScreenshotPermissionSettings TakeScreenshot { get; set; } = new();
        public SendInputPermissionSettings SendInput { get; set; } = new();
        public CreateDirectoryPermissionSettings CreateDirectory { get; set; } = new();

        [JsonPropertyName("PathPermissions")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public JsonElement? LegacyPathPermissions { get; set; }

        public ToolSettings Tools { get; set; } = new();
        [JsonPropertyName("Auth")]
        public AuthenticationSettings Authentication { get; set; } = new();

        internal const int DefaultPort = 8010;
    }

    internal sealed class AuthenticationSettings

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
        [JsonPropertyName("RegisteredAuthMethod")]
        public string? RegisteredAuthenticationMethod { get; set; }
        public List<string> RegisteredGrantTypes { get; set; } = [];
        public string? RegisteredScope { get; set; }
        public string? PendingClientID { get; set; }
        public string? PendingClientSecretHash { get; set; }

        [JsonPropertyName("PendingRedirectUris")]
        public List<string> PendingRedirectURIs { get; set; } = [];
        [JsonPropertyName("PendingAuthMethod")]
        public string? PendingAuthenticationMethod { get; set; }
        public List<string> PendingGrantTypes { get; set; } = [];
        public string? PendingScope { get; set; }
        public string? IDTokenSigningKeyEncrypted { get; set; }
        public string? OwnerEmail { get; set; }
        public string? GrantedScope { get; set; }

        public List<ClientRecord> Clients { get; set; } = [];
    }

    internal sealed class ClientRecord

    {
        public string? ClientID { get; set; }
        public string? ClientSecretHash { get; set; }

        [JsonPropertyName("RedirectUris")]
        public List<string> RedirectURIs { get; set; } = [];
        [JsonPropertyName("AuthMethod")]
        public string? AuthenticationMethod { get; set; }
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
