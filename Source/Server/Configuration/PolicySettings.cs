namespace OpenGate.Server.Configuration
{
    internal sealed class PolicySettings
    {
        public List<string> BlockedPatterns { get; set; } =
        [
            ".env",
            ".env.*",
            "*.pem",
            "*.key",
            "*.pfx",
            "*.p12",
            "*.crt",
            "id_rsa",
            "id_ed25519",
            "id_dsa",
            "*.kdbx",
            "secrets.*",
            "secret.*",
            "*.token",
            "*.tokens",
        ];
    }
}
