using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

using System.Text.Json;

using OpenGate.Server.Configuration;

namespace OpenGate.Server.Security

{
    internal static class TokenGuard

    {
        internal sealed class UndoMaterialMetadata

        {
            public string Path { get; set; } = string.Empty;
            public string ResultingIdentity { get; set; } = string.Empty;
            public string PreviousSHA256 { get; set; } = string.Empty;
            public string ResultSHA256 { get; set; } = string.Empty;
            public long PreviousSize { get; set; }

            public long PreviousMtimeTicks { get; set; }
            public bool PreviousIsReadOnly { get; set; }
            
            public string Encoding { get; set; } = "Binary";
            public string NewlineMode { get; set; } = "None";
            public bool HadBOM { get; set; }
            
            public long CreatedUnixSeconds { get; set; }
        }

        private const string ReadKind = "read";
        private const string PreviewKind = "preview";
        private const string UndoKind = "undo";
        private const int ReadTokenLifetimeMinutes = 60;
        private const int PreviewTokenLifetimeMinutes = 15;
        private const int UndoTokenLifetimeDays = 7;
        private const int UndoStoreRetentionDays = 7;
        private static readonly ConcurrentDictionary<string, long> ConsumedNonces = new();

        internal static string MintReadSnapshot(
            string Path,
            string Identity,
            long Size,
            long MtimeTicks,
            string SampledHash,
            string? FullSHA256
        )

        {
            PruneConsumedNonces();
            long Now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            Dictionary<string, object?> Payload = new()
            {
                ["v"] = 1,
                ["kind"] = ReadKind,
                ["path"] = Path,
                ["identity"] = Identity,
                ["size"] = Size,
                ["mtimeTicks"] = MtimeTicks.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                ),
                ["sampled"] = SampledHash,
                ["iat"] = Now,
                ["exp"] = Now + ReadTokenLifetimeMinutes * 60L,
                ["nonce"] = Guid.NewGuid().ToString("N"),
            };

            if (!string.IsNullOrEmpty(FullSHA256))
            {
                Payload["fullSha"] = FullSHA256;
            }

            return SignPayload(Payload);
        }

        internal static (string Category, string Message)? VerifyReadSnapshot(
            string Token,
            string Path,
            string Identity,
            long Size,
            long MtimeTicks,
            string SampledHash,
            string FullSHA256
        )

        {
            (string Category, string Message)? Error = TryReadPayload(
                Token,
                ReadKind,
                out Dictionary<string, JsonElement> Payload
            );

            if (Error != null)
            {
                return Error;
            }

            string TokenPath = GetStringField(Payload, "path");

            if (!string.Equals(TokenPath, Path, StringComparison.OrdinalIgnoreCase))
            {
                return (
                    "InvalidToken",
                    "ReadSnapshotToken belongs to a different file than the edit target."
                );
            }

            string TokenIdentity = GetStringField(Payload, "identity");

            if (
                !string.Equals(TokenIdentity, Identity, StringComparison.OrdinalIgnoreCase)
            )
            {
                return (
                    "StaleSnapshot",
                    "ReadSnapshotToken file identity does not match the current file; the file was replaced since the read."
                );
            }

            if (GetInt64Field(Payload, "size") != Size)
            {
                return (
                    "StaleSnapshot",
                    "ReadSnapshotToken size does not match the current file; the file changed since the read."
                );
            }

            if (
                !string.Equals(
                    GetStringField(Payload, "mtimeTicks"),
                    MtimeTicks.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    StringComparison.Ordinal
                )
            )
            {
                return (
                    "StaleSnapshot",
                    "ReadSnapshotToken modification time does not match the current file; the file changed since the read."
                );
            }

            string? TokenFullSHA = Payload.TryGetValue("fullSha", out JsonElement FullElement)
                && FullElement.ValueKind == JsonValueKind.String
                ? FullElement.GetString()
                : null;

            if (TokenFullSHA != null)
            {
                if (!string.Equals(TokenFullSHA, FullSHA256, StringComparison.OrdinalIgnoreCase))
                {
                    return (
                        "StaleSnapshot",
                        "ReadSnapshotToken content fingerprint does not match the current file; the file changed since the read."
                    );
                }
            }
            else if (
                !string.Equals(
                    GetStringField(Payload, "sampled"),
                    SampledHash,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                return (
                    "StaleSnapshot",
                    "ReadSnapshotToken sampled fingerprint does not match the current file; the file changed since the read."
                );
            }

            return null;
        }

        internal static string MintPreview(
            string Path,
            string Identity,
            string SHA256Before,
            string SHA256After,
            string Mode,
            string ParamsHash
        )

        {
            PruneConsumedNonces();
            long Now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            Dictionary<string, object?> Payload = new()
            {
                ["v"] = 1,
                ["kind"] = PreviewKind,
                ["path"] = Path,
                ["identity"] = Identity,
                ["shaBefore"] = SHA256Before,
                ["shaAfter"] = SHA256After,
                ["mode"] = Mode,
                ["paramsHash"] = ParamsHash,
                ["iat"] = Now,
                ["exp"] = Now + PreviewTokenLifetimeMinutes * 60L,
                ["nonce"] = Guid.NewGuid().ToString("N"),
            };

            return SignPayload(Payload);
        }

        internal static (string Category, string Message)? VerifyPreview(
            string Token,
            string Path,
            string Identity,
            string SHA256Before,
            string SHA256After,
            string Mode,
            string ParamsHash,
            bool Consume
        )

        {
            (string Category, string Message)? Error = TryReadPayload(
                Token,
                PreviewKind,
                out Dictionary<string, JsonElement> Payload
            );

            if (Error != null)
            {
                return Error;
            }

            if (
                !string.Equals(
                    GetStringField(Payload, "path"),
                    Path,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                return (
                    "PreviewMismatch",
                    "PreviewToken belongs to a different file than the edit target."
                );
            }

            if (
                !string.Equals(
                    GetStringField(Payload, "identity"),
                    Identity,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                return (
                    "PreviewMismatch",
                    "PreviewToken file identity does not match the current file; the file was replaced since the preview."
                );
            }

            if (
                !string.Equals(
                    GetStringField(Payload, "shaBefore"),
                    SHA256Before,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                return (
                    "PreviewMismatch",
                    "PreviewToken original fingerprint does not match the current file; the file changed since the preview."
                );
            }

            if (
                !string.Equals(
                    GetStringField(Payload, "shaAfter"),
                    SHA256After,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                return (
                    "PreviewMismatch",
                    "PreviewToken intended result does not match this operation's result; preview exactly this operation and commit with its token."
                );
            }

            if (
                !string.Equals(
                    GetStringField(Payload, "mode"),
                    Mode,
                    StringComparison.OrdinalIgnoreCase
                )
                || !string.Equals(
                    GetStringField(Payload, "paramsHash"),
                    ParamsHash,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                return (
                    "PreviewMismatch",
                    "PreviewToken operation does not match this request; preview exactly this operation and commit with its token."
                );
            }

            string Nonce = GetStringField(Payload, "nonce");

            if (Consume)
            {
                if (!ConsumedNonces.TryAdd(Nonce, GetInt64Field(Payload, "exp")))
                {
                    return (
                        "PreviewMismatch",
                        "PreviewToken has already been consumed; preview the operation again to obtain a fresh token."
                    );
                }

                return null;
            }

            if (ConsumedNonces.ContainsKey(Nonce))
            {
                return (
                    "PreviewMismatch",
                    "PreviewToken has already been consumed; preview the operation again to obtain a fresh token."
                );
            }

            return null;
        }

        internal static string MintUndo(
            string ID,
            string Path,
            string Identity,
            string PreviousSHA256,
            string ResultSHA256
        )

        {
            PruneConsumedNonces();
            long Now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            Dictionary<string, object?> Payload = new()
            {
                ["v"] = 1,
                ["kind"] = UndoKind,
                ["id"] = ID,
                ["path"] = Path,
                ["identity"] = Identity,
                ["prevSha"] = PreviousSHA256,
                ["resultSha"] = ResultSHA256,
                ["iat"] = Now,
                ["exp"] = Now + UndoTokenLifetimeDays * 86400L,
                ["nonce"] = Guid.NewGuid().ToString("N"),
            };

            return SignPayload(Payload);
        }

        internal static (string Category, string Message)? VerifyUndo(
            string Token,
            out string ID,
            out string Path,
            out string Identity,
            out string PreviousSHA256,
            out string ResultSHA256
        )

        {
            ID = string.Empty;
            Path = string.Empty;
            Identity = string.Empty;
            PreviousSHA256 = string.Empty;
            ResultSHA256 = string.Empty;
            (string Category, string Message)? Error = TryReadPayload(
                Token,
                UndoKind,
                out Dictionary<string, JsonElement> Payload
            );

            if (Error != null)
            {
                return Error;
            }

            ID = GetStringField(Payload, "id");
            Path = GetStringField(Payload, "path");
            Identity = GetStringField(Payload, "identity");
            PreviousSHA256 = GetStringField(Payload, "prevSha");
            ResultSHA256 = GetStringField(Payload, "resultSha");

            if (
                ID.Length != 32
                || !ID.All(Uri.IsHexDigit)
                || Path.Length == 0
                || Identity.Length == 0
                || PreviousSHA256.Length != 64
                || ResultSHA256.Length != 64
            )
            {
                return ("InvalidToken", "Undo token payload is incomplete or malformed.");
            }

            string Nonce = GetStringField(Payload, "nonce");

            if (ConsumedNonces.ContainsKey(Nonce))
            {
                return (
                    "InvalidToken",
                    "Undo token has already been consumed; this modification cannot be undone twice."
                );
            }

            return null;
        }

        internal static void ConsumeUndoNonce(string Token)

        {
            (string Category, string Message)? Error = TryReadPayload(
                Token,
                UndoKind,
                out Dictionary<string, JsonElement> Payload
            );

            if (Error == null)
            {
                ConsumedNonces[GetStringField(Payload, "nonce")] = GetInt64Field(
                    Payload,
                    "exp"
                );
            }

        }

        internal static bool TrySaveUndoMaterial(
            string ID,
            byte[] PreviousBytes,
            UndoMaterialMetadata Metadata
        )

        {
            string? BinPath = null;
            string? JSONPath = null;

            try
            {
                string DirectoryPath = GetUndoDirectory();
                _ = Directory.CreateDirectory(DirectoryPath);
                PruneExpiredUndoMaterial(DirectoryPath);
                byte[]? Protected = SettingsLoader.ProtectBytes(PreviousBytes);

                if (Protected == null)
                {
                    return false;
                }

                BinPath = Path.Combine(DirectoryPath, ID + ".bin");
                JSONPath = Path.Combine(DirectoryPath, ID + ".json");

                using FileStream Stream = new(
                    BinPath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None
                );

                Stream.Write(Protected, 0, Protected.Length);
                Stream.Flush(flushToDisk: true);
                string MetadataJSON = JsonSerializer.Serialize(Metadata);
                byte[] MetadataBytes = new UTF8Encoding(false).GetBytes(MetadataJSON);

                using FileStream JSONStream = new(
                    JSONPath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None
                );

                JSONStream.Write(MetadataBytes, 0, MetadataBytes.Length);
                JSONStream.Flush(flushToDisk: true);

                return true;
            }
            catch (Exception)
            {
                try
                {
                    if (BinPath != null)
                    {
                        File.Delete(BinPath);
                    }
                }
                catch (Exception) { }

                try
                {
                    if (JSONPath != null)
                    {
                        File.Delete(JSONPath);
                    }
                }
                catch (Exception) { }

                return false;
            }

        }

        internal static bool TryLoadUndoMaterial(
            string ID,
            out byte[] PreviousBytes,
            out UndoMaterialMetadata Metadata
        )

        {
            PreviousBytes = [];
            Metadata = new UndoMaterialMetadata();

            try
            {
                if (ID.Length != 32 || !ID.All(Uri.IsHexDigit))
                {
                    return false;
                }

                string DirectoryPath = GetUndoDirectory();
                string BinPath = Path.Combine(DirectoryPath, ID + ".bin");
                string JSONPath = Path.Combine(DirectoryPath, ID + ".json");

                if (!File.Exists(BinPath) || !File.Exists(JSONPath))
                {
                    return false;
                }

                byte[]? Protected = File.ReadAllBytes(BinPath);
                byte[]? Plain = SettingsLoader.UnprotectBytes(Protected);

                if (Plain == null)
                {
                    return false;
                }

                UndoMaterialMetadata? Loaded = JsonSerializer.Deserialize<UndoMaterialMetadata>(
                    File.ReadAllText(JSONPath)
                );

                if (Loaded == null)
                {
                    return false;
                }

                string ActualHash = Convert.ToHexStringLower(SHA256.HashData(Plain));

                if (
                    !string.Equals(
                        ActualHash,
                        Loaded.PreviousSHA256,
                        StringComparison.OrdinalIgnoreCase
                    )
                )
                {
                    return false;
                }

                PreviousBytes = Plain;
                Metadata = Loaded;

                return true;
            }
            catch (Exception)
            {
                return false;
            }

        }

        internal static void DeleteUndoMaterial(string ID)

        {
            try
            {
                if (ID.Length != 32 || !ID.All(Uri.IsHexDigit))
                {
                    return;
                }

                string DirectoryPath = GetUndoDirectory();

                try
                {
                    File.Delete(Path.Combine(DirectoryPath, ID + ".bin"));
                }
                catch (Exception) { }

                try
                {
                    File.Delete(Path.Combine(DirectoryPath, ID + ".json"));
                }
                catch (Exception) { }

            }
            catch (Exception) { }

        }

        private static string GetUndoDirectory()

        {
            return Path.Combine(SettingsLoader.GetConfigurationDirectory(), "Undo");
        }

        private static void PruneExpiredUndoMaterial(string DirectoryPath)

        {
            try
            {
                DateTime Cutoff = DateTime.UtcNow.AddDays(-UndoStoreRetentionDays);

                foreach (string JSONPath in Directory.EnumerateFiles(DirectoryPath, "*.json"))
                {
                    FileInfo Info = new(JSONPath);

                    if (Info.LastWriteTimeUtc < Cutoff)
                    {
                        string ID = Path.GetFileNameWithoutExtension(JSONPath);

                        try
                        {
                            File.Delete(JSONPath);
                        }
                        catch (Exception) { }

                        try
                        {
                            File.Delete(Path.Combine(DirectoryPath, ID + ".bin"));
                        }
                        catch (Exception) { }

                    }

                }

                foreach (string BinPath in Directory.EnumerateFiles(DirectoryPath, "*.bin"))
                {
                    FileInfo Info = new(BinPath);
                    string ID = Path.GetFileNameWithoutExtension(BinPath);

                    if (
                        Info.LastWriteTimeUtc < Cutoff
                        && !File.Exists(Path.Combine(DirectoryPath, ID + ".json"))
                    )
                    {

                        try
                        {
                            File.Delete(BinPath);
                        }
                        catch (Exception) { }

                    }

                }

            }
            catch (Exception) { }

        }

        private static void PruneConsumedNonces()

        {
            long Now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            foreach (KeyValuePair<string, long> Entry in ConsumedNonces)
            {
                if (Entry.Value < Now)
                {
                    _ = ConsumedNonces.TryRemove(Entry.Key, out _);
                }

            }

        }

        private static string SignPayload(Dictionary<string, object?> Payload)

        {
            byte[]? Key = SettingsLoader.GetOrCreateTokenKey();

            if (Key == null)
            {
                throw new InvalidOperationException(
                    "Operation token signing is unavailable on this machine."
                );
            }

            byte[] PayloadBytes = JsonSerializer.SerializeToUtf8Bytes(Payload);
            byte[] Signature;

            using (HMACSHA256 Hmac = new(Key))
            {
                Signature = Hmac.ComputeHash(PayloadBytes);
            }

            return Base64URLEncode(PayloadBytes) + "." + Base64URLEncode(Signature);
        }

        private static (string Category, string Message)? TryReadPayload(
            string Token,
            string ExpectedKind,
            out Dictionary<string, JsonElement> Payload
        )

        {
            Payload = new Dictionary<string, JsonElement>();
            string[] Parts = Token.Split('.');

            if (Parts.Length != 2)
            {
                return ("InvalidToken", "Operation token is malformed.");
            }

            byte[]? Key = SettingsLoader.GetOrCreateTokenKey();

            if (Key == null)
            {
                return (
                    "InvalidToken",
                    "Operation token verification is unavailable on this machine."
                );
            }

            byte[] PayloadBytes;
            byte[] Signature;

            try
            {
                PayloadBytes = Base64URLDecode(Parts[0]);
                Signature = Base64URLDecode(Parts[1]);
            }
            catch (Exception)
            {
                return ("InvalidToken", "Operation token is malformed.");
            }

            byte[] ExpectedSignature;

            using (HMACSHA256 Hmac = new(Key))
            {
                ExpectedSignature = Hmac.ComputeHash(PayloadBytes);
            }

            if (
                Signature.Length != ExpectedSignature.Length
                || !CryptographicOperations.FixedTimeEquals(Signature, ExpectedSignature)
            )
            {
                return ("InvalidToken", "Operation token signature is invalid.");
            }

            try
            {
                using JsonDocument Document = JsonDocument.Parse(PayloadBytes);
                Payload = new Dictionary<string, JsonElement>(StringComparer.Ordinal);

                foreach (JsonProperty Property in Document.RootElement.EnumerateObject())
                {
                    Payload[Property.Name] = Property.Value.Clone();
                }

            }
            catch (Exception)
            {
                return ("InvalidToken", "Operation token payload is malformed.");
            }

            if (GetInt64Field(Payload, "v") != 1)
            {
                return ("InvalidToken", "Operation token version is not supported.");
            }

            if (
                !string.Equals(
                    GetStringField(Payload, "kind"),
                    ExpectedKind,
                    StringComparison.Ordinal
                )
            )
            {
                return (
                    "InvalidToken",
                    "Operation token kind does not match this operation."
                );
            }

            long ExpiresAt = GetInt64Field(Payload, "exp");

            if (ExpiresAt <= 0 || ExpiresAt < DateTimeOffset.UtcNow.ToUnixTimeSeconds())
            {
                return ("InvalidToken", "Operation token has expired; repeat the original operation.");
            }

            return null;
        }

        private static string GetStringField(Dictionary<string, JsonElement> Payload, string Name)

        {
            return Payload.TryGetValue(Name, out JsonElement Value)
                && Value.ValueKind == JsonValueKind.String
                ? Value.GetString() ?? string.Empty
                : string.Empty;
        }

        private static long GetInt64Field(Dictionary<string, JsonElement> Payload, string Name)

        {
            return Payload.TryGetValue(Name, out JsonElement Value)
                && Value.ValueKind == JsonValueKind.Number
                && Value.TryGetInt64(out long Result)
                ? Result
                : 0;
        }

        private static string Base64URLEncode(byte[] Bytes)

        {
            return Convert.ToBase64String(Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        private static byte[] Base64URLDecode(string Text)

        {
            string Normalized = Text.Replace('-', '+').Replace('_', '/');
            int Padding = (4 - Normalized.Length % 4) % 4;

            if (Padding > 0)
            {
                Normalized += new string('=', Padding);
            }

            return Convert.FromBase64String(Normalized);
        }

    }

}
