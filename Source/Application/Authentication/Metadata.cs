using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

using System.Text.Json;

using OpenGate.Activity;

namespace OpenGate.Authentication

{
    internal sealed partial class Service

    {
        private sealed class Metadata

        {
            internal required string ClientID { get; init; }

            internal required string[] RedirectURIs { get; init; }
            internal required string[] GrantTypes { get; init; }
            internal required string AuthenticationMethod { get; init; }
            internal string? Scope { get; init; }

            internal string? JwksURI { get; init; }
            internal string? JwksJSON { get; init; }
        }

        private static readonly ConcurrentDictionary<
            string,
            (DateTime ExpiresUTC, Metadata Information)
        > CIMDClientCache = new();

        private static readonly ConcurrentDictionary<string, DateTime> CIMDClientFailureCache =
            new();

        private static readonly HttpClient CIMDHttpClient = CreateCIMDHttpClient();

        private static HttpClient CreateCIMDHttpClient()

        {
            SocketsHttpHandler Handler = new()

            {
                AllowAutoRedirect = false,
                AutomaticDecompression =
                    DecompressionMethods.GZip
                    | DecompressionMethods.Deflate
                    | DecompressionMethods.Brotli,

                ConnectCallback = async (Context, CancellationToken) =>
                {
                    IPAddress[] Addresses = await Dns.GetHostAddressesAsync(
                        Context.DnsEndPoint.Host,
                        CancellationToken
                    );

                    foreach (IPAddress Address in Addresses)

                    {
                        IPAddress Candidate = Address.IsIPv4MappedToIPv6
                            ? Address.MapToIPv4()
                            : Address;

                        if (!IsPublicAddress(Candidate))

                        {
                            continue;

                        }

                        Socket Socket = new(
                            Candidate.AddressFamily,
                            SocketType.Stream,
                            ProtocolType.Tcp
                        );

                        try

                        {
                            await Socket.ConnectAsync(
                                new IPEndPoint(Candidate, Context.DnsEndPoint.Port),
                                CancellationToken
                            );

                            return new NetworkStream(Socket, ownsSocket: true);

                        }
                        catch (Exception)

                        {
                            Socket.Dispose();
                        }

                    }

                    throw new InvalidOperationException(
                        "No public address available for the CIMD metadata host."
                    );

                },
            };

            return new HttpClient(Handler) { Timeout = TimeSpan.FromSeconds(5L) };

        }

        private static bool IsPublicAddress(IPAddress Address)

        {
            IPAddress Candidate = Address.IsIPv4MappedToIPv6
                ? Address.MapToIPv4()
                : Address;

            if (
                IPAddress.IsLoopback(Candidate)
                || Candidate.Equals(IPAddress.Any)
                || Candidate.Equals(IPAddress.IPv6Any)
            )

            {
                return false;

            }

            if (Candidate.AddressFamily == AddressFamily.InterNetwork)

            {
                byte[] Bytes = Candidate.GetAddressBytes();

                return Bytes[0] is not (0 or 10 or 127 or >= 224)
                    && !(Bytes[0] == 172 && Bytes[1] is >= 16 and <= 31)
                    && (Bytes[0] != 192 || Bytes[1] != 168)
                    && (Bytes[0] != 169 || Bytes[1] != 254)
                    && (Bytes[0] != 100 || Bytes[1] is not >= 64 or not <= 127);

            }

            byte[] V6Bytes = Candidate.GetAddressBytes();

            return V6Bytes.Length == 16
                && (V6Bytes[0] & 0xFE) != 0xFC
                && (V6Bytes[0] != 0xFE || (V6Bytes[1] & 0xC0) != 0x80)
                && V6Bytes[0] != 0xFF;

        }

        internal static bool IsCIMDClientID(string ClientId)

        {
            return ClientId.Length <= 2048
                && System.Uri.TryCreate(
                    ClientId,
                    UriKind.Absolute,
                    out Uri? ParsedURI
                )
                && ParsedURI.Scheme == Uri.UriSchemeHttps
                && ParsedURI.Host.Length > 0
                && ParsedURI.UserInfo.Length == 0
                && ParsedURI.Fragment.Length == 0
                && ParsedURI.Query.Length == 0
                && ParsedURI.Port == 443;

        }

        private static bool TryResolveCIMDClient(
            string ClientId,
            out Metadata? Information
        )

        {
            Information = null;

            if (!IsCIMDClientID(ClientId))

            {
                if (ClientId.Contains("://", StringComparison.Ordinal))

                {
                    LogCIMDFailure(
                        ClientId,
                        "client_id is not a valid CIMD document URL (https, port 443, no query/fragment)"
                    );
                }

                return false;

            }

            string CacheKey = NormalizeCIMDClientID(ClientId);

            if (
                CIMDClientCache.TryGetValue(
                    CacheKey,
                    out (DateTime ExpiresUTC, Metadata Information) Entry
                )
                && Entry.ExpiresUTC > DateTime.UtcNow
            )

            {
                Information = Entry.Information;

                return true;

            }

            if (
                CIMDClientFailureCache.TryGetValue(CacheKey, out DateTime FailureExpiresUtc)
                && FailureExpiresUtc > DateTime.UtcNow
            )

            {

                return false;

            }

            try

            {
#if DEBUG

                string? TestClientID = Environment.GetEnvironmentVariable(
                    "OPEN_GATE_CIMD_TEST_CLIENT_ID"
                );

                string? TestJSON = Environment.GetEnvironmentVariable(
                    "OPEN_GATE_CIMD_TEST_METADATA_JSON"
                );

                if (
                    !string.IsNullOrEmpty(TestClientID)
                    && !string.IsNullOrEmpty(TestJSON)
                    && string.Equals(ClientId, TestClientID, StringComparison.Ordinal)
                )

                {
                    (Information, _) = ParseCIMDDocument(
                        ClientId,
                        Encoding.UTF8.GetBytes(TestJSON)
                    );

                    return Information != null;

                }

#endif
                Uri CurrentURI = new(ClientId);

                if (
                    IPAddress.TryParse(CurrentURI.Host, out IPAddress? LiteralIp)
                    && !IsPublicAddress(LiteralIp)
                )

                {
                    LogCIMDFailure(ClientId, "metadata host is not a public address");
                    RememberCIMDFailure(ClientId);

                    return false;

                }

                HttpResponseMessage? Response = null;

                for (int Hop = 0; Hop <= 3; Hop++)

                {
                    using HttpRequestMessage Request = new(HttpMethod.Get, CurrentURI);

                    Request.Headers.Accept.ParseAdd("application/json");
                    Request.Headers.UserAgent.ParseAdd("Open-Gate/1.0 CIMD");

                    Response = CIMDHttpClient.Send(
                        Request,
                        HttpCompletionOption.ResponseHeadersRead
                    );

                    if (
                        Response.StatusCode
                        is HttpStatusCode.MovedPermanently
                            or HttpStatusCode.Found
                            or HttpStatusCode.Moved
                            or HttpStatusCode.TemporaryRedirect
                            or HttpStatusCode.PermanentRedirect
                    )

                    {
                        string? Location = Response.Headers.Location?.ToString();

                        Response.Dispose();

                        Response = null;

                        if (
                            Location == null
                            || Hop >= 3
                            || !Uri.TryCreate(CurrentURI, Location, out Uri? NextURI)
                            || !IsSafeCIMDRedirectTarget(NextURI)
                        )

                        {
                            LogCIMDFailure(
                                ClientId,
                                "metadata redirect could not be followed safely"
                            );
                            RememberCIMDFailure(ClientId);

                            return false;

                        }

                        CurrentURI = NextURI;

                        continue;

                    }

                    break;

                }

                if (Response == null || !Response.IsSuccessStatusCode)

                {
                    LogCIMDFailure(
                        ClientId,
                        Response == null
                            ? "no response"
                            : $"HTTP {(int)Response.StatusCode}"
                    );
                    Response?.Dispose();
                    RememberCIMDFailure(ClientId);

                    return false;

                }

                using (Response)

                {
                    string MediaType =
                        Response.Content.Headers.ContentType?.MediaType
                        ?? string.Empty;

                    if (
                        MediaType.Length > 0
                        && !MediaType.Equals(
                            "application/json",
                            StringComparison.OrdinalIgnoreCase
                        )
                        && !MediaType.EndsWith(
                            "+json",
                            StringComparison.OrdinalIgnoreCase
                        )
                    )

                    {
                        LogCIMDFailure(
                            ClientId,
                            $"unexpected content type {MediaType}"
                        );
                        RememberCIMDFailure(ClientId);

                        return false;

                    }

                    byte[]? Payload = ReadBoundedContent(Response.Content, 65536);

                    if (Payload == null)

                    {
                        LogCIMDFailure(ClientId, "metadata response too large");
                        RememberCIMDFailure(ClientId);

                        return false;

                    }

                    (Information, string ParseReason) = ParseCIMDDocument(ClientId, Payload);

                    if (Information == null)

                    {
                        LogCIMDFailure(ClientId, ParseReason);
                        RememberCIMDFailure(ClientId);

                        return false;

                    }

                }

                CIMDClientCache[CacheKey] = (
                    DateTime.UtcNow.AddMinutes(10L),
                    Information
                );
                _ = CIMDClientFailureCache.TryRemove(CacheKey, out _);

                if (CIMDClientCache.Count > 512)

                {
                    foreach (
                        KeyValuePair<string, (DateTime ExpiresUTC, Metadata Information)> Stale in CIMDClientCache
                    )

                    {
                        if (Stale.Value.ExpiresUTC <= DateTime.UtcNow)

                        {
                            _ = CIMDClientCache.TryRemove(Stale.Key, out _);

                        }

                    }

                }

                return true;

            }
            catch (Exception Ex)

            {
                LogCIMDFailure(ClientId, Ex.GetType().Name);
                RememberCIMDFailure(ClientId);

                return false;

            }

        }

        private static string NormalizeCIMDClientID(string ClientId)

        {
            return Uri.TryCreate(ClientId, UriKind.Absolute, out Uri? Parsed)
                && Parsed.Scheme == Uri.UriSchemeHttps
                ? "https://"
                    + Parsed.Host.ToLowerInvariant()
                    + (Parsed.Port == 443 ? string.Empty : ":" + Parsed.Port)
                    + Parsed.AbsolutePath
                : ClientId;

        }

        private static void RememberCIMDFailure(string ClientId)

        {
            CIMDClientFailureCache[NormalizeCIMDClientID(ClientId)] =
                DateTime.UtcNow.AddSeconds(60);

            if (CIMDClientFailureCache.Count > 512)

            {

                foreach (KeyValuePair<string, DateTime> Stale in CIMDClientFailureCache)

                {

                    if (Stale.Value <= DateTime.UtcNow)

                    {

                        _ = CIMDClientFailureCache.TryRemove(Stale.Key, out _);

                    }

                }

            }

        }

        private static bool IsSafeCIMDRedirectTarget(Uri Target)

        {
            return Target.Scheme == Uri.UriSchemeHttps
                && Target.Host.Length > 0
                && Target.UserInfo.Length == 0
                && Target.Port == 443
                && !(
                    IPAddress.TryParse(Target.Host, out IPAddress? LiteralIp)
                    && !IsPublicAddress(LiteralIp)
                );

        }

        private static DateTime LastCIMDFailureUTC;
        private static string? LastCIMDFailureHost;
        private static string? LastCIMDFailureReason;
        private static void LogCIMDFailure(string ClientId, string Reason)

        {
            string Host = "<invalid>";

            if (Uri.TryCreate(ClientId, UriKind.Absolute, out Uri? Parsed))

            {
                Host = Parsed.Host;

            }

            LastCIMDFailureHost = Host;
            LastCIMDFailureReason = Reason;
            LastCIMDFailureUTC = DateTime.UtcNow;

            App.Warning(
                "CIMD metadata fetch failed for host '"
                    + Host
                    + "': "
                    + Reason
            );
        }

        private static byte[]? ReadBoundedContent(HttpContent Content, int MaxBytes)

        {
            using MemoryStream Copy = new();
            using Stream Stream = Content.ReadAsStream();

            byte[] Buffer = new byte[8192];
            int Read;

            while ((Read = Stream.Read(Buffer, 0, Buffer.Length)) > 0)

            {
                if (Copy.Length + Read > MaxBytes)

                {
                    return null;

                }

                Copy.Write(Buffer, 0, Read);
            }

            return Copy.ToArray();

        }

        private static (Metadata? Information, string Reason) ParseCIMDDocument(
            string ClientId,
            byte[] Payload
        )

        {
            JsonDocument Document;

            try

            {
                Document = JsonDocument.Parse(Payload);

            }
            catch (JsonException)

            {
                return (null, "document is not valid JSON");

            }

            using (Document)

            {
                JsonElement Root = Document.RootElement;

                if (Root.ValueKind != JsonValueKind.Object)

                {
                    return (null, "document is not a JSON object");

                }

                if (
                    Root.TryGetProperty("client_id", out JsonElement IdElement)
                    && (
                        IdElement.ValueKind != JsonValueKind.String
                        || !string.Equals(
                            IdElement.GetString(),
                            ClientId,
                            StringComparison.Ordinal
                        )
                    )
                )

                {
                    return (null, "document client_id does not match the request URL");

                }

                if (
                    !Root.TryGetProperty("redirect_uris", out JsonElement Redirects)
                    || Redirects.ValueKind != JsonValueKind.Array
                    || Redirects.GetArrayLength() < 1
                    || Redirects.GetArrayLength() > 10
                )

                {
                    return (null, "redirect_uris missing or invalid");

                }

                List<string> RedirectList = [];

                foreach (JsonElement Redirect in Redirects.EnumerateArray())

                {
                    if (Redirect.ValueKind != JsonValueKind.String)

                    {
                        return (null, "redirect_uris entry invalid");

                    }

                    string Value = Redirect.GetString()!;

                    if (
                        !Uri.TryCreate(Value, UriKind.Absolute, out Uri? RedirectURI)
                        || RedirectURI.Fragment.Length > 0
                        || !(
                            RedirectURI.Scheme == Uri.UriSchemeHttps
                            || (
                                RedirectURI.Scheme == Uri.UriSchemeHttp
                                && RedirectURI.Host
                                    is "localhost" or "127.0.0.1" or "::1"
                            )
                        )
                    )

                    {
                        return (null, "redirect_uris entry invalid");

                    }

                    RedirectList.Add(Value);
                }

                string[] GrantTypes = ["authorization_code", "refresh_token"];

                if (Root.TryGetProperty("grant_types", out JsonElement Grants))

                {
                    if (Grants.ValueKind != JsonValueKind.Array)

                    {
                        return (null, "grant_types invalid");

                    }

                    List<string> Parsed = [];

                    foreach (JsonElement Grant in Grants.EnumerateArray())

                    {
                        if (Grant.ValueKind != JsonValueKind.String)

                        {
                            return (null, "grant_types invalid");

                        }

                        string Value = Grant.GetString()!;

                        if (Value is "authorization_code" or "refresh_token")

                        {
                            Parsed.Add(Value);
                        }

                    }

                    if (!Parsed.Contains("authorization_code"))

                    {
                        return (null, "grant_types lacks authorization_code");

                    }

                    GrantTypes = [.. Parsed];

                }

                if (
                    Root.TryGetProperty("response_types", out JsonElement Responses)
                    && (
                        Responses.ValueKind != JsonValueKind.Array
                        || Responses.EnumerateArray().Any(Entry =>
                            Entry.ValueKind != JsonValueKind.String
                            || Entry.GetString() != "code"
                        )
                    )
                )

                {
                    return (null, "response_types invalid");

                }

                string AuthenticationMethod = "none";

                if (
                    Root.TryGetProperty(
                        "token_endpoint_auth_method",
                        out JsonElement MethodElement
                    )
                )

                {
                    if (MethodElement.ValueKind != JsonValueKind.String)

                    {
                        return (null, "token_endpoint_auth_method invalid");

                    }

                    AuthenticationMethod = MethodElement.GetString()!;

                    if (
                        AuthenticationMethod
                        is not (
                            "none"
                            or "client_secret_post"
                            or "client_secret_basic"
                            or "private_key_jwt"
                        )
                    )

                    {
                        return (null, $"token_endpoint_auth_method '{AuthenticationMethod}' unsupported");

                    }

                }

                string? JwksURI = null;

                if (Root.TryGetProperty("jwks_uri", out JsonElement JwksURIElement))

                {
                    string? JwksURIValue =
                        JwksURIElement.ValueKind == JsonValueKind.String
                            ? JwksURIElement.GetString()
                            : null;

                    if (
                        JwksURIValue == null
                        || JwksURIValue.Length > 2048
                        || !Uri.TryCreate(
                            JwksURIValue,
                            UriKind.Absolute,
                            out Uri? JwksURIParsed
                        )
                        || JwksURIParsed.Scheme != Uri.UriSchemeHttps
                        || JwksURIParsed.Host.Length == 0
                    )

                    {
                        return (null, "jwks_uri invalid");

                    }

                    JwksURI = JwksURIValue;

                }

                string? JwksJSON = null;

                if (Root.TryGetProperty("jwks", out JsonElement JwksElement))

                {
                    if (JwksElement.ValueKind != JsonValueKind.Object)

                    {
                        return (null, "jwks invalid");

                    }

                    JwksJSON = JwksElement.GetRawText();

                }

                if (AuthenticationMethod == "private_key_jwt" && JwksURI == null && JwksJSON == null)

                {
                    return (null, "private_key_jwt requires jwks or jwks_uri");

                }

                string? Scope = null;

                if (Root.TryGetProperty("scope", out JsonElement ScopeElement))

                {
                    if (
                        ScopeElement.ValueKind != JsonValueKind.String
                        || ScopeElement.GetString()!.Length > 512
                    )

                    {
                        return (null, "scope invalid");

                    }

                    Scope = ScopeElement.GetString();

                }

                return (
                    new Metadata
                    {
                        ClientID = ClientId,
                        RedirectURIs = [.. RedirectList],
                        GrantTypes = GrantTypes,
                        AuthenticationMethod = AuthenticationMethod,
                        Scope = Scope,
                        JwksURI = JwksURI,
                        JwksJSON = JwksJSON,
                    },
                    string.Empty
                );

            }

        }

        private static readonly ConcurrentDictionary<
            string,
            (DateTime ExpiresUTC, string JwksJSON)
        > CIMDClientCacheJwks = new();

        private static readonly ConcurrentDictionary<string, DateTime>
            SeenClientAssertionIDs = new();

        private static bool VerifyCIMDClientAssertion(
            Metadata Information,
            string? Assertion,
            string? AssertionType,
            string AudienceBaseURL,
            out string ErrorDescription
        )

        {
            ErrorDescription = "Client authentication failed.";

            if (
                AssertionType
                    != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                || string.IsNullOrEmpty(Assertion)
            )

            {
                ErrorDescription = "Client assertion missing or invalid type.";

                return false;

            }

            string[] Parts = Assertion.Split('.');

            if (Parts.Length != 3)

            {
                ErrorDescription = "Client assertion is malformed.";

                return false;

            }

            try

            {
                using JsonDocument HeaderDoc = JsonDocument.Parse(
                    Base64URLDecode(Parts[0])
                );
                using JsonDocument PayloadDoc = JsonDocument.Parse(
                    Base64URLDecode(Parts[1])
                );

                byte[] Signature = Base64URLDecode(Parts[2]);
                JsonElement Header = HeaderDoc.RootElement;
                JsonElement Payload = PayloadDoc.RootElement;

                if (
                    Header.ValueKind != JsonValueKind.Object
                    || Payload.ValueKind != JsonValueKind.Object
                )

                {
                    ErrorDescription = "Client assertion is malformed.";

                    return false;

                }

                string? Alg = GetStringClaim(Header, "alg");

                if (Alg != "RS256")

                {
                    ErrorDescription = "Client assertion alg is not RS256.";

                    return false;

                }

                string? Kid = GetStringClaim(Header, "kid");
                string? JwksJSON = ResolveCIMDJwksJSON(Information);

                if (JwksJSON == null)

                {
                    ErrorDescription = "Client signing keys unavailable.";

                    return false;

                }

                using RSA? RSA = FindRSAKey(JwksJSON, Kid);
                if (RSA == null)

                {
                    ErrorDescription = "Client signing key not found.";

                    return false;

                }

                bool Verified = RSA.VerifyData(
                    Encoding.ASCII.GetBytes(Parts[0] + "." + Parts[1]),
                    Signature,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pkcs1
                );

                if (!Verified)

                {
                    ErrorDescription = "Client assertion signature invalid.";

                    return false;

                }

                string? Iss = GetStringClaim(Payload, "iss");
                string? Sub = GetStringClaim(Payload, "sub");

                if (Iss != Information.ClientID || Sub != Information.ClientID)

                {
                    ErrorDescription = "Client assertion issuer/subject mismatch.";

                    return false;

                }

                string TokenEndpoint = AudienceBaseURL.TrimEnd('/') + "/oauth/token";
                bool AudienceOk = false;

                if (Payload.TryGetProperty("aud", out JsonElement AudElement))

                {
                    if (AudElement.ValueKind == JsonValueKind.String)

                    {
                        string? Aud = AudElement.GetString();

                        AudienceOk =
                            Aud == AudienceBaseURL || Aud == TokenEndpoint;

                    }
                    else if (AudElement.ValueKind == JsonValueKind.Array)

                    {
                        AudienceOk = AudElement.EnumerateArray().Any(Entry =>
                            Entry.ValueKind == JsonValueKind.String
                            && (
                                Entry.GetString() == AudienceBaseURL
                                || Entry.GetString() == TokenEndpoint
                            )
                        );

                    }

                }

                if (!AudienceOk)

                {
                    ErrorDescription = "Client assertion audience mismatch.";

                    return false;

                }

                long Now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

                if (
                    !Payload.TryGetProperty("exp", out JsonElement ExpElement)
                    || !ExpElement.TryGetInt64(out long Exp)
                    || Exp <= Now - 60
                )

                {
                    ErrorDescription = "Client assertion expired.";

                    return false;

                }

                long IssuedAtSeconds = 0;
                bool HasUsableIssuedAt =
                    Payload.TryGetProperty("iat", out JsonElement IssuedAtElement)
                    && IssuedAtElement.TryGetInt64(out IssuedAtSeconds)
                    && IssuedAtSeconds > 0;

                if (HasUsableIssuedAt && IssuedAtSeconds > Now + 60)

                {
                    ErrorDescription = "Client assertion issued in the future.";

                    return false;

                }

                if (
                    HasUsableIssuedAt
                        ? Exp <= IssuedAtSeconds || Exp - IssuedAtSeconds > 600
                        : Exp > Now + 600
                )

                {
                    ErrorDescription = "Client assertion lifetime is too long.";

                    return false;

                }

                if (
                    Payload.TryGetProperty("nbf", out JsonElement NbfElement)
                    && NbfElement.TryGetInt64(out long Nbf)
                    && Nbf > Now + 60
                )

                {
                    ErrorDescription = "Client assertion is not yet valid.";

                    return false;

                }

                string? Jti = GetStringClaim(Payload, "jti");

                if (string.IsNullOrEmpty(Jti))

                {
                    ErrorDescription = "Client assertion is missing a jti claim.";

                    return false;

                }

                foreach (KeyValuePair<string, DateTime> Seen in SeenClientAssertionIDs)

                {

                    if (Seen.Value < DateTime.UtcNow)

                    {

                        _ = SeenClientAssertionIDs.TryRemove(Seen.Key, out _);

                    }

                }

                if (
                    !SeenClientAssertionIDs.TryAdd(
                        Information.ClientID + "\n" + Jti,
                        DateTimeOffset.FromUnixTimeSeconds(Exp).UtcDateTime
                    )
                )

                {
                    ErrorDescription = "Client assertion replay detected.";

                    return false;

                }

                return true;

            }
            catch (Exception)

            {
                ErrorDescription = "Client assertion is malformed.";

                return false;

            }

        }

        private static string? GetStringClaim(JsonElement Element, string Name)

        {
            return Element.TryGetProperty(Name, out JsonElement Value)
                && Value.ValueKind == JsonValueKind.String
                ? Value.GetString()
                : null;

        }

        private static byte[] Base64URLDecode(string Value)

        {
            string Base64 = Value.Replace('-', '+').Replace('_', '/');

            switch (Base64.Length % 4)

            {
                case 2:
                    Base64 += "==";

                    break;

                case 3:
                    Base64 += "=";

                    break;

                default:
                    break;

            }

            return Convert.FromBase64String(Base64);

        }

        private static string? ResolveCIMDJwksJSON(Metadata Information)

        {
            if (!string.IsNullOrEmpty(Information.JwksJSON))

            {
                return Information.JwksJSON;

            }

            if (string.IsNullOrEmpty(Information.JwksURI))

            {
                return null;

            }

            if (
                CIMDClientCacheJwks.TryGetValue(
                    Information.JwksURI,
                    out (DateTime ExpiresUTC, string JwksJSON) Entry
                )
                && Entry.ExpiresUTC > DateTime.UtcNow
            )

            {
                return Entry.JwksJSON;

            }

            try

            {
                using HttpRequestMessage Request = new(HttpMethod.Get, Information.JwksURI);

                Request.Headers.Accept.ParseAdd("application/json");

                using HttpResponseMessage Response = CIMDHttpClient.Send(
                    Request,
                    HttpCompletionOption.ResponseHeadersRead
                );
                if (!Response.IsSuccessStatusCode)

                {
                    return null;

                }

                byte[]? Payload = ReadBoundedContent(Response.Content, 65536);

                if (Payload == null)

                {
                    return null;

                }

                string Json = Encoding.UTF8.GetString(Payload);

                CIMDClientCacheJwks[Information.JwksURI] = (
                    DateTime.UtcNow.AddMinutes(10L),
                    Json
                );

                if (CIMDClientCacheJwks.Count > 512)

                {
                    foreach (
                        KeyValuePair<string, (DateTime ExpiresUTC, string JwksJSON)> Stale in CIMDClientCacheJwks
                    )

                    {
                        if (Stale.Value.ExpiresUTC <= DateTime.UtcNow)

                        {
                            _ = CIMDClientCacheJwks.TryRemove(Stale.Key, out _);

                        }

                    }

                }

                return Json;

            }
            catch (Exception)

            {
                return null;

            }

        }

        private static RSA? FindRSAKey(string JwksJSON, string? Kid)

        {
            try

            {
                using JsonDocument Document = JsonDocument.Parse(JwksJSON);
                if (
                    !Document.RootElement.TryGetProperty(
                        "keys",
                        out JsonElement Keys
                    )
                    || Keys.ValueKind != JsonValueKind.Array
                )

                {
                    return null;

                }

                List<JsonElement> RSAKeys = [];

                foreach (JsonElement Key in Keys.EnumerateArray())

                {
                    if (
                        Key.ValueKind == JsonValueKind.Object
                        && GetStringClaim(Key, "kty") == "RSA"
                        && GetStringClaim(Key, "n") != null
                        && GetStringClaim(Key, "e") != null
                    )

                    {
                        RSAKeys.Add(Key.Clone());
                    }

                }

                JsonElement? Selected = null;

                if (Kid != null)

                {
                    foreach (JsonElement Key in RSAKeys)

                    {
                        if (GetStringClaim(Key, "kid") == Kid)

                        {
                            Selected = Key;

                            break;

                        }

                    }

                    if (Selected == null)

                    {
                        return null;

                    }

                }
                else if (RSAKeys.Count == 1)

                {
                    Selected = RSAKeys[0];

                }

                if (Selected == null)

                {
                    return null;

                }

                byte[] ExponentBytes = Base64URLDecode(GetStringClaim(Selected.Value, "e")!);

                if (
                    ExponentBytes.Length == 0
                    || ExponentBytes.Length > 4
                    || (ExponentBytes[^1] & 1) == 0
                )
                {

                    return null;

                }

                long ExponentValue = 0;

                foreach (byte ExponentByte in ExponentBytes)

                {

                    ExponentValue = (ExponentValue << 8) | ExponentByte;

                }

                if (ExponentValue < 3)

                {

                    return null;

                }

                RSA RSA = RSA.Create();

                RSA.ImportParameters(
                    new RSAParameters
                    {
                        Modulus = Base64URLDecode(GetStringClaim(Selected.Value, "n")!),
                        Exponent = ExponentBytes,
                    }

                );

                if (RSA.KeySize < 2048)

                {
                    RSA.Dispose();

                    return null;

                }

                return RSA;

            }
            catch (Exception)

            {
                return null;

            }

        }

    }

}
