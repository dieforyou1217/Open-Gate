using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using OpenGate.Server.Configuration;

namespace OpenGate.Authentication
{
    internal sealed partial class Service
    {
        // RFC 7636 §4.1: code verifiers are 43–128 characters from the
        // unreserved set (ALPHA / DIGIT / "-" / "." / "_" / "~"). §4.2:
        // an S256 challenge is the unpadded base64url encoding of a
        // 32-byte SHA-256 digest — exactly 43 characters from the
        // base64url alphabet. Values outside these shapes can never be
        // produced by a compliant client, so they are refused before
        // any hashing or comparison.

        private static bool IsValidCodeVerifier(string Verifier)
        {
            return Verifier.Length is >= 43 and <= 128
                && Verifier.All(Character =>
                    char.IsAsciiLetterOrDigit(Character)
                    || Character is '-' or '.' or '_' or '~'
                );
        }

        private static bool IsValidS256CodeChallenge(string Challenge)
        {
            return Challenge.Length == 43
                && Challenge.All(Character =>
                    char.IsAsciiLetterOrDigit(Character) || Character is '-' or '_'
                );
        }

        private static void MapTokenEndpoints(WebApplication App, Service Service)
        {
            App.MapPost(
                "/oauth/token",
                async (HttpContext Context) =>
                {
                    // Accept both form-encoded (spec) and JSON token
                    // requests; some MCP clients post JSON.

                    Dictionary<string, string> Values = new(StringComparer.Ordinal);
                    if (Context.Request.HasFormContentType)
                    {
                        try
                        {
                            IFormCollection Form = await Context.Request.ReadFormAsync();
                            foreach (KeyValuePair<string, Microsoft.Extensions.Primitives.StringValues> Pair in Form)
                            {
                                Values[Pair.Key] = Pair.Value.ToString();
                            }
                        }
                        catch (BadHttpRequestException)
                        {
                            // Malformed form body: fall through with no
                            // values so the request fails as a clean
                            // unsupported_grant_type JSON error below.
                        }
                    }
                    else if (
                        Context
                            .Request.ContentType?.Contains(
                                "json",
                                StringComparison.OrdinalIgnoreCase
                            ) == true
                    )
                    {
                        try
                        {
                            using JsonDocument Body = await JsonDocument.ParseAsync(
                                Context.Request.Body
                            );
                            if (Body.RootElement.ValueKind == JsonValueKind.Object)
                            {
                                foreach (
                                    JsonProperty Property in Body.RootElement.EnumerateObject()
                                )
                                {
                                    Values[Property.Name] =
                                        Property.Value.ValueKind == JsonValueKind.String
                                            ? Property.Value.GetString() ?? string.Empty
                                            : Property.Value.ToString();
                                }
                            }
                        }
                        catch (Exception Ex) when (Ex is JsonException or IOException)
                        { }
                    }
                    string Field(string Name) =>
                        Values.TryGetValue(Name, out string? Found) ? Found : string.Empty;
                    string GrantType = Field("grant_type");
                    string? FormClientID = Field("client_id");
                    string? FormClientSecret = Field("client_secret");
                    string? BasicClientID = null;
                    string? BasicClientSecret = null;
                    string? Authorization = Context.Request.Headers.Authorization.ToString();
                    if (
                        !string.IsNullOrEmpty(Authorization)
                        && Authorization.StartsWith(
                            "Basic ",
                            StringComparison.OrdinalIgnoreCase
                        )
                    )
                    {
                        try
                        {
                            string Decoded = Encoding.UTF8.GetString(
                                Convert.FromBase64String(Authorization["Basic ".Length..].Trim())
                            );
                            int Colon = Decoded.IndexOf(':');
                            if (Colon >= 0)
                            {
                                BasicClientID = Decoded[..Colon];
                                BasicClientSecret = Decoded[(Colon + 1)..];
                            }
                        }
                        catch (Exception Ex)
                            when (Ex is FormatException or ArgumentException)
                        { }
                    }
                    string? PresentedClientID = BasicClientID ?? FormClientID;

                    static IResult InvalidClient(string Description) =>
                        Results.Json(
                            new Dictionary<string, object?>
                            {
                                ["error"] = "invalid_client",
                                ["error_description"] = Description,
                            },
                            statusCode: 401
                        );

                    static IResult InvalidGrant(string Description) =>
                        Results.BadRequest(
                            new Dictionary<string, object?>
                            {
                                ["error"] = "invalid_grant",
                                ["error_description"] = Description,
                            }
                        );

                    static IResult ServerError() =>
                        Results.Json(
                            new Dictionary<string, object?>
                            {
                                ["error"] = "server_error",
                                ["error_description"] = "Token could not be persisted.",
                            },
                            statusCode: 500
                        );

                    if (GrantType == "authorization_code")
                    {
                        string Code = Field("code");
                        lock (Service.TokenIssuanceLock)
                        {
                            // Peek first: validate everything against the
                            // pending code, and consume it atomically only
                            // after every check has passed, so a failed
                            // redemption attempt cannot destroy a valid
                            // code (and concurrent attempts cannot both
                            // succeed).

                            if (
                                string.IsNullOrEmpty(Code)
                                || !Service.Codes.TryGetValue(Code, out PendingCode? Pending)
                            )
                            {
                                return InvalidGrant(
                                    "Authorization code is expired, already used, or unknown."
                                );
                            }
                            if (Pending.ExpiresAt <= DateTime.UtcNow)
                            {
                                _ = Service.Codes.TryRemove(Code, out _);
                                return InvalidGrant(
                                    "Authorization code is expired, already used, or unknown."
                                );
                            }
                            if (
                                string.IsNullOrEmpty(PresentedClientID)
                                || PresentedClientID != Pending.ClientID
                            )
                            {
                                return InvalidClient(
                                    "Client does not match the authorization code."
                                );
                            }
                            string RedirectURI = Field("redirect_uri");
                            if (
                                string.IsNullOrEmpty(RedirectURI)
                                || RedirectURI != Pending.RedirectURI
                            )
                            {
                                return InvalidGrant(
                                    "Redirect URI does not match the authorization request."
                                );
                            }
                            string[]? CodeGrants = Service.ResolveRegisteredGrants(
                                Pending.ClientID
                            );
                            if (
                                CodeGrants == null
                                || !CodeGrants.Contains("authorization_code")
                            )
                            {
                                return InvalidGrant(
                                    "Grant not registered for this client."
                                );
                            }
                            if (Pending.CodeChallenge != null)
                            {
                                string Verifier = Field("code_verifier");
                                if (!IsValidCodeVerifier(Verifier))
                                {
                                    Service.RecordCodeVerificationFailure(Code);
                                    return InvalidGrant("PKCE verification failed.");
                                }
                                string ComputedChallenge = Convert
                                    .ToBase64String(
                                        SHA256.HashData(Encoding.ASCII.GetBytes(Verifier))
                                    )
                                    .TrimEnd('=')
                                    .Replace('+', '-')
                                    .Replace('/', '_');
                                if (
                                    !CryptographicOperations.FixedTimeEquals(
                                        Encoding.ASCII.GetBytes(ComputedChallenge),
                                        Encoding.ASCII.GetBytes(Pending.CodeChallenge)
                                    )
                                )
                                {
                                    Service.RecordCodeVerificationFailure(Code);
                                    return InvalidGrant("PKCE verification failed.");
                                }
                            }
                            if (
                                !Service.AuthenticateClient(
                                    Pending.ClientID,
                                    BasicClientID,
                                    BasicClientSecret,
                                    FormClientID,
                                    FormClientSecret,
                                    out string CodeAuthDescription,
                                    ClientAssertion: Field("client_assertion"),
                                    ClientAssertionType: Field("client_assertion_type"),
                                    AssertionAudience: GetPublicBaseURL(Context)
                                )
                            )
                            {
                                return InvalidClient(CodeAuthDescription);
                            }
                            // Consume the code only after durable token
                            // issuance has committed: a persistence failure
                            // returns 500 and leaves the code redeemable.

                            string GrantedScope =
                                string.IsNullOrWhiteSpace(Pending.Scope)
                                    ? ReadScope
                                    : Pending.Scope.Trim();
                            if (
                                !Service.IssueTokens(
                                    Pending.ClientID,
                                    GrantedScope,
                                    out string IssuedAccess,
                                    out string IssuedRefresh
                                )
                            )
                            {
                                return ServerError();
                            }
                            Service.ClearCodeVerificationFailures(Code);
                            _ = Service.Codes.TryRemove(Code, out _);
                            string? IDToken = ScopeIncludesOpenID(GrantedScope)
                                ? CreateIDToken(
                                    Pending.ClientID,
                                    GetPublicBaseURL(Context),
                                    string.IsNullOrWhiteSpace(Pending.Nonce) ? null : Pending.Nonce
                                )
                                : null;
                            return Results.Json(
                                TokenResponse(IssuedAccess, IssuedRefresh, IDToken, GrantedScope)
                            );
                        }
                    }
                    if (GrantType == "refresh_token")
                    {
                        lock (Service.TokenIssuanceLock)
                        {
                            SettingsLoadResult Loaded =
                                SettingsLoader.LoadExistingDetailed();
                            string? ExpectedClientID = Loaded.IsUsable
                                ? Loaded.Settings!.Auth.ClientID
                                : null;
                            // Dynamic registry: a previously approved
                            // client that is no longer the latest mirror
                            // still refreshes against its own record.

                            if (
                                Loaded.IsUsable
                                && !string.IsNullOrEmpty(PresentedClientID)
                                && PresentedClientID != ExpectedClientID
                                && Loaded.Settings!.Auth.Clients != null
                            )
                            {
                                ClientRecord? RecordTarget = Loaded.Settings.Auth.Clients.FirstOrDefault(
                                    Entry =>
                                        string.Equals(
                                            Entry.ClientID,
                                            PresentedClientID,
                                            StringComparison.Ordinal
                                        )
                                );
                                if (RecordTarget != null)
                                {
                                    if (
                                        !Service.AuthenticateClient(
                                            RecordTarget.ClientID!,
                                            BasicClientID,
                                            BasicClientSecret,
                                            FormClientID,
                                            FormClientSecret,
                                            out string RecordAuthDescription,
                                            ClientAssertion: Field("client_assertion"),
                                            ClientAssertionType: Field(
                                                "client_assertion_type"
                                            ),
                                            AssertionAudience: GetPublicBaseURL(Context)
                                        )
                                    )
                                    {
                                        return InvalidClient(RecordAuthDescription);
                                    }
                                    string[]? RecordGrants = Service.ResolveRegisteredGrants(
                                        RecordTarget.ClientID!
                                    );
                                    if (
                                        RecordGrants == null
                                        || !RecordGrants.Contains("refresh_token")
                                    )
                                    {
                                        return InvalidGrant(
                                            "Grant not registered for this client."
                                        );
                                    }
                                    long RecordNow = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                                    bool RecordExpired =
                                        RecordTarget.AccessTokenIssuedAtUnixSeconds.HasValue
                                        && RecordNow
                                            > RecordTarget.AccessTokenIssuedAtUnixSeconds.Value
                                                + TokenLifetimeSeconds;
                                    if (
                                        RecordExpired
                                        || !RecordRefreshTokenValid(
                                            Field("refresh_token"),
                                            RecordTarget,
                                            RecordNow
                                        )
                                    )
                                    {
                                        return InvalidGrant(
                                            "Refresh token is invalid, expired, or superseded."
                                        );
                                    }
                                    string RecordScope =
                                        string.IsNullOrWhiteSpace(RecordTarget.GrantedScope)
                                            ? ReadScope
                                            : RecordTarget.GrantedScope.Trim();
                                    bool RecordReusedPrevious =
                                        !TokenMatchesHash(
                                            Field("refresh_token"),
                                            RecordTarget.RefreshTokenHash
                                        )
                                        && TokenMatchesHash(
                                            Field("refresh_token"),
                                            RecordTarget.PreviousRefreshTokenHash
                                        );
                                    if (
                                        !Service.IssueTokens(
                                            RecordTarget.ClientID!,
                                            RecordScope,
                                            out string RecordAccess,
                                            out string RecordRefresh,
                                            PresentedPreviousToken: RecordReusedPrevious
                                        )
                                    )
                                    {
                                        return ServerError();
                                    }
                                    string? RecordIDToken = ScopeIncludesOpenID(RecordScope)
                                        ? CreateIDToken(
                                            RecordTarget.ClientID!,
                                            GetPublicBaseURL(Context),
                                            null
                                        )
                                        : null;
                                    return Results.Json(
                                        TokenResponse(
                                            RecordAccess,
                                            RecordRefresh,
                                            RecordIDToken,
                                            RecordScope
                                        )
                                    );
                                }
                            }
                            if (string.IsNullOrEmpty(ExpectedClientID))
                            {
                                return InvalidGrant(
                                    "Refresh token is invalid, expired, or superseded."
                                );
                            }
                            if (
                                string.IsNullOrEmpty(PresentedClientID)
                                || PresentedClientID != ExpectedClientID
                            )
                            {
                                return InvalidClient("Client authentication failed.");
                            }
                            if (
                                !Service.AuthenticateClient(
                                    ExpectedClientID,
                                    BasicClientID,
                                    BasicClientSecret,
                                    FormClientID,
                                    FormClientSecret,
                                    out string RefreshAuthDescription,
                                    ClientAssertion: Field("client_assertion"),
                                    ClientAssertionType: Field("client_assertion_type"),
                                    AssertionAudience: GetPublicBaseURL(Context)
                                )
                            )
                            {
                                return InvalidClient(RefreshAuthDescription);
                            }
                            string[]? RefreshGrants = Service.ResolveRegisteredGrants(
                                ExpectedClientID
                            );
                            if (
                                RefreshGrants == null
                                || !RefreshGrants.Contains("refresh_token")
                            )
                            {
                                return InvalidGrant(
                                    "Grant not registered for this client."
                                );
                            }
                            // Refresh lifetime is anchored to the pair's
                            // issuance time with the same lifetime; a
                            // missing timestamp (legacy pair) is allowed
                            // exactly once and migrates on rotation.

                            bool RefreshExpired =
                                Loaded.Settings!.Auth.AccessTokenIssuedAtUnixSeconds.HasValue
                                && DateTimeOffset.UtcNow.ToUnixTimeSeconds()
                                    > Loaded.Settings.Auth.AccessTokenIssuedAtUnixSeconds.Value
                                        + TokenLifetimeSeconds;
                            if (RefreshExpired)
                            {
                                return InvalidGrant(
                                    "Refresh token is invalid, expired, or superseded."
                                );
                            }
                            if (
                                !Loaded.IsUsable
                                || !ValidateRefreshToken(
                                    Field("refresh_token"),
                                    Loaded.Settings!.Auth
                                )
                            )
                            {
                                return InvalidGrant(
                                    "Refresh token is invalid, expired, or superseded."
                                );
                            }
                            string GrantedScope =
                                string.IsNullOrWhiteSpace(Loaded.Settings!.Auth.GrantedScope)
                                    ? ReadScope
                                    : Loaded.Settings.Auth.GrantedScope.Trim();
                            bool MirrorReusedPrevious =
                                !TokenMatchesHash(
                                    Field("refresh_token"),
                                    Loaded.Settings!.Auth.RefreshTokenHash
                                )
                                && TokenMatchesHash(
                                    Field("refresh_token"),
                                    Loaded.Settings.Auth.PreviousRefreshTokenHash
                                );
                            if (
                                !Service.IssueTokens(
                                    ExpectedClientID,
                                    GrantedScope,
                                    out string IssuedAccess,
                                    out string IssuedRefresh,
                                    PresentedPreviousToken: MirrorReusedPrevious
                                )
                            )
                            {
                                return ServerError();
                            }
                            string? IDToken = ScopeIncludesOpenID(GrantedScope)
                                ? CreateIDToken(
                                    ExpectedClientID,
                                    GetPublicBaseURL(Context),
                                    null
                                )
                                : null;
                            return Results.Json(
                                TokenResponse(IssuedAccess, IssuedRefresh, IDToken, GrantedScope)
                            );
                        }
                    }
                    return Results.BadRequest(
                        new Dictionary<string, object?>
                        {
                            ["error"] = "unsupported_grant_type",
                            ["error_description"] =
                                "Supported grant types: authorization_code, refresh_token.",
                        }
                    );
                }
            );
        }

        private static Dictionary<string, object?> TokenResponse(
            string AccessToken,
            string RefreshToken,
            string? IDToken,
            string Scope
        )
        {
            Dictionary<string, object?> Response = new()
            {
                ["access_token"] = AccessToken,
                ["token_type"] = "Bearer",
                ["expires_in"] = TokenLifetimeSeconds,
                ["refresh_token"] = RefreshToken,
                ["scope"] = Scope,
            };
            if (IDToken != null)
            {
                Response["id_token"] = IDToken;
            }
            return Response;
        }
    }
}
