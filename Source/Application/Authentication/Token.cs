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
                        IFormCollection Form = await Context.Request.ReadFormAsync();
                        foreach (KeyValuePair<string, Microsoft.Extensions.Primitives.StringValues> Pair in Form)
                        {
                            Values[Pair.Key] = Pair.Value.ToString();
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
                    string? FormClientId = Field("client_id");
                    string? FormClientSecret = Field("client_secret");
                    string? BasicClientId = null;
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
                                BasicClientId = Decoded[..Colon];
                                BasicClientSecret = Decoded[(Colon + 1)..];
                            }
                        }
                        catch (Exception Ex)
                            when (Ex is FormatException or ArgumentException)
                        { }
                    }
                    string? PresentedClientId = BasicClientId ?? FormClientId;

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
                                string.IsNullOrEmpty(PresentedClientId)
                                || PresentedClientId != Pending.ClientId
                            )
                            {
                                return InvalidClient(
                                    "Client does not match the authorization code."
                                );
                            }
                            string RedirectUri = Field("redirect_uri");
                            if (
                                string.IsNullOrEmpty(RedirectUri)
                                || RedirectUri != Pending.RedirectUri
                            )
                            {
                                return InvalidGrant(
                                    "Redirect URI does not match the authorization request."
                                );
                            }
                            string[]? CodeGrants = Service.ResolveRegisteredGrants(
                                Pending.ClientId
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
                                string ComputedChallenge = Convert
                                    .ToBase64String(
                                        SHA256.HashData(Encoding.ASCII.GetBytes(Verifier))
                                    )
                                    .TrimEnd('=')
                                    .Replace('+', '-')
                                    .Replace('/', '_');
                                if (
                                    Verifier.Length == 0
                                    || !CryptographicOperations.FixedTimeEquals(
                                        Encoding.ASCII.GetBytes(ComputedChallenge),
                                        Encoding.ASCII.GetBytes(Pending.CodeChallenge)
                                    )
                                )
                                {
                                    return InvalidGrant("PKCE verification failed.");
                                }
                            }
                            if (
                                !Service.AuthenticateClient(
                                    Pending.ClientId,
                                    BasicClientId,
                                    BasicClientSecret,
                                    FormClientId,
                                    FormClientSecret,
                                    out string CodeAuthDescription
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
                                    Pending.ClientId,
                                    GrantedScope,
                                    out string IssuedAccess,
                                    out string IssuedRefresh
                                )
                            )
                            {
                                return ServerError();
                            }
                            _ = Service.Codes.TryRemove(Code, out _);
                            string? IdToken = ScopeIncludesOpenId(GrantedScope)
                                ? CreateIdToken(
                                    Pending.ClientId,
                                    GetPublicBaseUrl(Context),
                                    string.IsNullOrWhiteSpace(Pending.Nonce) ? null : Pending.Nonce
                                )
                                : null;
                            return Results.Json(
                                TokenResponse(IssuedAccess, IssuedRefresh, IdToken, GrantedScope)
                            );
                        }
                    }
                    if (GrantType == "refresh_token")
                    {
                        lock (Service.TokenIssuanceLock)
                        {
                            SettingsLoadResult Loaded =
                                SettingsLoader.LoadExistingDetailed();
                            string? ExpectedClientId = Loaded.IsUsable
                                ? Loaded.Settings!.Auth.ClientId
                                : null;
                            // Dynamic registry: a previously approved
                            // client that is no longer the latest mirror
                            // still refreshes against its own record.
                            if (
                                Loaded.IsUsable
                                && !string.IsNullOrEmpty(PresentedClientId)
                                && PresentedClientId != ExpectedClientId
                                && Loaded.Settings!.Auth.Clients != null
                            )
                            {
                                ClientRecord? RecordTarget = Loaded.Settings.Auth.Clients.FirstOrDefault(
                                    Entry =>
                                        string.Equals(
                                            Entry.ClientId,
                                            PresentedClientId,
                                            StringComparison.Ordinal
                                        )
                                );
                                if (RecordTarget != null)
                                {
                                    if (
                                        !Service.AuthenticateClient(
                                            RecordTarget.ClientId!,
                                            BasicClientId,
                                            BasicClientSecret,
                                            FormClientId,
                                            FormClientSecret,
                                            out string RecordAuthDescription
                                        )
                                    )
                                    {
                                        return InvalidClient(RecordAuthDescription);
                                    }
                                    string[]? RecordGrants = Service.ResolveRegisteredGrants(
                                        RecordTarget.ClientId!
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
                                    if (
                                        !Service.IssueTokens(
                                            RecordTarget.ClientId!,
                                            RecordScope,
                                            out string RecordAccess,
                                            out string RecordRefresh
                                        )
                                    )
                                    {
                                        return ServerError();
                                    }
                                    string? RecordIdToken = ScopeIncludesOpenId(RecordScope)
                                        ? CreateIdToken(
                                            RecordTarget.ClientId!,
                                            GetPublicBaseUrl(Context),
                                            null
                                        )
                                        : null;
                                    return Results.Json(
                                        TokenResponse(
                                            RecordAccess,
                                            RecordRefresh,
                                            RecordIdToken,
                                            RecordScope
                                        )
                                    );
                                }
                            }
                            if (string.IsNullOrEmpty(ExpectedClientId))
                            {
                                return InvalidGrant(
                                    "Refresh token is invalid, expired, or superseded."
                                );
                            }
                            if (
                                string.IsNullOrEmpty(PresentedClientId)
                                || PresentedClientId != ExpectedClientId
                            )
                            {
                                return InvalidClient("Client authentication failed.");
                            }
                            if (
                                !Service.AuthenticateClient(
                                    ExpectedClientId,
                                    BasicClientId,
                                    BasicClientSecret,
                                    FormClientId,
                                    FormClientSecret,
                                    out string RefreshAuthDescription
                                )
                            )
                            {
                                return InvalidClient(RefreshAuthDescription);
                            }
                            string[]? RefreshGrants = Service.ResolveRegisteredGrants(
                                ExpectedClientId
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
                            if (
                                !Service.IssueTokens(
                                    ExpectedClientId,
                                    GrantedScope,
                                    out string IssuedAccess,
                                    out string IssuedRefresh
                                )
                            )
                            {
                                return ServerError();
                            }
                            string? IdToken = ScopeIncludesOpenId(GrantedScope)
                                ? CreateIdToken(
                                    ExpectedClientId,
                                    GetPublicBaseUrl(Context),
                                    null
                                )
                                : null;
                            return Results.Json(
                                TokenResponse(IssuedAccess, IssuedRefresh, IdToken, GrantedScope)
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
            string? IdToken,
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
            if (IdToken != null)
            {
                Response["id_token"] = IdToken;
            }
            return Response;
        }
    }
}
