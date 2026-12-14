using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

using OpenGate.Server.Configuration;

namespace OpenGate.Authentication

{
    internal sealed partial class Service

    {
        internal static bool HasForwardingHeaders(HttpContext Context)

        {
            return Context.Request.Headers.Keys.Any(HeaderName =>
                HeaderName.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase)
            )
                || Context.Request.Headers.ContainsKey("X-Forwarded-For")
                || Context.Request.Headers.ContainsKey("X-Forwarded-Host")
                || Context.Request.Headers.ContainsKey("X-Forwarded-Proto")
                || Context.Request.Headers.ContainsKey("Forwarded")
                || Context.Request.Headers.ContainsKey("Tailscale-Headers-Info")
                || Context.Request.Headers.ContainsKey("Tailscale-Funnel-Request");

        }

        internal static bool IsTrustedLoopbackRequest(HttpContext Context, string HostName)

        {
            return (
                    string.Equals(HostName, "localhost", StringComparison.OrdinalIgnoreCase)
                    || HostName is "127.0.0.1" or "::1"
                )
                && Context.Connection.RemoteIpAddress is { } RemoteAddress
                && System.Net.IPAddress.IsLoopback(RemoteAddress)
                && !HasForwardingHeaders(Context);

        }

        private static string GetPublicBaseURL(HttpContext Context)

        {
            string Host = Context.Request.Host.Value ?? string.Empty;
            string HostName = Context.Request.Host.Host.Trim('[', ']');

            if (IsTrustedLoopbackRequest(Context, HostName))

            {
                return Context.Request.Scheme + "://" + Host;

            }

            string? PinnedFunnelHostName = OpenGate.Tunnel.Host.ResolvePinnedFunnelHostName();

            if (
                PinnedFunnelHostName != null
                && string.Equals(HostName, PinnedFunnelHostName, StringComparison.OrdinalIgnoreCase)
            )

            {
                return "https://" + Host;

            }

            int Port = ServerSettings.DefaultPort;
            SettingsLoadResult Loaded = SettingsLoader.LoadExistingDetailed();

            if (Loaded.Settings != null)

            {
                Port = Loaded.Settings.Port;

            }

            return "http://127.0.0.1:" + Port.ToString(System.Globalization.CultureInfo.InvariantCulture);

        }

        private static Dictionary<string, object?> ProtectedResourceMetadata(HttpContext Context)

        {
            return new Dictionary<string, object?>
            {
                ["resource"] = GetPublicBaseURL(Context) + MCPPath,
                ["authorization_servers"] = new[] { GetPublicBaseURL(Context) },
                ["scopes_supported"] = new[] { ReadScope, WriteScope },
                ["bearer_methods_supported"] = new[] { "header" },
            };

        }

        private static Dictionary<string, object?> AuthorizationServerMetadata(HttpContext Context)

        {
            string BaseURL = GetPublicBaseURL(Context);

            return new Dictionary<string, object?>
            {
                ["issuer"] = BaseURL,
                ["authorization_endpoint"] = BaseURL + "/oauth/authorize",
                ["token_endpoint"] = BaseURL + "/oauth/token",
                ["registration_endpoint"] = BaseURL + "/oauth/register",
                ["response_types_supported"] = new[] { "code" },
                ["grant_types_supported"] = new[]
                {
                    "authorization_code",
                    "refresh_token",
                },
                ["scopes_supported"] = new[] { ReadScope, WriteScope, OpenIDScope },
                ["code_challenge_methods_supported"] = new[] { "S256" },
                ["client_id_metadata_document_supported"] = true,
                ["token_endpoint_auth_methods_supported"] = new[]
                {
                    "none",
                    "client_secret_basic",
                    "client_secret_post",
                    "private_key_jwt",
                },
            };

        }

        private static Dictionary<string, object?> OpenIDConfigurationMetadata(HttpContext Context)

        {
            string BaseURL = GetPublicBaseURL(Context);
            List<string> ClaimsSupported = ["sub"];

            if (ResolveOwnerEmail() != null)

            {
                ClaimsSupported.Add("email");
                ClaimsSupported.Add("email_verified");
            }

            return new Dictionary<string, object?>
            {
                ["issuer"] = BaseURL,
                ["authorization_endpoint"] = BaseURL + "/oauth/authorize",
                ["token_endpoint"] = BaseURL + "/oauth/token",
                ["registration_endpoint"] = BaseURL + "/oauth/register",
                ["userinfo_endpoint"] = BaseURL + "/oauth/userinfo",
                ["jwks_uri"] = BaseURL + "/.well-known/jwks.json",
                ["response_types_supported"] = new[] { "code" },
                ["grant_types_supported"] = new[]
                {
                    "authorization_code",
                    "refresh_token",
                },
                ["scopes_supported"] = new[] { OpenIDScope, ReadScope, WriteScope },
                ["subject_types_supported"] = new[] { "public" },
                ["id_token_signing_alg_values_supported"] = new[] { "RS256" },
                ["client_id_metadata_document_supported"] = true,
                ["claims_supported"] = ClaimsSupported,
                ["code_challenge_methods_supported"] = new[] { "S256" },
                ["token_endpoint_auth_methods_supported"] = new[]
                {
                    "none",
                    "client_secret_basic",
                    "client_secret_post",
                    "private_key_jwt",
                },
            };

        }

        private static Dictionary<string, object?> JwksDocument()

        {
            (string Kid, byte[] Modulus, byte[] Exponent)? PublicKey = GetSigningPublicKey();

            return PublicKey == null
                ? new Dictionary<string, object?> { ["keys"] = Array.Empty<object>() }
                : new Dictionary<string, object?>
                {
                    ["keys"] = new[]
                {
                    new Dictionary<string, object?>
                    {
                        ["kty"] = "RSA",
                        ["use"] = "sig",
                        ["alg"] = "RS256",
                        ["kid"] = PublicKey.Value.Kid,
                        ["n"] = Base64URLEncode(PublicKey.Value.Modulus),
                        ["e"] = Base64URLEncode(PublicKey.Value.Exponent),
                    },
                },
                };

        }

        private static void MapDiscoveryEndpoints(WebApplication App, Service Service)

        {
            _ = App.MapGet(
                "/.well-known/oauth-protected-resource",
                (HttpContext Context) => Results.Json(ProtectedResourceMetadata(Context))
            );
            _ = App.MapGet(
                "/.well-known/oauth-protected-resource/mcp",
                (HttpContext Context) => Results.Json(ProtectedResourceMetadata(Context))
            );
            _ = App.MapGet(
                "/.well-known/oauth-authorization-server",
                (HttpContext Context) => Results.Json(AuthorizationServerMetadata(Context))
            );

            _ = App.MapGet(
                "/.well-known/openid-configuration",
                (HttpContext Context) => Results.Json(OpenIDConfigurationMetadata(Context))
            );
            _ = App.MapGet(
                "/.well-known/jwks.json",
                () => Results.Json(JwksDocument())
            );
            _ = App.MapMethods(
                "/oauth/userinfo",
                ["GET", "POST"],
                (HttpContext Context) =>
                {
                    string? Authorization = Context.Request.Headers.Authorization.ToString();
                    string? Token =
                        !string.IsNullOrEmpty(Authorization)
                        && Authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
                            ? Authorization["Bearer ".Length..].Trim()
                            : null;

                    if (
                        string.IsNullOrEmpty(Token)
                        || !Service.TryGetTokenGrantedScope(Token, out string TokenScope)
                    )

                    {
                        return Results.Json(
                            new Dictionary<string, object?>
                            {
                                ["error"] = "invalid_token",
                                ["error_description"] = "Access token is invalid or expired.",
                            },
                            statusCode: 401
                        );

                    }

                    if (!Service.ScopeIncludesOpenID(TokenScope))

                    {
                        return Results.Json(
                            new Dictionary<string, object?>
                            {
                                ["error"] = "insufficient_scope",
                                ["error_description"] =
                                    "This access token was not granted the openid scope.",
                            },
                            statusCode: 403
                        );

                    }

                    Dictionary<string, object?> Claims = new() { ["sub"] = OwnerSubject };

                    string? Email = ResolveOwnerEmail();

                    if (Email != null)

                    {
                        Claims["email"] = Email;
                        Claims["email_verified"] = true;
                    }

                    return Results.Json(Claims);

                }

            );
        }

    }

}
