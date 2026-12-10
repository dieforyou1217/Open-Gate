using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace OpenGate.Authentication
{
    internal sealed partial class Service
    {
        private static string GetPublicBaseUrl(HttpContext Context)
        {
            string Host = Context.Request.Host.Value ?? string.Empty;
            string HostName = Context.Request.Host.Host;
            string Scheme = HostName.EndsWith(".ts.net", StringComparison.OrdinalIgnoreCase)
                ? "https"
                : Context.Request.Scheme;
            return Scheme + "://" + Host;
        }

        private static Dictionary<string, object?> ProtectedResourceMetadata(HttpContext Context)
        {
            return new Dictionary<string, object?>
            {
                ["resource"] = GetPublicBaseUrl(Context) + McpPath,
                ["authorization_servers"] = new[] { GetPublicBaseUrl(Context) },
                ["scopes_supported"] = new[] { ReadScope },
                ["bearer_methods_supported"] = new[] { "header" },
            };
        }

        private static Dictionary<string, object?> AuthorizationServerMetadata(HttpContext Context)
        {
            string BaseUrl = GetPublicBaseUrl(Context);
            return new Dictionary<string, object?>
            {
                ["issuer"] = BaseUrl,
                ["authorization_endpoint"] = BaseUrl + "/oauth/authorize",
                ["token_endpoint"] = BaseUrl + "/oauth/token",
                ["registration_endpoint"] = BaseUrl + "/oauth/register",
                ["response_types_supported"] = new[] { "code" },
                ["grant_types_supported"] = new[]
                {
                    "authorization_code",
                    "refresh_token",
                },
                ["scopes_supported"] = new[] { ReadScope, OpenIDScope },
                ["code_challenge_methods_supported"] = new[] { "S256" },
                ["token_endpoint_auth_methods_supported"] = new[]
                {
                    "none",
                    "client_secret_basic",
                    "client_secret_post",
                },
            };
        }

        private static Dictionary<string, object?> OpenIDConfigurationMetadata(HttpContext Context)
        {
            string BaseUrl = GetPublicBaseUrl(Context);
            List<string> ClaimsSupported = ["sub"];
            if (ResolveOwnerEmail() != null)
            {
                ClaimsSupported.Add("email");
                ClaimsSupported.Add("email_verified");
            }
            return new Dictionary<string, object?>
            {
                ["issuer"] = BaseUrl,
                ["authorization_endpoint"] = BaseUrl + "/oauth/authorize",
                ["token_endpoint"] = BaseUrl + "/oauth/token",
                ["registration_endpoint"] = BaseUrl + "/oauth/register",
                ["userinfo_endpoint"] = BaseUrl + "/oauth/userinfo",
                ["jwks_uri"] = BaseUrl + "/.well-known/jwks.json",
                ["response_types_supported"] = new[] { "code" },
                ["grant_types_supported"] = new[]
                {
                    "authorization_code",
                    "refresh_token",
                },
                ["scopes_supported"] = new[] { OpenIDScope, ReadScope },
                ["subject_types_supported"] = new[] { "public" },
                ["id_token_signing_alg_values_supported"] = new[] { "RS256" },
                ["claims_supported"] = ClaimsSupported,
                ["code_challenge_methods_supported"] = new[] { "S256" },
                ["token_endpoint_auth_methods_supported"] = new[]
                {
                    "none",
                    "client_secret_basic",
                    "client_secret_post",
                },
            };
        }

        private static Dictionary<string, object?> JwksDocument()
        {
            (string Kid, byte[] Modulus, byte[] Exponent)? PublicKey = GetSigningPublicKey();
            if (PublicKey == null)
            {
                return new Dictionary<string, object?> { ["keys"] = Array.Empty<object>() };
            }
            return new Dictionary<string, object?>
            {
                ["keys"] = new[]
                {
                    new Dictionary<string, object?>
                    {
                        ["kty"] = "RSA",
                        ["use"] = "sig",
                        ["alg"] = "RS256",
                        ["kid"] = PublicKey.Value.Kid,
                        ["n"] = Base64UrlEncode(PublicKey.Value.Modulus),
                        ["e"] = Base64UrlEncode(PublicKey.Value.Exponent),
                    },
                },
            };
        }

        private static void MapDiscoveryEndpoints(WebApplication App, Service Service)
        {
            App.MapGet(
                "/.well-known/oauth-protected-resource",
                (HttpContext Context) => Results.Json(ProtectedResourceMetadata(Context))
            );
            App.MapGet(
                "/.well-known/oauth-protected-resource/mcp",
                (HttpContext Context) => Results.Json(ProtectedResourceMetadata(Context))
            );
            App.MapGet(
                "/.well-known/oauth-authorization-server",
                (HttpContext Context) => Results.Json(AuthorizationServerMetadata(Context))
            );
            // OpenID Connect discovery: when a client such as ChatGPT
            // enables OIDC it follows this document to the userinfo and
            // JWKS endpoints and expects signed id_tokens (RS256) from
            // the token endpoint when the openid scope is granted.
            App.MapGet(
                "/.well-known/openid-configuration",
                (HttpContext Context) => Results.Json(OpenIDConfigurationMetadata(Context))
            );
            App.MapGet(
                "/.well-known/jwks.json",
                () => Results.Json(JwksDocument())
            );
            App.MapMethods(
                "/oauth/userinfo",
                new[] { "GET", "POST" },
                (HttpContext Context) =>
                {
                    string? Authorization = Context.Request.Headers.Authorization.ToString();
                    string? Token =
                        !string.IsNullOrEmpty(Authorization)
                        && Authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
                            ? Authorization["Bearer ".Length..].Trim()
                            : null;
                    if (string.IsNullOrEmpty(Token) || !Service.ValidateAccessToken(Token))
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
