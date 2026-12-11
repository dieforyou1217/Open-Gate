using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using OpenGate.Activity;
using OpenGate.Server.Configuration;

namespace OpenGate.Authentication
{
    internal sealed partial class Service
    {
        // The authorize pages are themed after the Open-Gate logo and social
        // preview: deep navy ground, slate "stream" lines converging into
        // the gold door and warm-white frame, gold accent bar and eyebrow.
        // Fully inline: no external assets, fonts, or scripts.
        // Consent-page values are client-supplied; escape them before
        // embedding in the authorization HTML.

        private static string HTMLEncodeText(string Text)
        {
            return Text.Replace("&", "&amp;", StringComparison.Ordinal)
                .Replace("<", "&lt;", StringComparison.Ordinal)
                .Replace(">", "&gt;", StringComparison.Ordinal)
                .Replace("\"", "&quot;", StringComparison.Ordinal)
                .Replace("'", "&#39;", StringComparison.Ordinal);
        }

        // Host-only form of a (possibly URL-shaped) client_id for log
        // lines: never log full client IDs, paths, or query strings.

        private static string SafeClientHostForLog(string ClientId)
        {
            return Uri.TryCreate(ClientId, UriKind.Absolute, out Uri? Parsed)
                ? Parsed.Host
                : "<non-url>";
        }

        // Rejection reason for CIMD clients whose metadata could not
        // be resolved, enriched with the most recent fetch failure
        // (host + reason) when one was just recorded.

        private static string CIMDRejectionReason()
        {
            if (
                LastCIMDFailureHost != null
                && LastCIMDFailureReason != null
                && DateTime.UtcNow - LastCIMDFailureUTC < TimeSpan.FromSeconds(30L)
            )
            {
                return (
                    $"CIMD metadata fetch failed for host '{LastCIMDFailureHost}': {LastCIMDFailureReason}"
                );
            }
            return "CIMD client redirect not registered (metadata fetch failed or redirect mismatch)";
        }

        private static string AuthorizationPage(string BodyHTML)
        {
            const string Mark =
                "<svg viewBox=\"0 0 120 64\" role=\"img\" aria-label=\"Open-Gate\">"
                + "<path d=\"M6 14 C28 14 42 24 52 29\" fill=\"none\" stroke=\"#8CA0BE\" stroke-width=\"5\" stroke-linecap=\"round\"/>"
                + "<path d=\"M6 32 H52\" fill=\"none\" stroke=\"#8CA0BE\" stroke-width=\"5\" stroke-linecap=\"round\"/>"
                + "<path d=\"M6 50 C28 50 42 40 52 35\" fill=\"none\" stroke=\"#8CA0BE\" stroke-width=\"5\" stroke-linecap=\"round\"/>"
                + "<circle cx=\"60\" cy=\"32\" r=\"6\" fill=\"#E9A93B\"/>"
                + "<circle cx=\"60\" cy=\"32\" r=\"2.5\" fill=\"#0A101D\"/>"
                + "<polygon points=\"72,16 88,10 88,54 72,48\" fill=\"#E9A93B\"/>"
                + "<path d=\"M86 20 V8 H102 V56 H86 V44\" fill=\"none\" stroke=\"#F5F2EA\" stroke-width=\"6\" stroke-linejoin=\"round\"/>"
                + "</svg>";
            const string Style =
                "<style>"
                + "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0A101D;color:#F4F6FB;font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;padding:16px;box-sizing:border-box}"
                + "main{width:100%;max-width:420px;background:#0E1728;border:1px solid #26334D;border-radius:16px;padding:36px 32px;box-shadow:0 16px 48px rgba(0,0,0,.55)}"
                + ".mark svg{height:54px;width:auto;display:block;margin-bottom:22px}"
                + ".eyebrow{color:#E9A93B;font-size:12px;font-weight:700;letter-spacing:.18em;text-transform:uppercase;margin:0 0 10px}"
                + ".eyebrow::before{content:'';display:block;width:36px;height:3px;border-radius:2px;background:#E9A93B;margin-bottom:12px}"
                + "h1{font-size:24px;margin:0 0 8px}"
                + "p{color:#A9BAD4;line-height:1.55;margin:0 0 22px;text-align:justify}"
                + "label{display:block;font-size:14px;font-weight:600;margin-bottom:8px;color:#C7D2E6}"
                + "input{width:100%;box-sizing:border-box;background:#0B1322;border:1px solid #33415C;border-radius:8px;color:#F4F6FB;padding:12px;font-size:15px;margin-bottom:16px}"
                + "input:focus{outline:none;border-color:#E9A93B}"
                + "button{width:100%;background:#E9A93B;color:#0A101D;border:none;border-radius:8px;padding:12px;font-size:15px;font-weight:700;cursor:pointer}"
                + "button:hover{background:#F2B33D}"
                + "</style>";
            return "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
                + "<title>Open-Gate authorization</title>"
                + Style
                + "</head><body><main>"
                + "<div class=\"mark\">"
                + Mark
                + "</div>"
                + "<p class=\"eyebrow\">Open-Gate</p>"
                + BodyHTML
                + "</main></body></html>";
        }

        private static void MapAuthorizationEndpoints(WebApplication App, Service Service)
        {
            App.MapPost(
                "/oauth/register",
                async (HttpContext Context) =>
                {
                    if (Service.IsRegisterRateLimited())
                    {
                        return Results.Json(
                            new Dictionary<string, object?>
                            {
                                ["error"] = "rate_limited",
                                ["error_description"] =
                                    "Too many registration attempts. Try again in a minute.",
                            },
                            statusCode: 429
                        );
                    }
                    Service.RecordRegisterAttempt();
                    byte[] BodyBytes;
                    try
                    {
                        using MemoryStream Limited = new();
                        byte[] Chunk = new byte[4096];
                        int Read;
                        bool TooLarge = false;
                        while (
                            (Read = await Context.Request.Body.ReadAsync(Chunk, 0, Chunk.Length))
                            > 0
                        )
                        {
                            if (Limited.Length + Read > 16384)
                            {
                                TooLarge = true;
                                break;
                            }
                            Limited.Write(Chunk, 0, Read);
                        }
                        if (TooLarge)
                        {
                            return Results.BadRequest(
                                new Dictionary<string, object?>
                                {
                                    ["error"] = "invalid_client_metadata",
                                    ["error_description"] = "Request body too large.",
                                }
                            );
                        }
                        BodyBytes = Limited.ToArray();
                    }
                    catch (Exception Ex) when (Ex is JsonException or IOException)
                    {
                        return Results.BadRequest(
                            new Dictionary<string, object?>
                            {
                                ["error"] = "invalid_client_metadata",
                                ["error_description"] =
                                    "Request body must be valid JSON client metadata.",
                            }
                        );
                    }
                    JsonDocument Document;
                    try
                    {
                        Document = JsonDocument.Parse(BodyBytes);
                    }
                    catch (Exception Ex) when (Ex is JsonException or IOException)
                    {
                        return Results.BadRequest(
                            new Dictionary<string, object?>
                            {
                                ["error"] = "invalid_client_metadata",
                                ["error_description"] =
                                    "Request body must be valid JSON client metadata.",
                            }
                        );
                    }
                    using (Document)
                    {
                        // Validate the whole metadata shape before
                        // allocating any client state: malformed
                        // registrations must leave nothing behind.

                        if (Document.RootElement.ValueKind != JsonValueKind.Object)
                        {
                            return Results.BadRequest(
                                new Dictionary<string, object?>
                                {
                                    ["error"] = "invalid_client_metadata",
                                    ["error_description"] =
                                        "Request body must be a JSON object.",
                                }
                            );
                        }
                        List<string> ReadStringArray(string PropertyName)
                        {
                            List<string> Values = [];
                            if (
                                Document.RootElement.TryGetProperty(
                                    PropertyName,
                                    out JsonElement Element
                                )
                                && Element.ValueKind == JsonValueKind.Array
                            )
                            {
                                foreach (JsonElement URIElement in Element.EnumerateArray())
                                {
                                    if (URIElement.ValueKind == JsonValueKind.String)
                                    {
                                        string? Value = URIElement.GetString();
                                        if (!string.IsNullOrEmpty(Value))
                                        {
                                            Values.Add(Value);
                                        }
                                    }
                                }
                            }
                            return Values;
                        }
                        List<string> RedirectURIs = ReadStringArray("redirect_uris");
                        if (RedirectURIs.Count == 0 || RedirectURIs.Count > 20)
                        {
                            return Results.BadRequest(
                                new Dictionary<string, object?>
                                {
                                    ["error"] = "invalid_client_metadata",
                                    ["error_description"] =
                                        "redirect_uris must contain between 1 and 20 absolute URIs.",
                                }
                            );
                        }
                        foreach (string RegisteredURI in RedirectURIs)
                        {
                            if (
                                RegisteredURI.Length > 2048
                                || !Uri.TryCreate(
                                    RegisteredURI,
                                    UriKind.Absolute,
                                    out Uri? ParsedURI
                                )
                                || ParsedURI.Fragment.Length > 0
                                || !(
                                    ParsedURI.Scheme == "https"
                                    || (
                                        ParsedURI.Scheme == "http"
                                        && ParsedURI.Host
                                            is "localhost" or "127.0.0.1" or "::1"
                                    )
                                )
                            )
                            {
                                return Results.BadRequest(
                                    new Dictionary<string, object?>
                                    {
                                        ["error"] = "invalid_client_metadata",
                                        ["error_description"] =
                                            "redirect_uris must be absolute https URIs (or http loopback) without fragments.",
                                    }
                                );
                            }
                        }
                        // ChatGPT (and other MCP clients) validate that the
                        // registration response echoes the token endpoint
                        // auth method they requested; answering a different
                        // method (previously always client_secret_basic)
                        // makes ChatGPT fail connector creation with
                        // "does not support ... token endpoint auth method".
                        // Echo a supported requested method; a secret is
                        // still returned because ChatGPT expects one to be
                        // present even for the "none" public-client method.

                        string RequestedAuthMethod =
                            Document.RootElement.TryGetProperty(
                                "token_endpoint_auth_method",
                                out JsonElement AuthMethodElement
                            )
                            && AuthMethodElement.ValueKind == JsonValueKind.String
                                ? AuthMethodElement.GetString() ?? string.Empty
                                : string.Empty;
                        if (
                            RequestedAuthMethod.Length > 0
                            && RequestedAuthMethod
                                is not ("none" or "client_secret_basic" or "client_secret_post")
                        )
                        {
                            return Results.BadRequest(
                                new Dictionary<string, object?>
                                {
                                    ["error"] = "invalid_client_metadata",
                                    ["error_description"] =
                                        "token_endpoint_auth_method is not supported.",
                                }
                            );
                        }
                        string EffectiveAuthMethod = RequestedAuthMethod switch
                        {
                            "none" or "client_secret_basic" or "client_secret_post"
                                => RequestedAuthMethod,
                            _ => "client_secret_basic",
                        };
                        List<string> RequestedGrants = ReadStringArray("grant_types");
                        if (RequestedGrants.Contains("client_credentials"))
                        {
                            // client_credentials would let a self-registered
                            // client mint tokens with no owner involvement;
                            // it is not supported in any form.

                            return Results.BadRequest(
                                new Dictionary<string, object?>
                                {
                                    ["error"] = "invalid_client_metadata",
                                    ["error_description"] =
                                        "client_credentials grant is not supported.",
                                }
                            );
                        }
                        List<string> EffectiveGrants =
                            RequestedGrants.Count > 0
                            && RequestedGrants.All(Grant =>
                                Grant is "authorization_code" or "refresh_token"
                            )
                                ? RequestedGrants
                                : ["authorization_code", "refresh_token"];
                        List<string> RequestedResponseTypes = ReadStringArray("response_types");
                        List<string> EffectiveResponseTypes =
                            RequestedResponseTypes.Count > 0
                            && RequestedResponseTypes.All(ResponseType => ResponseType == "code")
                                ? RequestedResponseTypes
                                : ["code"];
                        string EffectiveScope =
                            Document.RootElement.TryGetProperty(
                                "scope",
                                out JsonElement ScopeElement
                            )
                            && ScopeElement.ValueKind == JsonValueKind.String
                            && !string.IsNullOrEmpty(ScopeElement.GetString())
                                ? ScopeElement.GetString()!
                                : ReadScope;
                        string ClientID = Guid.NewGuid().ToString("N");
                        string ClientSecret = NewToken();
                        string ClientSecretHash = HashSecret(ClientSecret);
                        // Registration only creates a PENDING client: it
                        // has no MCP access and does not disturb the
                        // currently active client until the owner approves
                        // it in the browser authorization flow. The lock
                        // (shared with token issuance) makes the pending
                        // swap + persist atomic; on persistence failure
                        // the previous pending registration is restored.

                        lock (Service.TokenIssuanceLock)
                        {
                            Service.EnsurePendingLoaded();
                            string? PreviousPendingID = Service.PendingClientID;
                            string? PreviousPendingHash = Service.PendingClientSecretHash;
                            string[] PreviousPendingRedirects = Service.PendingRedirectURIs;
                            string? PreviousPendingMethod = Service.PendingAuthMethod;
                            string[] PreviousPendingGrants = Service.PendingGrantTypes;
                            string? PreviousPendingScope = Service.PendingScope;
                            Service.PendingClientID = ClientID;
                            Service.PendingClientSecretHash = ClientSecretHash;
                            Service.PendingRedirectURIs = [.. RedirectURIs];
                            Service.PendingAuthMethod = EffectiveAuthMethod;
                            Service.PendingGrantTypes = [.. EffectiveGrants];
                            Service.PendingScope = EffectiveScope;
                            if (
                                !Service.PersistPendingRegistration(
                                    ClientID,
                                    ClientSecretHash,
                                    RedirectURIs,
                                    EffectiveAuthMethod,
                                    EffectiveGrants,
                                    EffectiveScope
                                )
                            )
                            {
                                Service.PendingClientID = PreviousPendingID;
                                Service.PendingClientSecretHash = PreviousPendingHash;
                                Service.PendingRedirectURIs = PreviousPendingRedirects;
                                Service.PendingAuthMethod = PreviousPendingMethod;
                                Service.PendingGrantTypes = PreviousPendingGrants;
                                Service.PendingScope = PreviousPendingScope;
                                return Results.Json(
                                    new Dictionary<string, object?>
                                    {
                                        ["error"] = "server_error",
                                        ["error_description"] =
                                            "Client registration could not be persisted.",
                                    },
                                    statusCode: 500
                                );
                            }
                        }
                        return Results.Json(
                            new Dictionary<string, object?>
                            {
                                ["client_id"] = ClientID,
                                ["client_secret"] = ClientSecret,
                                ["client_id_issued_at"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                                ["redirect_uris"] = RedirectURIs,
                                ["grant_types"] = EffectiveGrants,
                                ["response_types"] = EffectiveResponseTypes,
                                ["token_endpoint_auth_method"] = EffectiveAuthMethod,
                                ["scope"] = EffectiveScope,
                            },
                            statusCode: 201
                        );
                    }
                }
            );
            App.MapGet(
                "/oauth/authorize",
                (HttpContext Context) =>
                {
                    // Reject unregistered clients and redirect URIs before
                    // rendering the consent form: codes must only ever be
                    // delivered to a URI the client actually registered.

                    string GetClientID = Context.Request.Query["client_id"].ToString();
                    string GetRedirectURI = Context.Request.Query[
                        "redirect_uri"
                    ].ToString();
                    string GetResponseType = Context.Request.Query[
                        "response_type"
                    ].ToString();
                    string? GetRejection = null;
                    if (string.IsNullOrEmpty(GetClientID) || string.IsNullOrEmpty(GetRedirectURI))
                    {
                        GetRejection = "missing client_id or redirect_uri";
                    }
                    else if (GetResponseType != "code")
                    {
                        GetRejection = $"unsupported response_type '{GetResponseType}'";
                    }
                    else if (!Service.IsRedirectURIRegistered(GetClientID, GetRedirectURI))
                    {
                        GetRejection = Service.IsCIMDClientID(GetClientID)
                            ? CIMDRejectionReason()
                            : "redirect URI is not registered for this client";
                    }
                    if (GetRejection != null)
                    {
                        Diagnostics.RecordFailure(
                            "Authentication",
                            Service.IsCIMDClientID(GetClientID)
                                ? GetRejection + "."
                                : "Authorize GET rejected: " + GetRejection + "."
                        );
                        OpenGate.Activity.App.Warning(
                            "Authorize GET rejected: "
                                + GetRejection
                                + " (client host: "
                                + SafeClientHostForLog(GetClientID)
                                + ")"
                        );
                        return Results.Content(
                            AuthorizationPage(
                                "<h1>Authorization failed</h1>"
                                + "<p>Invalid authorization request. Go back and try connecting again.</p>"
                            ),
                            "text/html",
                            statusCode: 400
                        );
                    }
                    string HiddenFields = string.Empty;
                    // Forward every parameter (including resource, scope and
                    // any client-specific extension) so the POST round-trips
                    // exactly what the client sent.

                    foreach (
                        KeyValuePair<string, Microsoft.Extensions.Primitives.StringValues> Pair in
                        Context.Request.Query
                    )
                    {
                        HiddenFields +=
                            "<input type=\"hidden\" name=\""
                            + WebUtility.HtmlEncode(Pair.Key)
                            + "\" value=\""
                            + WebUtility.HtmlEncode(Pair.Value.ToString())
                            + "\">";
                    }
                    string HTML = AuthorizationPage(
                        "<h1>Open-Gate authorization</h1>"
                        + "<p>The client below is asking for access to this Open-Gate server. "
                        + "Check the client and scope before entering your "
                        + "owner secret — approval sends an authorization code to the client.</p>"
                        + "<p style=\"text-align:left\">Client: <strong>"
                        + HTMLEncodeText(GetClientID)
                        + "</strong><br>Scope: <strong>"
                        + HTMLEncodeText(
                            string.IsNullOrWhiteSpace(Context.Request.Query["scope"].ToString())
                                ? ReadScope
                                : string.Join(
                                    ", ",
                                    Context.Request.Query["scope"]
                                        .ToString()
                                        .Split(
                                            ' ',
                                            StringSplitOptions.RemoveEmptyEntries
                                        )
                                )
                        )
                        + "</strong></p>"
                        + "<p style=\"text-align:left;opacity:.75\">Ctrl+click any value above to copy it — or Ctrl+click the Owner Secret line in the Open-Gate menu footer to copy the owner secret.</p>"
                        + "<p>Enter the Open-Gate owner secret shown in the Open-Gate menu footer below Tunnel Status "
                        + "to authorize this MCP client.</p>"
                        + "<form method=\"post\" action=\"/oauth/authorize\">"
                        + HiddenFields
                        + "<label for=\"owner_secret\">Owner Secret:</label>"
                        + "<input id=\"owner_secret\" type=\"password\" name=\"owner_secret\" autocomplete=\"current-password\" required autofocus>"
                        + "<button type=\"submit\">Authorize</button>"
                        + "</form>"
                    );
                    return Results.Content(HTML, "text/html");
                }
            );
            App.MapPost(
                "/oauth/authorize",
                async (HttpContext Context) =>
                {
                    IFormCollection Form;
                    try
                    {
                        Form = await Context.Request.ReadFormAsync();
                    }
                    catch (BadHttpRequestException)
                    {
                        // Malformed form body: continue with an empty form
                        // so the validations below reject it as a missing
                        // client_id instead of an unhandled 400 page.
                        Form = new FormCollection(
                            new Dictionary<string, Microsoft.Extensions.Primitives.StringValues>()
                        );
                    }
                    string ClientID = Form["client_id"].ToString();
                    string RedirectURI = Form["redirect_uri"].ToString();
                    string State = Form["state"].ToString();
                    string ResponseType = Form["response_type"].ToString();
                    string CodeChallengeValue = Form["code_challenge"].ToString();
                    string CodeChallengeMethod = Form["code_challenge_method"].ToString();
                    bool RedirectValid =
                        Uri.TryCreate(RedirectURI, UriKind.Absolute, out Uri? RedirectTarget)
                        && (
                            RedirectTarget.Scheme == "https"
                            || (
                                RedirectTarget.Scheme == "http"
                                && RedirectTarget.Host is "localhost" or "127.0.0.1" or "::1"
                            )
                        )
                        && RedirectTarget.Fragment.Length == 0;
                    string? PostRejection = null;
                    if (string.IsNullOrEmpty(ClientID))
                    {
                        PostRejection = "missing client_id";
                    }
                    else if (!RedirectValid)
                    {
                        PostRejection = "invalid redirect_uri";
                    }
                    else if (ResponseType != "code")
                    {
                        PostRejection = $"unsupported response_type '{ResponseType}'";
                    }
                    else if (string.IsNullOrEmpty(CodeChallengeValue))
                    {
                        PostRejection = "missing code_challenge";
                    }
                    else if (!IsValidS256CodeChallenge(CodeChallengeValue))
                    {
                        PostRejection = "code_challenge is not a valid S256 challenge";
                    }
                    else if (
                        !string.Equals(
                            CodeChallengeMethod,
                            "S256",
                            StringComparison.Ordinal
                        )
                    )
                    {
                        PostRejection =
                            $"unsupported code_challenge_method '{CodeChallengeMethod}'";
                    }
                    else if (!Service.IsRedirectURIRegistered(ClientID, RedirectURI))
                    {
                        PostRejection = Service.IsCIMDClientID(ClientID)
                            ? CIMDRejectionReason()
                            : "redirect URI is not registered for this client";
                    }
                    else if (!Service.IsScopeRegistered(ClientID, Form["scope"].ToString()))
                    {
                        PostRejection =
                            $"scope '{Form["scope"].ToString()}' is not registered for this client";
                    }
                    if (PostRejection != null)
                    {
                        Diagnostics.RecordFailure(
                            "Authentication",
                            Service.IsCIMDClientID(ClientID)
                                ? PostRejection + "."
                                : "Authorize rejected: " + PostRejection + "."
                        );
                        OpenGate.Activity.App.Warning(
                            "Authorize rejected: "
                                + PostRejection
                                + " (client host: "
                                + SafeClientHostForLog(ClientID)
                                + ")"
                        );
                        return Results.Content(
                            AuthorizationPage(
                                "<h1>Authorization failed</h1>"
                                + "<p>Invalid authorization request. Go back and try connecting again.</p>"
                            ),
                            "text/html",
                            statusCode: 400
                        );
                    }
                    SettingsLoadResult ExistingSettings =
                        SettingsLoader.LoadExistingDetailed();
                    if (!ExistingSettings.IsUsable)
                    {
                        // Refuse with the actual cause named: a broken or
                        // locked configuration must never be reported as a
                        // wrong owner secret.

                        return Results.Content(
                            AuthorizationPage(
                                "<h1>Authorization failed</h1>"
                                + "<p>Open-Gate configuration is unavailable, so authorization is refused. "
                                + "Fix the Open-Gate configuration file or restart Open-Gate, then try connecting again.</p>"
                            ),
                            "text/html",
                            statusCode: 400
                        );
                    }
                    // Counted atomically before secret validation, so
                    // parallel guesses cannot race past the limit.

                    if (!Service.TryRegisterAuthorizeAttempt(ClientID))
                    {
                        return Results.Content(
                            AuthorizationPage(
                                "<h1>Authorization failed</h1>"
                                + "<p>Too many failed authorization attempts. Wait a minute and try again.</p>"
                            ),
                            "text/html",
                            statusCode: 400
                        );
                    }
                    if (!Service.ValidateOwnerSecret(Form["owner_secret"].ToString()))
                    {
                        return Results.Content(
                            AuthorizationPage(
                                "<h1>Authorization failed</h1>"
                                + "<p>Invalid owner secret. Go back, check the secret, and try again.</p>"
                            ),
                            "text/html",
                            statusCode: 400
                        );
                    }
                    Service.ClearFailedAuthorizeAttempts(ClientID);
                    Service.EnsurePendingLoaded();
                    lock (Service.TokenIssuanceLock)
                    {
                        bool IsPendingClient = Service.PendingClientID == ClientID;
                        if (IsPendingClient)
                        {
                            // Owner approval activates the pending client
                            // as a registered client alongside any
                            // previously approved clients; outstanding
                            // authorization codes are cleared.

                            if (!Service.ActivatePendingClient(ClientID))
                            {
                                return Results.Content(
                                    AuthorizationPage(
                                        "<h1>Authorization failed</h1>"
                                        + "<p>The client activation could not be saved. Try again.</p>"
                                    ),
                                    "text/html",
                                    statusCode: 500
                                );
                            }
                        }
                        else if (
                            Service.IsPersistedActiveClient(ClientID)
                            && Service.ResolveRegisteredAuthMethod(ClientID) == null
                        )
                        {
                            // Legacy persisted client re-approved by the
                            // owner: establish method and grants explicitly
                            // instead of inheriting an unknown default.

                            if (!Service.ActivateLegacyClient(ClientID))
                            {
                                return Results.Content(
                                    AuthorizationPage(
                                        "<h1>Authorization failed</h1>"
                                        + "<p>The client activation could not be saved. Try again.</p>"
                                    ),
                                    "text/html",
                                    statusCode: 500
                                );
                            }
                        }
                        string[]? ClientGrants = Service.ResolveRegisteredGrants(ClientID);
                        if (
                            ClientGrants == null
                            || !ClientGrants.Contains("authorization_code")
                        )
                        {
                            return Results.Content(
                                AuthorizationPage(
                                    "<h1>Authorization failed</h1>"
                                    + "<p>Invalid authorization request. Go back and try connecting again.</p>"
                                ),
                                "text/html",
                                statusCode: 400
                            );
                        }
                    }
                    foreach (
                        string ExistingCode in Service.Codes.Keys.ToArray()
                    )
                    {
                        if (
                            Service.Codes.TryGetValue(
                                ExistingCode,
                                out PendingCode? Existing
                            )
                            && Existing.ExpiresAt <= DateTime.UtcNow
                        )
                        {
                            _ = Service.Codes.TryRemove(ExistingCode, out _);
                        }
                    }
                    string Code = NewToken();
                    Service.Codes[Code] = new PendingCode
                    {
                        ClientID = ClientID,
                        RedirectURI = RedirectURI,
                        CodeChallenge = CodeChallengeValue,
                        Scope = Form["scope"].ToString(),
                        Nonce = Form["nonce"].ToString(),
                        ExpiresAt = DateTime.UtcNow.AddMinutes(AuthorizationCodeLifetimeMinutes),
                    };
                    string Separator = RedirectURI.Contains('?') ? "&" : "?";
                    string Location =
                        RedirectURI
                        + Separator
                        + "code="
                        + Uri.EscapeDataString(Code)
                        + "&iss="
                        + Uri.EscapeDataString(GetPublicBaseURL(Context))
                        + (State.Length > 0 ? "&state=" + Uri.EscapeDataString(State) : string.Empty);
                    return Results.Redirect(Location);
                }
            );
        }
    }
}
