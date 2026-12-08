# Open-Gate
One gateway, every intelligence.

# About
<p align="justify" style="text-align: justify;"><strong>Open-Gate</strong> is a bridge between AI platforms and your personal computer, built on the Model Context Protocol (MCP). It connects AI assistants to your local environment, allowing them to interact with your computer through a single, unified gateway. Built around the concept of <strong>"One gateway, every intelligence."</strong>, <strong>Open-Gate</strong> aims to put your computer at the service of AI, providing a foundation that continues to expand with new capabilities.</p>

## Prerequisites

- **Windows 10 or 11 (64-bit)** — Open-Gate is currently Windows-only.
- **Tailscale** (required only for the tunnel feature) — install from https://tailscale.com/download and sign in; Open-Gate uses the local `tailscale` CLI to publish the endpoint.

## Quick Start

1. **Download and run** [`Open-Gate.exe`](https://github.com/dieforyou1217/Open-Gate/releases) from Releases.
2. **Start the server** — select **[1] Start Server**, then choose **Return to Menu**. The local server URL is copied to your clipboard (it omits `/mcp`; the configured endpoint in the table below includes it).
3. **Start a tunnel** — select **[3] Start Tunnel**, then choose **Return to Menu**. Your stable `*.ts.net` public endpoint (including `/mcp`) is copied to your clipboard; it stays the same across Open-Gate restarts, so your connector keeps working. (Requires Tailscale installed and signed in.) On first use, Open-Gate may show an `Approve in your browser:` Tailscale link directly under `Starting tunnel...` — open it and approve Funnel once for your tailnet. The screen waits up to five minutes for that approval; press **Esc** to cancel a stuck tunnel start without leaving the app.

   > **Note:** The tunnel URL alone is not enough to invoke `Read-File` — remote requests also need a valid OAuth access token (see step 4). Treat the URL and the owner secret like passwords, and disconnect the tunnel (**[4] Disconnect Tunnel**) when you are finished.

4. **Connect your client** — add a custom MCP connector in your MCP client: give it any name, choose **Server URL**, paste the copied tunnel URL, and set **Authentication** to **OAuth**. In the browser sign-in that opens, enter the Open-Gate owner secret (shown in the Open-Gate menu footer under Tunnel Status — Ctrl+click the Owner Secret line in Open-Gate to copy it); ChatGPT then connects with its own access token. (For the local endpoint on this PC, keep **No authentication** — loopback access is same-machine only.) If ChatGPT shows additional OAuth settings, leave the defaults: registration method **Dynamic Client Registration (DCR)** (a “CIMD is unavailable” note is expected), discovered endpoints untouched, default scope `mcp:read` checked, **Base scopes** empty — and you can leave **OIDC enabled** on: Open-Gate serves OpenID discovery (`/.well-known/openid-configuration` on your tunnel host), userinfo, JWKS, and signed ID tokens. If you want ChatGPT to fetch your email for authorization domain claiming, set the `OPEN_GATE_OWNER_EMAIL` environment variable (or `Auth.OwnerEmail` in `Workspace.json`) to your email and restart the server. If a connector created against an older setup reports that the connection has expired or that no browser setup URL is provided, delete that connector and create it again fresh.

| Connection | Endpoint | Use when |
| --- | --- | --- |
| **Local** | `http://127.0.0.1:8010/mcp` | Your MCP client runs on the same PC |
| **Tunnel** | `https://<machine>.<tailnet>.ts.net/mcp` | Your MCP client is remote (for example, ChatGPT) |

The local port defaults to `8010` and can be changed with `Port` in `Workspace.json`; restart the server to apply.

## Search continuation

Search paging uses two independent cursors. **Never advance both cursors from the same response** — doing so skips matches. Carry the previous response's `SearchSnapshot` unchanged on every page; if it is corrupted or the file changed, the request is refused and you restart from `MatchOffset` 0 and `ScanStartByte` 0 without a snapshot.

- **Output- or max-match-limited page** (`NextMatchOffset` returned): pass it as `MatchOffset` on the next request and keep `ScanStartByte` unchanged.
- **Scan-limited page** (`NextScanByte` returned without `NextMatchOffset`): pass it as `ScanStartByte`, reset `MatchOffset` to 0, and continue until `Truncated` is false.
- **Both limits cut the same page** (both cursors returned): advance `MatchOffset` only, keeping `ScanStartByte` unchanged, until a page returns `NextScanByte` without `NextMatchOffset`; then advance `ScanStartByte` and reset `MatchOffset` to 0 as above.

Stop when `Truncated` is false. Search pages never split a line, a line-number prefix, or a CRLF pair, and `MatchCount` counts only matches actually delivered (context lines never contribute). If `MaxOutputCharacters` cannot hold the next complete match line, the request fails with a “too small” error naming the minimum needed instead of returning a fragment or an unchanged cursor — retry with the **same** `MatchOffset`, `ScanStartByte`, and `SearchSnapshot` and a larger limit; nothing is skipped or repeated.

> **Cached tool schema:** some MCP clients cache the tool descriptor when a connector is created. If your client's `Read-File` parameters do not list `MatchOffset`, `ScanStartByte`, or `SearchSnapshot`, the server's fresh `tools/list` already advertises them — delete the connector and create it again to refresh the cached schema. The runtime accepts the continuation parameters either way.

## Security

<p align="justify" style="text-align: justify;">• The server binds loopback only. Loopback requests are trusted as same-machine local access; <code>*.ts.net</code> tunnel-host requests require a valid OAuth bearer token (unauthenticated requests receive <code>401</code> with discovery metadata), and browser requests must also send a same-host <code>Origin</code>. The menu footer shows live server and tunnel state plus a Diagnostics line (last success or failure, with category and reference), so an offline connector can be told apart from a file error at a glance; a request that never reaches Open-Gate produces no server-side file error.</p>

<p align="justify" style="text-align: justify;">• Anyone who obtains the tunnel URL still needs a valid OAuth access token to invoke <code>Read-File</code> on this PC (subject to your Configure Permissions settings). Treat the URL and the owner secret like passwords, and disconnect the tunnel (<strong>[4] Disconnect Tunnel</strong>) when you are finished. While Open-Gate is running, the menu footer shows the owner secret whenever it is known for the session (generated on first run, supplied via the environment — set <code>OPEN_GATE_ACCESS_SECRET</code> to have it shown and accepted on every launch — or restored from its encrypted copy; otherwise the footer notes it was set in a previous session); Ctrl+click the Owner Secret line in Open-Gate to copy it to the clipboard. The plaintext is never written to disk: configuration stores only its hash plus a copy encrypted for your Windows user account. To rotate credentials, remove the <code>Auth</code> section from <code>Workspace.json</code> and restart the tunnel — a new owner secret is shown and existing tokens stop working.</p>

<p align="justify" style="text-align: justify;">• Use <strong>Configure Permissions</strong> to restrict what <code>Read-File</code> can do: disable individual modes or search, block sensitive filenames (such as <code>.env</code> files and private keys), disallow network paths or hidden/system files, control symlink following, and disable the tool itself in Configure Tools. Changes apply immediately and fail closed: if <code>Workspace.json</code> cannot be loaded or is invalid, <code>Read-File</code> refuses every call and the settings screens leave your file untouched until you explicitly reset it. Hidden/system restrictions also apply to resolved symlink and junction targets, and the opened file's final path is revalidated before any content is read.</p>

<p align="justify" style="text-align: justify;">• Tunneling uses Tailscale Funnel on your own tailnet through the local <code>tailscale</code> CLI — no account or token is stored by Open-Gate. The first tunnel start may pause on a one-time browser approval (“Approve in your browser”) before Funnel is enabled for your tailnet; pressing <strong>Esc</strong> cancels a stuck start. Funnel stays off until you start a tunnel and, if prompted, approve it, and Disconnect Tunnel turns it off; while it is on, the public endpoint answers only authenticated tunnel requests.</p>
