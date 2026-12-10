# <strong>Open-Gate</strong>

One gateway, every intelligence.

## About

<p align="justify" style="text-align: justify;"><strong>Open-Gate</strong> is a bridge between AI platforms and your personal computer, built on the Model Context Protocol (MCP). It connects AI assistants to your local environment, allowing them to interact with your computer through a single, unified gateway. Built around the concept of “One gateway, every intelligence.”, <strong>Open-Gate</strong> aims to put your computer at the service of AI, providing a foundation that continues to expand with new capabilities.</p>

## Prerequisites

- **Windows 10 or 11 (64-bit)** — <strong>Open-Gate</strong> is currently Windows-only.
- **Tailscale** — Install from <https://tailscale.com/download> and sign in; <strong>Open-Gate</strong> uses the local `tailscale` CLI to publish the endpoint.

## Security

<p align="justify" style="text-align: justify;"><strong>Loopback-only binding.</strong> The server binds loopback only. Loopback requests are trusted as same-machine local access; requests to this node's exact Tailscale Funnel hostname require a valid OAuth bearer token (unauthenticated requests receive <code>401</code> with discovery metadata), any other <code>Host</code> header is rejected, and browser requests must also send a same-host <code>Origin</code>. The menu footer shows live server and tunnel state plus a Diagnostics line (last success or failure, with category and reference), so an offline connector can be told apart from a file error at a glance; a request that never reaches <strong>Open-Gate</strong> produces no server-side file error.</p>

<p align="justify" style="text-align: justify;"><strong>Bearer tokens gate the tunnel.</strong> Anyone who obtains the tunnel URL still needs a valid OAuth access token to invoke any tool calls on this PC (subject to your Configure Permissions settings). Treat the URL and the owner secret like passwords, and disconnect the tunnel (<strong>[4] Disconnect Tunnel</strong>) when you are finished. While <strong>Open-Gate</strong> is running, the menu footer shows the owner secret whenever it is known for the session (generated at first tunnel start, supplied via the environment — set <code>OPEN_GATE_ACCESS_SECRET</code> to have it shown and accepted on every launch — or restored from its encrypted copy; otherwise the footer notes it was set in a previous session); Ctrl+click the Owner Secret line in <strong>Open-Gate</strong> to copy it to the clipboard. The plaintext is never written to disk: configuration stores only its hash plus a copy encrypted for your Windows user account. To rotate credentials, remove the <code>Auth</code> section from <code>Configuration.json</code> (in <code>%ProgramData%\Open-Gate</code>) and restart the tunnel — a new owner secret is shown and existing tokens stop working.</p>

<p align="justify" style="text-align: justify;"><strong>Tailscale Funnel provides the tunnel.</strong> Tunneling uses Tailscale Funnel on your own tailnet through the local <code>tailscale</code> CLI — no account or token is stored by <strong>Open-Gate</strong>. The first tunnel start may pause on a one-time browser approval (“Approve in your browser”) before Funnel is enabled for your tailnet; pressing <strong>Esc</strong> cancels a stuck start. Funnel stays off until you start a tunnel and, if prompted, approve it, and Disconnect Tunnel turns it off; while it is on, tool calls through the public endpoint require a valid OAuth bearer token — only discovery metadata is answered without one.</p>
