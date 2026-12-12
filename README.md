# <strong>Open-Gate</strong>

One gateway, every intelligence.

## About

<p align="justify" style="text-align: justify;"><strong>Open-Gate</strong> is a bridge between AI platforms and your personal computer, built on the Model Context Protocol (MCP). It connects AI assistants to your local environment, allowing them to interact with your computer through a single, unified gateway. Built around the concept of “One gateway, every intelligence.”, <strong>Open-Gate</strong> aims to put your computer at the service of AI, providing a foundation that continues to expand with new capabilities.</p>

## Prerequisites

- **Windows 10 or 11 (64-bit)** — <strong>Open-Gate</strong> is currently Windows-only.
- **Tailscale** — Install from <https://tailscale.com/download> and sign in.

## Tools

- **Read-File** — text, lines, tail, search, byte, and metadata reads with numbered output, SHA-256 receipts, and snapshot tokens.
- **Edit-File** — transactional edits (replace, insert, delete, line/range/regex/patch/multi-operation/bytes) with dry-run previews, preview tokens, atomic commits, and undo tokens.
- **Undo-Edit** — verified rollback of a committed edit; refused if the file changed since.
- **Read-Image** — format, dimensions, and EXIF orientation for PNG, JPEG, GIF, WebP, and BMP, with the image content itself.
- **Read-PDF** — per-page text (text/scanned/mixed/empty kinds), page ranges, and embedded images.
- **Read-Notebook** — notebook cells, sources, metadata, and outputs.
- **Edit-Notebook** — replace, insert, and delete cells by stable id, with the same preview/commit/undo flow.
- **Read-Structured** — JSON, XML, and YAML selection through one shared path syntax.
- **Edit-Symbol** — locate, replace, and rename C# declarations (UTF-8), including semantic rename across the surrounding subtree.

## Permissions

Use **Configure Tools** in the local menu to enable or disable each tool (the edit tools are off by default), and **Configure Permissions** for per-tool gates: network paths, hidden/system files, symlink following, sensitive-file blocking (on by default), and each operation family. Remote commits require the `mcp:write` scope; dry runs and symbol Locate require only `mcp:read`.

## Build

Requires the .NET 10 SDK on Windows x64. Run `Build\Create.bat` from the repository root: it wipes `Testing\Cache`, `Testing\Debug`, and `Testing\Release`, then publishes single-file Debug and Release executables to `Testing\Debug` and `Testing\Release` (satellite assemblies are gathered under `Artifacts\`).

## Security

<p align="justify" style="text-align: justify;"><strong>Loopback-only binding.</strong> The server binds loopback only. Loopback requests are trusted as same-machine local access only with a loopback Host and no forwarding headers (<code>X-Forwarded-*</code>, <code>Forwarded</code>, <code>Tailscale-Headers-Info</code>, <code>Tailscale-Funnel-Request</code>); requests to this node's exact Tailscale Funnel hostname require a valid OAuth bearer token (unauthenticated requests receive <code>401</code> with discovery metadata), any other <code>Host</code> header is rejected, and browser requests must also send a same-host <code>Origin</code>. The menu footer shows live server and tunnel state plus a Diagnostics line (last success or failure, with category and reference), so an offline connector can be told apart from a file error at a glance; a request that never reaches <strong>Open-Gate</strong> produces no server-side file error.</p>

<p align="justify" style="text-align: justify;"><strong>Owner authorization and credentials.</strong> Remote MCP clients must obtain owner approval before receiving access. During browser authorization, verify the requesting client and its requested scopes (adjust the granted scope in the editable field if needed), then enter the <strong>Open-Gate</strong> owner secret displayed in the menu footer. A custom owner secret can be supplied using <code>OPEN_GATE_ACCESS_SECRET</code>; otherwise, Open-Gate generates one. Credential verification uses SHA-256 hashes stored in the local configuration. A DPAPI-protected copy of the owner secret may also be persisted locally to support restoration across sessions. Protect the Windows account and Open-Gate configuration accordingly.</p>

<p align="justify" style="text-align: justify;"><strong>Tailscale Funnel provider.</strong> Tunneling uses Tailscale Funnel on your own tailnet through the local <code>tailscale</code> CLI — no account or token is stored by <strong>Open-Gate</strong>. The first tunnel start may pause on a one-time browser approval (“Approve in your browser”) before Funnel is enabled for your tailnet; pressing <strong>Esc</strong> cancels a stuck start. Funnel stays off until you start a tunnel and, if prompted, approve it, and Disconnect Tunnel turns it off; while it is on, tool calls through the public endpoint require a valid OAuth bearer token — only discovery metadata is answered without one.</p>
