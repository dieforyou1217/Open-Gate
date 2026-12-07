# Open-Gate
One gateway, every intelligence.

# About
<p align="justify" style="text-align: justify;"><strong>Open-Gate</strong> is a bridge between AI platforms and your personal computer, built on the Model Context Protocol (MCP). It connects AI assistants to your local environment, allowing them to interact with your computer through a single, unified gateway. Built around the concept of <strong>"One gateway, every intelligence."</strong>, <strong>Open-Gate</strong> aims to put your computer at the service of AI, providing a foundation that continues to expand with new capabilities.</p>

## Prerequisites

- **Windows 10 or 11 (64-bit)** — Open-Gate is currently Windows-only.

## Quick Start

1. **Download and run** [`Open-Gate.exe`](https://github.com/dieforyou1217/Open-Gate/releases) from Releases.
2. **Start the server** — select **[1] Start Server**. The local endpoint is copied to your clipboard.
3. **Start a tunnel** — select **[3] Start Tunnel**. The public endpoint is copied to your clipboard; the first tunnel start downloads `cloudflared` (~56 MB) automatically.

   > **Note:** Anyone with the tunnel URL can read any file Open-Gate can access on this PC. Treat the URL like a password, and disconnect the tunnel when you are finished.

4. **Connect your client** — add the copied URL as a custom MCP connector in your MCP client (for example, ChatGPT) and connect.

| Connection | Endpoint | Use when |
| --- | --- | --- |
| **Local** | `http://127.0.0.1:8010/mcp` | Your MCP client runs on the same PC |
| **Tunnel** | `https://<generated-host>/mcp` | Your MCP client is remote (for example, ChatGPT) |

## Security

<p align="justify" style="text-align: justify;">• The local endpoint accepts loopback and tunnel-host requests only; browser requests must also send a same-host <code>Origin</code>.</p>

<p align="justify" style="text-align: justify;">• Anyone who obtains the tunnel URL can read any file Open-Gate can access on this PC. Treat the URL like a password, and disconnect the tunnel when you are finished.</p>

<p align="justify" style="text-align: justify;">• Use <strong>Configure Permissions</strong> to restrict what <code>Read-File</code> can do: disable individual modes or search, block sensitive filenames (such as <code>.env</code> files and private keys), disallow network paths or hidden/system files, and control symlink following. Changes apply immediately.</p>

<p align="justify" style="text-align: justify;">• On first tunnel start, Open-Gate downloads a pinned <code>cloudflared</code> binary and verifies its SHA-256 hash before running it. A <code>cloudflared</code> found beside the executable or on <code>PATH</code> is used only if it matches the pinned hash.</p>
