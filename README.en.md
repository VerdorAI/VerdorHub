<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/VerdorAI/.github/main/profile/assets/verdor-banner-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/VerdorAI/.github/main/profile/assets/verdor-banner-light.png" />
  <img alt="VerdorHub · Zero-Knowledge Relay &amp; Account Hub" src="https://raw.githubusercontent.com/VerdorAI/.github/main/profile/assets/verdor-banner-light.png" width="100%" />
</picture>

<h1>VerdorHub</h1>

<p>
  <strong>Optional Self-Hosted Zero-Knowledge Relay &amp; Account Node Hub for Verdor (幽篁)</strong><br />
  Pure-Go Zero-CGO Single Binary · 1:1 Encrypted WSS Blind Pipe · Embedded Admin Console · OAuth2 PKCE / Passkey / MFA
</p>

<p>
  <a href="./README.md">简体中文</a> · <strong>English</strong>
</p>

<p>
  <a href="https://github.com/VerdorAI/VerdorHub/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/VerdorAI/VerdorHub/ci.yml?branch=master&style=flat-square&label=CI" alt="CI Status" /></a>
  <a href="https://github.com/VerdorAI/VerdorHub/releases"><img src="https://img.shields.io/github/v/release/VerdorAI/VerdorHub?include_prereleases&style=flat-square&color=2B5B84" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Go-1.26%20(CGO__ENABLED%3D0)-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26" />
  <a href="https://ghcr.io/verdorai/verdor-hub"><img src="https://img.shields.io/badge/Container-GHCR-3B4252?style=flat-square&logo=docker&logoColor=white" alt="GHCR Image" /></a>
  <a href="https://github.com/VerdorAI/.github/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-4A6B5D?style=flat-square" alt="MIT License" /></a>
</p>

<p>
  <a href="#key-features">Features</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#quick-deployment">Deployment</a> ·
  <a href="#cli-reference">CLI Reference</a> ·
  <a href="#development--verification">Development</a> ·
  <a href="#verdor-ecosystem">Ecosystem</a>
</p>

</div>

---

## Overview

**VerdorHub** (binary: `verdor-hub`) is the **optional, self-hostable zero-knowledge relay and account/node hub** for **Verdor (幽篁, `verdor.dev`)**. When you want to reach your `VerdorDaemon` machines across NAT without exposing inbound host ports, `VerdorHub` establishes a 1:1 blind WebSocket tunnel between clients and daemons — **it forwards opaque ciphertext frames only and can never decrypt your code, prompts, or credentials**.

---

## Key Features

- **Strict Zero-Knowledge & Protocol Decoupling**:
  - CI enforces that the production dependency graph of `./cmd/verdor-hub` **never imports** `verdor.core.v1`, `noise`, or `yamux`;
  - The `/bridge/v1/relay/*` data plane blindly pipes raw WebSocket binary frames while end-to-end encryption (Noise `NK` + `yamux` + TOFU pinning) remains strictly between clients and `VerdorDaemon`.
- **Single Binary & Single-Port Multi-Protocol Router**:
  - Listens on a single port (default `127.0.0.1:8787`), routing WebSocket upgrades natively before delegating control-plane traffic to `h2c` ConnectRPC / gRPC / gRPC-Web;
  - Embeds a React 19 + Vite admin console and OAuth2 consent UI via `//go:embed all:dist` (also supports standalone SPA hosting behind a reverse proxy).
- **Private-by-Default Security Posture**:
  - Defaults to `closed_single_owner` (single owner, public sign-up disabled) and mandatory MFA (`mfa_required=true`, supporting TOTP, Passkey WebAuthn, and 10 one-time recovery codes);
  - Passwords (Argon2id), rotating refresh tokens, and `vhub_` relay tokens are stored as hashes only; enforces `0700` data directories, `0600` key files, and symlink rejection; supports OAuth2 PKCE S256 login and one-time daemon pairing.
- **Dual Storage Backends (SQLite WAL & PostgreSQL)**:
  - Ships with zero-config pure-Go **SQLite WAL** for personal and small-team self-hosting;
  - Optionally switches to pure-Go **`pgx/v5` PostgreSQL** for multi-user deployments using versioned manual `schema_migrations`.
- **Offline Emergency CLI**: Built-in `init-owner`, `token`, `node`, and `mfa` subcommands for direct local host administration and MFA recovery.

---

## Architecture

```mermaid
flowchart LR
  Clients["Clients<br/>VerdorDesktop / Web SPA / VerdorCLI / VerdorMobile"]
  Daemon["Host VerdorDaemon<br/>(Outbound-Only, Zero Inbound Ports)"]

  subgraph Hub["VerdorHub Single-Port Server (:8787 behind Caddy / Nginx TLS)"]
    Router["Single-Port Router (internal/transport)"]
    BlindPipe["1:1 Data Blind Pipe<br/>/bridge/v1/relay/*<br/>(Opaque Ciphertext Binary Frames)"]
    RPC["Control-Plane RPC & OAuth2<br/>/verdor.hub.v1.* · /oauth/*<br/>Auth / MFA / Token / Node / Pairing"]
    WebUI["Embedded Admin Console (//go:embed)<br/>Node Dashboard · OAuth2 PKCE"]
    DB["SQLite WAL (Default) / PostgreSQL<br/>Argon2id · Hashed Tokens · Node Directory"]
  end

  Clients -- "OAuth2 / ConnectRPC" --> Router
  Clients -- "WSS (Noise NK + yamux Ciphertext)" --> Router
  Daemon -- "Outbound WSS (vhub_ Token)" --> Router
  Router --> BlindPipe
  Router --> RPC
  Router --> WebUI
  RPC --> DB
  BlindPipe -. "Blind Relay Only — Zero Decryption" .-> Daemon
```

See [ARCHITECTURE.md](./ARCHITECTURE.md), [INITDEEP.md](./INITDEEP.md), and the [Deployment & Operations Runbook](https://github.com/VerdorAI/VerdorDocument/blob/master/engineering/runbook/0001-hub-deployment-and-operations.md) for deeper details.

---

## Quick Deployment

### Option 1: Docker Compose (Recommended — Zero-Config SQLite)

Use the hardened [docker-compose.yml](./docker-compose.yml) (read-only root filesystem, `cap_drop: ALL`, loopback-only `127.0.0.1:8787` intended for TLS termination by Caddy or Nginx):

```bash
git clone https://github.com/VerdorAI/VerdorHub.git
cd VerdorHub

# 1. Copy and customize environment variables
cp deploy/.env.example .env

# 2. Start VerdorHub (pulls ghcr.io/verdorai/verdor-hub:latest by default)
docker compose up -d

# 3. Verify health endpoint
curl -fsS http://127.0.0.1:8787/healthz
```

**PostgreSQL Multi-User Profile:**

```bash
docker compose --profile postgres up -d verdor-hub-postgres postgres
```

> Reverse-proxy templates for WebSocket & TLS live under [`deploy/caddy/`](./deploy/caddy/) and [`deploy/nginx/`](./deploy/nginx/). When running behind a reverse proxy, configure `VERDOR_HUB_TRUSTED_PROXIES` (default `127.0.0.1/32,::1/128`) so rate limiters identify real client IPs; for Passkeys, serve over HTTPS and configure `VERDOR_HUB_WEBAUTHN_RP_ID` and `VERDOR_HUB_WEBAUTHN_RP_ORIGINS`.

### Option 2: One-Line Native Binary Installer

**macOS / Linux:**

```bash
curl -fsSL https://verdor.dev/install.sh | VERDOR_APP=hub bash
verdor-hub init-owner
verdor-hub serve
```

**Windows (PowerShell):**

```powershell
$env:VERDOR_APP="hub"; irm https://verdor.dev/install.ps1 | iex
```

---

## CLI Reference

Configuration precedence: `CLI Flags > VERDOR_HUB_* Env Vars > config.json > Secure Defaults`.

| Command | Description |
| --- | --- |
| `verdor-hub serve [--config <file>] [--data-dir <dir>] [--listen 127.0.0.1:8787]` | Start the single-port RPC, admin UI, and zero-knowledge relay server (default) |
| `verdor-hub init-owner [--data-dir <dir>]` | Initialize the single owner account |
| `verdor-hub token <list\|revoke>` | List or revoke `vhub_` relay center tokens |
| `verdor-hub node <list\|remove>` | Inspect or unbind registered `VerdorDaemon` nodes |
| `verdor-hub mfa <status\|reset>` | Inspect or emergency-reset MFA factors offline against local storage |
| `verdor-hub version` | Print version, commit hash, and Go runtime details |

---

## Project Structure

```text
VerdorHub/
├── cmd/verdor-hub/        # CLI entrypoint (serve / init-owner / token / node / mfa / version)
├── proto/verdor/hub/v1/   # Authoritative hub.proto schema (buf v2)
├── gen/verdor/hub/v1/     # Generated stubs via buf generate (do not hand-edit)
├── web/                   # React 19 + Vite admin console & OAuth2 PKCE frontend
├── internal/
│   ├── app/               # bamboo-base/application/v2 wiring & graceful shutdown
│   ├── transport/         # Single-port WSS-first router, h2c ConnectRPC, OAuth2 HTTP, JWT & rate limit
│   ├── relay/             # DaemonControlHub, TicketBroker & BlindPipe ciphertext relay
│   ├── auth/              # Registration policy, Argon2id, JWT, TOTP/Passkey MFA & refresh rotation
│   ├── token/             # vhub_ token issuance, SHA-256 verification & revocation
│   ├── directory/         # Node directory merge, unbinding & relay session coordination
│   ├── storage/           # SQLite / PostgreSQL dual drivers & versioned manual migrations
│   ├── webui/             # //go:embed all:dist embedded static assets & security headers
│   ├── config/            # JSON + VERDOR_HUB_* loader & 0700/0600 filesystem guards
│   └── contracts/         # Pure-stdlib domain entities, sentinel errors & interfaces
├── deploy/                # .env, config, Caddy & Nginx deployment examples
├── Dockerfile             # Multi-stage (Node 22 + Go 1.26 Alpine) zero-CGO unprivileged image
└── docker-compose.yml     # SQLite (default) & PostgreSQL profile compose stack
```

---

## Development & Verification

Prerequisites: **Go 1.26+**, **Node.js 22+**, **pnpm** (and **buf** when editing `.proto` files):

```bash
# 1. Lint & regenerate protocol stubs after proto changes
(cd proto && buf lint && buf generate)

# 2. Build embedded Web admin UI (outputs into internal/webui/dist)
pnpm --dir web install --frozen-lockfile
pnpm --dir web run typecheck
pnpm --dir web run build

# 3. Compile pure-Go zero-CGO binary
CGO_ENABLED=0 go build ./cmd/verdor-hub

# 4. Enforce zero-knowledge production dependency boundary
go list -deps ./cmd/verdor-hub | grep -E 'verdor/core/v1|flynn/noise|hashicorp/yamux|mattn/go-sqlite3' && exit 1 || true

# 5. Vet, race-checked test suite & GoDoc verification
go vet ./...
go test -race ./...
go doc ./...
```

---

## Verdor Ecosystem

| Repository | Description |
| --- | --- |
| **[VerdorDaemon](https://github.com/VerdorAI/VerdorDaemon)** | Pure-Go zero-CGO local host daemon & multi-harness kernel |
| **[VerdorDesktop](https://github.com/VerdorAI/VerdorDesktop)** | Electron 45 + React 19 desktop workbench & pure Web SPA |
| **[VerdorCLI](https://github.com/VerdorAI/VerdorCLI)** | Rust CLI, interactive REPL & full-screen TUI client |
| **[VerdorPlugins](https://github.com/VerdorAI/VerdorPlugins)** | Official plugin marketplace, reference templates & community registry |
| **[VerdorIndex](https://github.com/VerdorAI/VerdorIndex)** | `verdor.dev` portal, install scripts & multi-client update center |
| **[VerdorDocument](https://github.com/VerdorAI/VerdorDocument)** | Central engineering docs, architecture designs, runbooks & specs |

---

## Contributing, Security & License

- **Guardrails & Dependencies**: Review [AGENTS.md](./AGENTS.md), [ARCHITECTURE.md](./ARCHITECTURE.md), and the [VerdorHub Dependency Registry](https://github.com/VerdorAI/VerdorDocument/blob/master/engineering/spec/0014-stack-hub-library-registry.md).
- **Contributing**: See [CONTRIBUTING.md](https://github.com/VerdorAI/.github/blob/main/CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](https://github.com/VerdorAI/.github/blob/main/CODE_OF_CONDUCT.md).
- **Security**: Never disclose vulnerabilities publicly; follow [SECURITY.md](https://github.com/VerdorAI/.github/blob/main/SECURITY.md).
- **License**: Released under the [MIT License](https://github.com/VerdorAI/.github/blob/main/LICENSE).
