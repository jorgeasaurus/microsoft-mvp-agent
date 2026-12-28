# microsoft-mvp-agent

Type-safe shared core, CLI (`mvp`), stdio MCP server (`mvp-mcp`), and Agent Skill (`skills/microsoft-mvp/SKILL.md`) for the Microsoft MVP portal (`https://mvp.microsoft.com/` / `https://mavenapi-prod.microsoft.com/api/`).

> **Note:** The Microsoft MVP API is undocumented and has no sandbox environment. Every mutating command defaults to dry-run preview and requires explicit confirmation (`--confirm` / `confirm: true`), validates against live `SiteContent` taxonomies + SPA form rules, checks for duplicates, respects `editable`/`deletable` portal flags, and verifies every write via read-after-write `GET /api/Activities/{id}`.

## Quick Start

```bash
npm install
npm run build
```

### Authenticate (macOS Keychain · Windows DPAPI · Linux Secret Service)

Entra ID restricts the MVP SPA app registration (`e83f495c-dfa2-48e2-b1d9-3680b16e74e4`) to `redirect_uri=https://mvp.microsoft.com` and enforces a fixed 24-hour maximum lifetime on SPA refresh tokens (`AADSTS700084`).

Sessions are stored securely using your OS credential store (macOS Keychain, Windows DPAPI `ProtectedData::CurrentUser`, or Linux `secret-tool`) — never plaintext files or shell args.

```bash
# Recommended (macOS, Windows, Linux): opens local Edge/Chrome and auto-captures #code=... via CDP
mvp auth login

# Fallback: opens default browser and prompts to paste redirect URL
mvp auth login --manual

# Check OS credential store state (never prints tokens; exit code 3 if re-auth required)
mvp auth status
```

#### Windows PowerShell Setup

```powershell
cd C:\Code\microsoft-mvp-agent
npm install
npm run build
npm link

# Zero-paste Edge/Chrome CDP login -> Windows DPAPI (%LOCALAPPDATA%\microsoft-mvp-agent\)
mvp auth login
mvp auth status

# Link the Agent Skill on Windows (directory junction works without admin privileges)
New-Item -ItemType Junction -Path "$env:USERPROFILE\.claude\skills\microsoft-mvp" -Target "$PWD\skills\microsoft-mvp"
New-Item -ItemType Junction -Path "$env:USERPROFILE\.agents\skills\microsoft-mvp" -Target "$PWD\skills\microsoft-mvp"
New-Item -ItemType Junction -Path "$env:USERPROFILE\.codex\skills\microsoft-mvp" -Target "$PWD\skills\microsoft-mvp"
```

## CLI Usage (`mvp`)

Exit codes: `0` OK, `2` validation/input error, `3` auth missing/expired, `4` API/runtime error.

```bash
mvp metadata [--type "Blog"]
mvp profile
mvp search --query "Entra" --from 2026-09-01 --limit 50
mvp get 123456
mvp validate --file draft.json
mvp plan --file drafts.json
mvp create --file draft.json            # dry-run preview + duplicate check
mvp create --file draft.json --confirm  # POST + GET read-after-write verify
mvp update 123456 --file patch.json     # editable guard + field diff preview
mvp delete 123456                       # deletable guard + preview
mvp high-impact list
mvp high-impact set 123456 true         # preview
```

## MCP Server (`mvp-mcp`)

Register `node /path/to/microsoft-mvp-agent/dist/mcp/server.js` as a stdio MCP server. Read tools carry `readOnlyHint: true`; mutating tools default to `confirm: false` (dry-run).

Verify with MCP Inspector:

```bash
npm run inspect:mcp
```

## Agent Skill

Install or symlink `skills/microsoft-mvp/` into your agent's skills directory (Claude Code, Codex, Antigravity, T3 Code). Override default editorial rules optionally via `~/.config/microsoft-mvp/editorial.md` or `./.mvp-editorial.md`.

## Hosting on Vercel (Remote Streamable HTTP MCP)

Deploy the stateless Streamable HTTP MCP server (`/mcp` → `api/mcp.ts`) + encrypted Upstash Redis session store (`AES-256-GCM`, 24h TTL matching Entra's SPA refresh limit) + remote auth endpoints (`/api/auth/push` and fallback `/login`):

1. **Provision Upstash Redis** on Vercel (Vercel Dashboard → Storage → Upstash Redis), which populates `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` (or `KV_REST_API_URL` / `KV_REST_API_TOKEN`).
2. **Generate and set Vercel environment variables:**
   ```bash
   # Bearer key protecting /mcp, /api/auth/push, and /login POST actions
   openssl rand -hex 32   # -> MCP_API_KEY
   # 32-byte AES-256-GCM key for encrypting sessions at rest in Redis
   openssl rand -hex 32   # -> SESSION_ENCRYPTION_KEY
   # Optional: keep remote deletes disabled (default: false)
   # ALLOW_REMOTE_DELETE=false
   ```
   **Rotating `MCP_API_KEY`:** For planned zero-downtime rotation, set `MCP_API_KEY_PREVIOUS` (minimum 32 bytes when set) to the old key and `MCP_API_KEY` to the new key, redeploy production from `main`, update clients, then remove `MCP_API_KEY_PREVIOUS` and redeploy. For compromise or incident rotation, replace `MCP_API_KEY` immediately and do **not** set `MCP_API_KEY_PREVIOUS`.
3. **Deploy:**
   ```bash
   vercel --prod
   ```
4. **Authenticate locally (1-step zero-paste login + push):**
   ```bash
   # macOS / Linux
   export MVP_REMOTE_URL="https://<your-app>.vercel.app"
   export MVP_REMOTE_API_KEY="<your-MCP_API_KEY>"
   mvp auth login --push

   # Windows (PowerShell)
   $env:MVP_REMOTE_URL = "https://<your-app>.vercel.app"
   $env:MVP_REMOTE_API_KEY = "<your-MCP_API_KEY>"
   mvp auth login --push
   ```
   When away from your Mac, open `https://<your-app>.vercel.app/login` as a protected browser fallback.
5. **Connect remote MCP clients** to `https://<your-app>.vercel.app/mcp` with header `Authorization: Bearer <MCP_API_KEY>`:
   ```bash
   claude mcp add --transport http microsoft-mvp https://<your-app>.vercel.app/mcp \
     --header "Authorization: Bearer <MCP_API_KEY>"
   ```
