# framin-bridge

A zero-dependency, single-file local HTTP bridge connecting [Framin Studio](https://framin.studio) to your locally installed AI CLIs (`claude`, `codex`, and opt-in `opencode`, `agy`).

## Security Design

**What it does**
- Binds strictly to `127.0.0.1:4317` (never exposed to your LAN or the internet).
- Allows only production origins (`https://framin.studio`, `https://www.framin.studio`) by default; local dev origins (`http://localhost:*` / `http://127.0.0.1:*`) require `--allow-dev-origin`.
- Supports Chromium Private Network Access preflight (`Access-Control-Allow-Private-Network: true`) and emits `X-Framin-Bridge: 1` on `OPTIONS /health` and responses so startup probes never leak your Bearer token to another service occupying port `4317`.
- Requires a Bearer token (`>= 16` chars) verified with `crypto.timingSafeEqual` on every endpoint. Tokens can be supplied via `--token-stdin`, `FRAMIN_BRIDGE_TOKEN` env var, or `--token=<token>`.
- Enables only `claude` and `codex` by default; `opencode` and `agy` are disabled (returning HTTP `403`) unless explicitly opted in via `--allow-opencode`, `--allow-agy`, or `--providers=...`.
- Validates optional model IDs with `/^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,99}$/` (cannot start with `-`), validates optional `effort` against `low`, `medium`, `high`, spawns with `shell: false`, and passes prompts strictly via `stdin`.
- Creates a unique per-run temp directory (`os.tmpdir()/framin-bridge-*`) for each subprocess and removes it on exit/shutdown.
- Enforces `max 1 concurrent /run` and `max 1 concurrent /models` request (returning HTTP `429` while busy).
- Auto-shuts down after 2 hours of inactivity (resets on every authenticated request; configurable via `--idle-timeout-ms`).
- Verifies the listener on port `4317` responds as `framin-bridge` with a matching `pid` before calling `process.kill(state.pid)` during `stop`.
- Stores daemon state in `~/.framin-bridge.json` with mode `0o600`.

**Per-provider isolation (honest limitations)**
- `claude`: invoked with `--print --tools "" --strict-mcp-config --disable-slash-commands` (built-in tools, MCP servers, and slash commands disabled).
- `codex`: invoked with `--sandbox read-only` (blocks file writes; Codex can still read files accessible to your user account).
- `opencode`: disabled by default (opt in with `--allow-opencode`). When enabled, writes a deny-all `opencode.jsonc` into the per-run temp dir and sets `OPENCODE_PERMISSION={"*":"deny"}`, though actual tool sandboxing depends on your installed CLI version and config.
- `agy`: disabled by default (opt in with `--allow-agy`). Tool sandboxing depends on your installed CLI version and config.

**What it never does**
- Never installs npm dependencies or bundles minified code.
- Never sends telemetry, analytics, or background network requests.
- Never enables autostart or modifies shell profiles.
- Never passes prompts as CLI arguments or uses a shell.

## Usage

Requires Node.js 20+.

```bash
# Start detached background daemon (exits immediately)
npx framin-bridge@1.2.0 start --token=<your-16-plus-char-token>

# Prefer avoiding process-list visibility for tokens:
printf '%s' "$TOKEN" | npx framin-bridge@1.2.0 start --token-stdin
# or:
FRAMIN_BRIDGE_TOKEN="$TOKEN" npx framin-bridge@1.2.0 start

# Optional flags:
#   --allow-opencode              Enable OpenCode provider (opt-in)
#   --allow-agy                   Enable AGY provider (opt-in)
#   --providers=claude,codex      Explicit comma-separated provider list
#   --allow-dev-origin            Allow http://localhost:* and http://127.0.0.1:*
#   --idle-timeout-ms=<ms>        Idle shutdown timeout (default: 7200000 / 2h)

# Check daemon status and detected enabled CLIs
npx framin-bridge@1.2.0 status

# Stop daemon (verifies PID identity first) and remove ~/.framin-bridge.json
npx framin-bridge@1.2.0 stop
```

## Endpoints

- `OPTIONS /health` — Unauthenticated identity probe returning `X-Framin-Bridge: 1`.
- `GET /health` — Returns `{ ok, version, port, pid, enabledProviders, providers }` (`providers` contains only enabled + installed CLIs).
- `GET /models?provider=opencode|agy|codex` — Runs live model discovery (15s timeout, `shell: false`, max 1 concurrent request). Returns `403` for disabled providers, `429` if busy, and `400` for unsupported providers. Returns `{ ok: true, models: string[] }` for `opencode`, and `{ ok: true, models: Array<{ id, label }> }` for `agy` and `codex`.
- `POST /run` — Accepts `{ provider, model?, effort?, prompt }` (max 2 MB, max 1 concurrent `/run` request) and returns `{ ok, text, provider, model }`. Returns `403` for disabled providers.

## Provenance Verification

Releases are published from GitHub Actions with npm provenance attestation:

```bash
npm audit signatures framin-bridge
```

## License

MIT © 2026 Madi Sapabekov / Framin Studio
