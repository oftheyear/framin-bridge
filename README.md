# framin-bridge

A zero-dependency, single-file local HTTP bridge connecting [Framin Studio](https://framin.studio) to your locally installed AI CLIs (`claude` enabled by default; `codex`, `opencode`, and `agy` opt-in).

## Security Design

**What it does**
- Binds strictly to `127.0.0.1:4317` (never exposed to your LAN or the internet).
- Validates the `Host` header on every request (allows only `127.0.0.1:4317` and `localhost:4317`; rejects anything else with HTTP `403` to block DNS rebinding).
- Allows only production origins (`https://framin.studio`, `https://www.framin.studio`) by default; local dev origins (`http://localhost:*` / `http://127.0.0.1:*`) require `--allow-dev-origin`.
- Supports Chromium Private Network Access preflight (`Access-Control-Allow-Private-Network: true`) and emits `X-Framin-Bridge: 1` on `OPTIONS /health` and responses. `start`, `status`, and `stop` never send your Bearer token unless `OPTIONS /health` returns `X-Framin-Bridge: 1`.
- Requires a Bearer token (`>= 16` chars) verified with `crypto.timingSafeEqual` on every endpoint. Valid tokens are checked before rate limiting and can never be locked out; repeated invalid `Authorization` headers are rate limited (`20` failures / `60s` → HTTP `429` with `Retry-After: 60`), while requests without an `Authorization` header do not count toward lockout.
- Recommended token delivery: `--token-stdin` or `FRAMIN_BRIDGE_TOKEN` env var (avoids shell history and process-list exposure).
- Spawns the detached daemon with a minimal allowlisted env (`SAFE_ENV_KEYS` + `FRAMIN_BRIDGE_TOKEN`) instead of inheriting the full parent environment.
- Enables only `claude` by default; `codex`, `opencode`, and `agy` are disabled (returning HTTP `403`) unless explicitly opted in via `--allow-codex`, `--allow-opencode`, `--allow-agy`, or `--providers=...`.
- Validates optional model IDs with `/^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,99}$/` (cannot start with `-`), validates optional `effort` against `low`, `medium`, `high`, spawns with `shell: false`, and passes prompts strictly via `stdin`.
- Creates a unique per-run temp directory (`os.tmpdir()/framin-bridge-*`) for each subprocess, strictly caps buffered stdout/stderr at `MAX_OUTPUT_BYTES` (4 MB), terminates full process trees/groups on timeout or shutdown (`taskkill /T /F` on Windows; detached process-group `SIGKILL` on macOS/Linux), and removes all temp dirs on exit/shutdown.
- Enforces `max 1 concurrent /run` and `max 1 concurrent /models` request (returning HTTP `429` while busy).
- Auto-shuts down after 2 hours of inactivity (resets on every authenticated request; configurable via `--idle-timeout-ms`).
- Verifies startup health returns `pid === child.pid` before declaring the daemon ready, uses authenticated `POST /shutdown` (which kills any active child CLI before removing temp dirs and exiting), and preserves `~/.framin-bridge.json` if `stop` cannot confirm exit.
- Stores daemon state in `~/.framin-bridge.json` with mode `0o600` (enforced via `fs.chmodSync` on macOS/Linux).

**Per-provider isolation (honest limitations)**
- `claude` (enabled by default): invoked with `--print --tools "" --strict-mcp-config --disable-slash-commands`, `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1`, and `CLAUDE_CODE_DISABLE_CLAUDE_MDS=1` (built-in tools, MCP servers, slash commands, `@path` file mentions, and global `CLAUDE.md` loading disabled).
- `codex` (opt-in via `--allow-codex`): invoked with `--sandbox read-only` (blocks file writes; Codex can still read files accessible to your user account).
- `opencode` (opt-in via `--allow-opencode`): writes a deny-all `opencode.jsonc` into the per-run temp dir and sets `OPENCODE_PERMISSION={"*":"deny"}`, though actual tool sandboxing depends on your installed CLI version and config.
- `agy` (opt-in via `--allow-agy`): invoked with `--sandbox` (terminal sandbox restrictions enabled), though exact tool sandboxing depends on your installed CLI version and config.

**What it never does**
- Never installs npm dependencies or bundles minified code.
- Never sends telemetry, analytics, or background network requests.
- Never enables autostart or modifies shell profiles.
- Never passes prompts as CLI arguments or uses a shell.

## Usage

Requires Node.js 20+.

```bash
# Recommended (bash/zsh): pass token via env var or stdin to avoid shell history
printf '%s' "$TOKEN" | npx framin-bridge@1.2.2 start --token-stdin
# or:
FRAMIN_BRIDGE_TOKEN="$TOKEN" npx framin-bridge@1.2.2 start
```

```powershell
# Recommended (PowerShell): avoid saving token in shell history
$env:FRAMIN_BRIDGE_TOKEN = Read-Host "Bridge token"
npx framin-bridge@1.2.2 start
Remove-Item Env:FRAMIN_BRIDGE_TOKEN
```

```bash
# Legacy flag (still supported, visible in shell history/process list):
npx framin-bridge@1.2.2 start --token=<your-16-plus-char-token>

# Optional flags:
#   --allow-codex                 Enable Codex provider (opt-in, read-only file access)
#   --allow-opencode              Enable OpenCode provider (opt-in)
#   --allow-agy                   Enable AGY provider (opt-in, runs with --sandbox)
#   --providers=claude,codex      Explicit comma-separated provider list
#   --allow-dev-origin            Allow http://localhost:* and http://127.0.0.1:*
#   --idle-timeout-ms=<ms>        Idle shutdown timeout (default: 7200000 / 2h)

# Check daemon status and detected enabled CLIs
npx framin-bridge@1.2.2 status

# Cleanly shut down daemon (uses POST /shutdown) and remove temp dirs / state file
npx framin-bridge@1.2.2 stop
```

## Endpoints

- `OPTIONS /health` — Unauthenticated identity probe (requires valid `Host`) returning `X-Framin-Bridge: 1`.
- `GET /health` — Returns `{ ok, version, port, pid, enabledProviders, providers }` (`providers` contains only enabled + installed CLIs).
- `GET /models?provider=opencode|agy|codex` — Runs live model discovery (15s timeout, `shell: false`, max 1 concurrent request). Returns `403` for disabled providers, `429` if busy, and `400` for unsupported providers. Returns `{ ok: true, models: string[] }` for `opencode`, and `{ ok: true, models: Array<{ id, label }> }` for `agy` and `codex`.
- `POST /run` — Accepts `{ provider, model?, effort?, prompt }` (max 2 MB, max 1 concurrent `/run` request) and returns `{ ok, text, provider, model }`. Returns `403` for disabled providers.
- `POST /shutdown` — Authenticated clean shutdown: terminates any active child CLI, removes all per-run temp directories, responds `200 { ok: true }`, deletes `~/.framin-bridge.json`, and exits.

## Provenance Verification

Releases are published from GitHub Actions with npm provenance attestation:

```bash
npm audit signatures framin-bridge
```

## License

MIT © 2026 Madi Sapabekov / Framin Studio
