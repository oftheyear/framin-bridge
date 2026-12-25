# framin-bridge

A zero-dependency, single-file local HTTP bridge connecting [Framin Studio](https://framin.studio) to your locally installed AI CLIs (`claude`, `codex`, `opencode`, `agy`).

## Security Design

**What it does**
- Binds strictly to `127.0.0.1:4317` (never exposed to your LAN or the internet).
- Allows requests only from `https://framin.studio`, `https://www.framin.studio`, `http://127.0.0.1:5173`, and `http://localhost:5173`.
- Supports Chromium Private Network Access preflight (`Access-Control-Allow-Private-Network: true`).
- Requires a Bearer token (`>= 16` chars) verified with `crypto.timingSafeEqual` on every endpoint.
- Whitelists only `claude`, `codex`, `opencode`, and `agy`; validates optional model IDs with `/^[a-zA-Z0-9._:/-]{1,100}$/`; validates optional `effort` against `low`, `medium`, `high`; spawns with `shell: false`; and passes prompts strictly via `stdin`.
- Enforces a `max 1 concurrent /run` guard (returns HTTP `429` while another `/run` request is active).
- Stores daemon state in `~/.framin-bridge.json` with mode `0o600`.

**Per-provider isolation**
- `claude`: invoked with `--print --tools "" --strict-mcp-config` (text-only, no built-in tools or MCP servers).
- `codex`: invoked with `--sandbox read-only` inside an isolated empty sandbox directory (`os.tmpdir()/framin-bridge-sandbox`).
- `opencode` / `agy`: invoked in non-interactive mode inside an isolated empty sandbox directory (`os.tmpdir()/framin-bridge-sandbox`).

**What it never does**
- Never installs npm dependencies or bundles minified code.
- Never sends telemetry, analytics, or background network requests.
- Never enables autostart or modifies shell profiles.
- Never passes prompts as CLI arguments or uses a shell.
- Never exposes arbitrary command execution.

## Usage

Requires Node.js 20+.

```bash
# Start detached background daemon (exits immediately)
npx framin-bridge start --token=<your-16-plus-char-token>

# Check daemon status and detected CLIs
npx framin-bridge status

# Stop daemon and remove ~/.framin-bridge.json
npx framin-bridge stop
```

## Endpoints

- `GET /health` — Returns `{ ok, version, port, providers }` for installed whitelisted CLIs.
- `GET /models?provider=opencode|agy|codex` — Runs live model discovery (15s timeout, `shell: false`, empty sandbox dir). Returns `{ ok: true, models: string[] }` for `opencode`, and `{ ok: true, models: Array<{ id, label }> }` for `agy` (effort-collapsed `agy models`) and `codex` (`codex debug models`, falling back to `--bundled`). Returns `400` for any other provider.
- `POST /run` — Accepts `{ provider, model?, effort?, prompt }` (max 2 MB, max 1 concurrent `/run` request) and returns `{ ok, text, provider, model }`.

## Provenance Verification

Releases are published from GitHub Actions with npm provenance attestation:

```bash
npm audit signatures framin-bridge
```

## License

MIT © 2026 Madi Sapabekov / Framin Studio
