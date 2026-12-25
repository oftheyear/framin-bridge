# framin-bridge

A zero-dependency, single-file local HTTP bridge connecting [Framin Studio](https://framin.studio) to your locally installed AI CLIs (`claude`, `codex`, `gemini`).

## Security Design

**What it does**
- Binds strictly to `127.0.0.1:4317` (never exposed to your LAN or the internet).
- Allows requests only from `https://framin.studio`, `https://www.framin.studio`, `http://127.0.0.1:5173`, and `http://localhost:5173`.
- Supports Chromium Private Network Access preflight (`Access-Control-Allow-Private-Network: true`).
- Requires a Bearer token (`>= 16` chars) verified with `crypto.timingSafeEqual` on every endpoint.
- Whitelists only `claude`, `codex`, and `gemini`, validates optional model IDs with `/^[a-zA-Z0-9._:/-]{1,100}$/`, spawns with `shell: false` in `os.tmpdir()`, passes prompts strictly via `stdin`, and runs in text-only non-interactive mode.
- Stores daemon state in `~/.framin-bridge.json` with mode `0o600`.

**What it never does**
- Never installs npm dependencies or bundles minified code.
- Never sends telemetry, analytics, or background network requests.
- Never enables autostart or modifies shell profiles.
- Never passes prompts as CLI arguments or uses a shell.
- Never exposes filesystem tools or arbitrary command execution.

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
- `POST /run` — Accepts `{ provider, model?, prompt }` (max 2 MB) and returns `{ ok, text, provider, model }`.

## Provenance Verification

Releases are published from GitHub Actions with npm provenance attestation:

```bash
npm audit signatures framin-bridge
```

## License

MIT © 2026 Madi Sapabekov / Framin Studio
