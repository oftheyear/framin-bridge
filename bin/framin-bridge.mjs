#!/usr/bin/env node
/**
 * framin-bridge — Zero-dependency local HTTP bridge for Framin Studio.
 *
 * Exposes strictly 127.0.0.1:4317 with Origin allowlisting, constant-time Bearer
 * token auth, and shell-free stdin-only execution for whitelisted local CLIs
 * (claude, codex, gemini).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

export const VERSION = "1.0.0";
export const HOST = "127.0.0.1";
export const DEFAULT_PORT = 4317;
export const STATE_FILE = path.join(os.homedir(), ".framin-bridge.json");
export const SANDBOX_DIR = path.join(os.tmpdir(), "framin-bridge-sandbox");
export const MAX_BODY_BYTES = 2 * 1024 * 1024;
export const MAX_OUTPUT_BYTES = 4 * 1024 * 1024;
export const RUN_TIMEOUT_MS = 5 * 60 * 1000;
export const MIN_TOKEN_LENGTH = 16;

export const ALLOWED_ORIGINS = new Set([
  "https://framin.studio",
  "https://www.framin.studio",
  "http://127.0.0.1:5173",
  "http://localhost:5173",
]);

export const ALLOWED_PROVIDERS = new Set(["claude", "codex", "gemini"]);
export const MODEL_RE = /^[a-zA-Z0-9._:/-]{1,100}$/;

const SAFE_ENV_KEYS = [
  "PATH", "PATHEXT", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
  "TMPDIR", "TEMP", "TMP", "SystemRoot", "COMSPEC", "LANG", "LC_ALL",
  "TERM", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
];

function digest(value) {
  return crypto.createHash("sha256").update(value, "utf8").digest();
}

export function tokensMatch(expected, candidate) {
  if (typeof expected !== "string" || typeof candidate !== "string" || !expected) {
    return false;
  }
  return crypto.timingSafeEqual(digest(expected), digest(candidate));
}

function extractBearer(headerValue) {
  if (typeof headerValue !== "string") return "";
  const match = headerValue.match(/^Bearer\s+(\S+)$/i);
  return match ? match[1] : "";
}

function isExecutable(filePath) {
  try {
    fs.accessSync(filePath, process.platform === "win32" ? fs.constants.F_OK : fs.constants.X_OK);
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

/** Resolve a whitelisted CLI binary on PATH without invoking a shell. */
export function resolveCliBinary(command) {
  if (!ALLOWED_PROVIDERS.has(command)) return null;
  const pathEnv = process.env.PATH || "";
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  const exts = process.platform === "win32" ? [".exe", ".cmd", ".bat", ""] : [""];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, command + ext);
      if (isExecutable(candidate)) return candidate;
    }
  }
  return null;
}

/** Resolve a Windows npm .cmd shim to [node, script.js] so shell stays false. */
function resolveSpawnTarget(binaryPath, args) {
  if (process.platform === "win32" && /\.(cmd|bat)$/i.test(binaryPath)) {
    const content = fs.readFileSync(binaryPath, "utf8");
    const match = content.match(/"%dp0%\\([^"]+\.(?:cjs|mjs|js))"/i);
    if (match) {
      const scriptPath = path.resolve(path.dirname(binaryPath), match[1]);
      if (fs.existsSync(scriptPath)) {
        return { cmd: process.execPath, args: [scriptPath, ...args] };
      }
    }
    throw new Error("Unsupported Windows shim format; install a native executable.");
  }
  return { cmd: binaryPath, args };
}

export function detectProviders() {
  const out = [];
  for (const name of ALLOWED_PROVIDERS) {
    if (resolveCliBinary(name)) out.push(name);
  }
  return out;
}

function buildMinimalEnv() {
  const env = { NO_COLOR: "1", CI: "1" };
  for (const key of SAFE_ENV_KEYS) {
    if (process.env[key] !== undefined) env[key] = process.env[key];
  }
  return env;
}

export function buildCliArgs(provider, model) {
  if (provider === "claude") {
    const args = ["-p", "--tools", "", "--output-format", "text"];
    if (model) args.push("--model", model);
    return args;
  }
  if (provider === "codex") {
    const args = ["exec", "--sandbox", "read-only", "--skip-git-repo-check"];
    if (model) args.push("-m", model);
    args.push("-");
    return args;
  }
  // gemini
  const args = ["-p", "", "--sandbox", "--approval-mode", "plan"];
  if (model) args.push("-m", model);
  return args;
}

export function runCliProcess({ provider, model, prompt, timeoutMs = RUN_TIMEOUT_MS }) {
  return new Promise((resolve, reject) => {
    const binary = resolveCliBinary(provider);
    if (!binary) {
      const err = new Error(`CLI "${provider}" is not installed on PATH.`);
      err.status = 404;
      reject(err);
      return;
    }

    let target;
    try {
      target = resolveSpawnTarget(binary, buildCliArgs(provider, model));
    } catch (err) {
      err.status = 500;
      reject(err);
      return;
    }

    fs.mkdirSync(SANDBOX_DIR, { recursive: true });
    const child = spawn(target.cmd, target.args, {
      shell: false,
      cwd: SANDBOX_DIR,
      env: buildMinimalEnv(),
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });

    let stdout = "";
    let stderr = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill("SIGKILL");
      const err = new Error(`CLI "${provider}" timed out.`);
      err.status = 504;
      reject(err);
    }, timeoutMs);

    child.stdout.on("data", (chunk) => {
      if (stdout.length < MAX_OUTPUT_BYTES) stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      if (stderr.length < MAX_OUTPUT_BYTES) stderr += chunk.toString("utf8");
    });
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      err.status = 502;
      reject(err);
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (code !== 0) {
        const err = new Error(stderr.trim() || `CLI "${provider}" exited with code ${code}.`);
        err.status = 502;
        reject(err);
        return;
      }
      resolve({ text: stdout, provider, model: model || null });
    });

    child.stdin.on("error", () => {});
    child.stdin.end(prompt, "utf8");
  });
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": Buffer.byteLength(body, "utf8"),
    ...extraHeaders,
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        const err = new Error("Request body exceeds 2 MB limit.");
        err.status = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        const err = new Error("Request body must be valid JSON.");
        err.status = 400;
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

export function createBridgeServer({
  token,
  port = DEFAULT_PORT,
  allowedOrigins = ALLOWED_ORIGINS,
  runCli = runCliProcess,
  getProviders = detectProviders,
}) {
  if (!token || token.length < MIN_TOKEN_LENGTH) {
    throw new Error(`Bridge token must be at least ${MIN_TOKEN_LENGTH} characters.`);
  }

  let runInFlight = false;

  return http.createServer(async (req, res) => {
    const origin = req.headers.origin;
    const corsHeaders = { Vary: "Origin" };

    if (origin !== undefined) {
      if (!allowedOrigins.has(origin)) {
        sendJson(res, 403, { ok: false, error: "Origin not allowed." }, corsHeaders);
        return;
      }
      corsHeaders["Access-Control-Allow-Origin"] = origin;
    }

    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        ...corsHeaders,
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization",
        "Access-Control-Allow-Private-Network": "true",
        "Access-Control-Max-Age": "86400",
      });
      res.end();
      return;
    }

    const presented = extractBearer(req.headers.authorization);
    if (!tokensMatch(token, presented)) {
      sendJson(res, 401, { ok: false, error: "Unauthorized." }, corsHeaders);
      return;
    }

    const urlPath = (req.url || "/").split("?")[0];

    if (req.method === "GET" && urlPath === "/health") {
      sendJson(res, 200, { ok: true, version: VERSION, port, providers: getProviders() }, corsHeaders);
      return;
    }

    if (req.method === "POST" && urlPath === "/run") {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(res, err.status || 400, { ok: false, error: err.message }, corsHeaders);
        return;
      }

      const provider = typeof body?.provider === "string" ? body.provider.trim() : "";
      if (!ALLOWED_PROVIDERS.has(provider)) {
        sendJson(res, 400, { ok: false, error: "Unsupported provider." }, corsHeaders);
        return;
      }

      const hasModel = body?.model !== undefined && body?.model !== null && body?.model !== "";
      const model = hasModel ? (typeof body.model === "string" ? body.model.trim() : "") : "";
      if (hasModel && !MODEL_RE.test(model)) {
        sendJson(res, 400, { ok: false, error: "Invalid model identifier." }, corsHeaders);
        return;
      }

      const prompt = typeof body?.prompt === "string" ? body.prompt : "";
      if (!prompt.trim()) {
        sendJson(res, 400, { ok: false, error: "Prompt is required." }, corsHeaders);
        return;
      }

      if (runInFlight) {
        sendJson(res, 429, { ok: false, error: "Another request is already running" }, corsHeaders);
        return;
      }

      runInFlight = true;
      try {
        const result = await runCli({ provider, model: model || undefined, prompt });
        sendJson(res, 200, { ok: true, ...result }, corsHeaders);
      } catch (err) {
        sendJson(res, err.status || 502, { ok: false, error: err.message }, corsHeaders);
      } finally {
        runInFlight = false;
      }
      return;
    }

    sendJson(res, 404, { ok: false, error: "Not found." }, corsHeaders);
  });
}

function readState() {
  try {
    return JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
  } catch {
    return null;
  }
}

function removeState() {
  try {
    fs.unlinkSync(STATE_FILE);
  } catch {
    // ignore missing file
  }
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function checkHealth(token, port = DEFAULT_PORT) {
  try {
    const res = await fetch(`http://${HOST}:${port}/health`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(1500),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

async function stopDaemon({ quiet = false } = {}) {
  const state = readState();
  if (!state) {
    if (!quiet) console.log("framin-bridge is not running.");
    return;
  }
  if (isPidAlive(state.pid)) {
    try {
      process.kill(state.pid, "SIGTERM");
    } catch {
      // ignore race
    }
    for (let i = 0; i < 20 && isPidAlive(state.pid); i += 1) await sleep(100);
    if (isPidAlive(state.pid)) {
      try {
        process.kill(state.pid, "SIGKILL");
      } catch {
        // ignore race
      }
    }
  }
  removeState();
  if (!quiet) console.log(`Stopped framin-bridge (pid ${state.pid}).`);
}

function parseTokenArg(args) {
  for (let i = 0; i < args.length; i += 1) {
    if (args[i].startsWith("--token=")) return args[i].slice("--token=".length).trim();
    if (args[i] === "--token" && args[i + 1]) return args[i + 1].trim();
  }
  return "";
}

async function startDaemon(args) {
  const token = parseTokenArg(args);
  if (!token || token.length < MIN_TOKEN_LENGTH) {
    console.error(`Usage: framin-bridge start --token=<token> (at least ${MIN_TOKEN_LENGTH} chars)`);
    process.exit(1);
  }

  if (readState()) await stopDaemon({ quiet: true });

  const scriptPath = fileURLToPath(import.meta.url);
  const child = spawn(process.execPath, [scriptPath, "--serve"], {
    detached: true,
    stdio: "ignore",
    shell: false,
    cwd: os.tmpdir(),
    env: { ...process.env, FRAMIN_BRIDGE_TOKEN: token },
    windowsHide: true,
  });
  child.unref();

  const state = { pid: child.pid, port: DEFAULT_PORT, token, startedAt: new Date().toISOString() };
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), { mode: 0o600 });

  for (let i = 0; i < 30; i += 1) {
    const health = await checkHealth(token, DEFAULT_PORT);
    if (health?.ok) {
      const list = health.providers?.length ? health.providers.join(", ") : "none";
      console.log(`framin-bridge v${VERSION} running at http://${HOST}:${DEFAULT_PORT} (pid ${child.pid}) · CLIs: ${list}`);
      return;
    }
    await sleep(100);
  }

  console.error(`framin-bridge failed to start on http://${HOST}:${DEFAULT_PORT}.`);
  await stopDaemon({ quiet: true });
  process.exit(1);
}

async function showStatus() {
  const state = readState();
  if (!state) {
    console.log("framin-bridge: stopped");
    return;
  }
  const alive = isPidAlive(state.pid);
  const health = alive ? await checkHealth(state.token, state.port || DEFAULT_PORT) : null;
  if (alive && health?.ok) {
    const list = health.providers?.length ? health.providers.join(", ") : "none";
    console.log(`framin-bridge: running (pid ${state.pid}, port ${state.port || DEFAULT_PORT}, CLIs: ${list})`);
    return;
  }
  console.log(`framin-bridge: stale state file (pid ${state.pid} not responding)`);
}

function runServer() {
  const token = process.env.FRAMIN_BRIDGE_TOKEN || "";
  delete process.env.FRAMIN_BRIDGE_TOKEN;
  const server = createBridgeServer({ token, port: DEFAULT_PORT });
  server.listen(DEFAULT_PORT, HOST);
  const shutdown = () => server.close(() => process.exit(0));
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  if (command === "--serve") {
    runServer();
  } else if (command === "start") {
    await startDaemon(rest);
  } else if (command === "stop") {
    await stopDaemon();
  } else if (command === "status") {
    await showStatus();
  } else {
    console.log("Usage: framin-bridge <start --token=<token> | stop | status>");
    process.exit(command ? 1 : 0);
  }
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isEntrypoint) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
