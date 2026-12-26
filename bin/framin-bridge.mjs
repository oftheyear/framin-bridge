#!/usr/bin/env node
/**
 * framin-bridge — Zero-dependency local HTTP bridge for Framin Studio.
 *
 * Exposes strictly 127.0.0.1:4317 with Origin allowlisting, constant-time Bearer
 * token auth, and shell-free stdin-only execution for whitelisted local CLIs
 * (claude, codex, opencode, agy).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

export const VERSION = "1.2.3";
export const HOST = "127.0.0.1";
export const DEFAULT_PORT = 4317;
export const STATE_FILE = path.join(os.homedir(), ".framin-bridge.json");
export const MAX_BODY_BYTES = 2 * 1024 * 1024;
export const MAX_OUTPUT_BYTES = 4 * 1024 * 1024;
export const RUN_TIMEOUT_MS = 5 * 60 * 1000;
export const MODELS_TIMEOUT_MS = 15_000;
export const DEFAULT_IDLE_TIMEOUT_MS = 2 * 60 * 60 * 1000;
export const AUTH_RATE_LIMIT_MAX_FAILURES = 20;
export const AUTH_RATE_LIMIT_WINDOW_MS = 60_000;
export const MIN_TOKEN_LENGTH = 16;
export const BRIDGE_HEADER_NAME = "X-Framin-Bridge";
export const BRIDGE_HEADER_VALUE = "1";

export const ALLOWED_ORIGINS = new Set([
  "https://framin.studio",
  "https://www.framin.studio",
]);
const DEV_ORIGIN_RE = /^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d{1,5})?$/;

export const ALLOWED_PROVIDERS = new Set(["claude", "codex", "opencode", "agy"]);
export const DEFAULT_ENABLED_PROVIDERS = new Set(["claude"]);
export const MODEL_LIST_PROVIDERS = new Set(["opencode", "agy", "codex"]);
export const ALLOWED_EFFORTS = new Set(["low", "medium", "high"]);
export const MODEL_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,99}$/;

export const OPENCODE_DENY_CONFIG =
  JSON.stringify(
    {
      $schema: "https://opencode.ai/config.json",
      permission: { "*": "deny" },
    },
    null,
    2
  ) + "\n";

const activeTempDirs = new Set();

export function isOriginAllowed(
  origin,
  { allowedOrigins = ALLOWED_ORIGINS, allowDevOrigin = false } = {}
) {
  if (allowedOrigins.has(origin)) return true;
  if (allowDevOrigin && DEV_ORIGIN_RE.test(origin)) return true;
  return false;
}

export function createSandboxDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "framin-bridge-"));
  activeTempDirs.add(dir);
  return dir;
}

export function cleanupSandboxDir(dir) {
  if (!dir) return;
  activeTempDirs.delete(dir);
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // ignore transient Windows lock errors during process teardown
  }
}

export function cleanupAllSandboxDirs() {
  for (const dir of [...activeTempDirs]) {
    cleanupSandboxDir(dir);
  }
}

export function prepareOpenCodeSandbox(dir) {
  const configPath = path.join(dir, "opencode.jsonc");
  fs.writeFileSync(configPath, OPENCODE_DENY_CONFIG, { encoding: "utf8", mode: 0o600 });
  return configPath;
}

export function isAllowedHostHeader(hostHeader, port = DEFAULT_PORT) {
  if (typeof hostHeader !== "string") return false;
  const host = hostHeader.trim().toLowerCase();
  return host === `127.0.0.1:${port}` || host === `localhost:${port}`;
}

export function appendBoundedOutput(chunks, totalBytes, chunk, maxBytes = MAX_OUTPUT_BYTES) {
  if (totalBytes >= maxBytes) return totalBytes;
  const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
  const remaining = maxBytes - totalBytes;
  if (buf.length <= remaining) {
    chunks.push(buf);
    return totalBytes + buf.length;
  }
  chunks.push(buf.subarray(0, remaining));
  return maxBytes;
}

const activeChildren = new Set();

export function registerActiveChild(child) {
  if (child) activeChildren.add(child);
}

export function unregisterActiveChild(child) {
  if (child) activeChildren.delete(child);
}

export function terminateActiveChildren() {
  for (const child of [...activeChildren]) {
    activeChildren.delete(child);
    killChildProcessTree(child);
  }
}

export function killChildProcessTree(child) {
  if (!child || !child.pid) return;
  if (process.platform === "win32") {
    try {
      const killer = spawn("taskkill", ["/PID", String(child.pid), "/T", "/F"], {
        shell: false,
        stdio: "ignore",
        windowsHide: true,
      });
      killer.on("error", () => {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
      });
      killer.unref?.();
      return;
    } catch {
      // fall through to direct kill
    }
  } else {
    try {
      process.kill(-child.pid, "SIGKILL");
      return;
    } catch {
      // fall through to direct kill
    }
  }
  try {
    child.kill("SIGKILL");
  } catch {
    // ignore
  }
}

export function disabledProviderMessage(provider) {
  if (provider === "codex") {
    return 'Provider "codex" is disabled by default. Restart framin-bridge with --allow-codex (or --providers=...,codex) to opt in.';
  }
  if (provider === "opencode") {
    return 'Provider "opencode" is disabled by default. Restart framin-bridge with --allow-opencode (or --providers=...,opencode) to opt in.';
  }
  if (provider === "agy") {
    return 'Provider "agy" is disabled by default. Restart framin-bridge with --allow-agy (or --providers=...,agy) to opt in.';
  }
  return `Provider "${provider}" is disabled. Restart framin-bridge with --providers=...,${provider} to enable it.`;
}

const ANSI_ESCAPE_RE =
  /\u001B(?:\[[0-?]*[ -/]*[@-~]|\][^\u0007]*(?:\u0007|\u001B\\)|[@-Z\\-_])/g;
const OPENCODE_MODEL_ID_RE =
  /^[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9][A-Za-z0-9._:+/-]*$/;
const OPENCODE_MODEL_FILE_EXT_RE =
  /\.(?:tsx?|jsx?|mjs|cjs|json|md|log|txt|exe|cmd|bat)$/i;
const AGY_MODEL_EFFORT_SUFFIX_RE = /-(?:none|low|medium|high|xhigh|max)$/i;
const AGY_LABEL_EFFORT_SUFFIX_RE = /\s*\((?:none|low|medium|high|xhigh|extra|max)\)\s*$/i;
const CODEX_INTERNAL_MODEL_SLUGS = new Set(["codex-auto-review", "gpt-reserve"]);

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

/** Resolve a Windows npm .cmd shim to [node, script.js] or a native .exe so shell stays false. */
function resolveSpawnTarget(binaryPath, args) {
  if (process.platform === "win32" && /\.(cmd|bat)$/i.test(binaryPath)) {
    const content = fs.readFileSync(binaryPath, "utf8");
    const shimDir = path.dirname(binaryPath);
    const jsMatch = content.match(
      /["']?(?:%dp0%|%~dp0)[\\/]+([^"'\r\n]+?\.(?:cjs|mjs|js))["']?/i
    );
    if (jsMatch?.[1]) {
      const scriptPath = path.resolve(shimDir, jsMatch[1]);
      if (fs.existsSync(scriptPath)) {
        return { cmd: process.execPath, args: [scriptPath, ...args] };
      }
    }
    const exeMatches = content.matchAll(
      /["']?(?:%dp0%|%~dp0)[\\/]+([^"'\r\n]+?\.exe)["']?/gi
    );
    for (const m of exeMatches) {
      const relExe = m[1];
      if (!relExe || /(?:^|[\\/])node\.exe$/i.test(relExe)) continue;
      const exePath = path.resolve(shimDir, relExe);
      if (fs.existsSync(exePath)) {
        return { cmd: exePath, args };
      }
    }
    throw new Error("Unsupported Windows shim format; install a native executable.");
  }
  return { cmd: binaryPath, args };
}

export function detectProviders(enabledProviders = DEFAULT_ENABLED_PROVIDERS) {
  const out = [];
  for (const name of ALLOWED_PROVIDERS) {
    if (!enabledProviders.has(name)) continue;
    if (resolveCliBinary(name)) out.push(name);
  }
  return out;
}

export function buildDaemonEnv(token, sourceEnv = process.env) {
  const env = { NO_COLOR: "1", CI: "1", FRAMIN_BRIDGE_TOKEN: token };
  for (const key of SAFE_ENV_KEYS) {
    if (sourceEnv[key] !== undefined) env[key] = sourceEnv[key];
  }
  return env;
}

export function buildMinimalEnv(provider) {
  const env = { NO_COLOR: "1", CI: "1" };
  for (const key of SAFE_ENV_KEYS) {
    if (process.env[key] !== undefined) env[key] = process.env[key];
  }
  if (provider === "claude") {
    env.CLAUDE_CODE_DISABLE_FILE_MENTIONS = "1";
    env.CLAUDE_CODE_DISABLE_CLAUDE_MDS = "1";
  }
  if (provider === "opencode") {
    env.OPENCODE_PERMISSION = '{"*":"deny"}';
  }
  return env;
}

export function buildCliArgs(provider, model, effort) {
  if (provider === "claude") {
    const args = [
      "--print",
      "--tools",
      "",
      "--strict-mcp-config",
      "--disable-slash-commands",
      "--output-format",
      "text",
    ];
    if (effort) args.push("--effort", effort);
    if (model) args.push("--model", model);
    return args;
  }
  if (provider === "codex") {
    const args = ["exec", "--sandbox", "read-only", "--skip-git-repo-check"];
    if (model) args.push("--model", model);
    args.push("-");
    return args;
  }
  if (provider === "opencode") {
    const args = ["run", "--format", "json"];
    if (model) args.push("--model", model);
    return args;
  }
  if (provider === "agy") {
    const args = [
      "--sandbox",
      "--input-format",
      "stream-json",
      "--output-format",
      "stream-json",
      "--disable-slash-commands",
    ];
    if (effort) args.push("--effort", effort);
    if (model) args.push("--model", model);
    return args;
  }
  throw new Error(`Unsupported provider: ${provider}`);
}

export function buildCliStdin(provider, prompt) {
  if (provider === "agy") {
    return `${JSON.stringify({ event: "user", message: { content: prompt } })}\n`;
  }
  return prompt;
}

export function extractCliOutput(provider, stdout) {
  if (provider === "opencode") {
    const parts = [];
    for (const rawLine of stdout.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      try {
        const ev = JSON.parse(line);
        if (typeof ev?.text === "string") parts.push(ev.text);
        if (typeof ev?.part?.text === "string") parts.push(ev.part.text);
      } catch {
        // ignore non-JSON line
      }
    }
    return { text: parts.join("\n").trim() || stdout.trim() };
  }

  if (provider === "agy") {
    let result = null;
    let streamError;
    for (const rawLine of stdout.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || !line.startsWith("{")) continue;
      try {
        const ev = JSON.parse(line);
        if (ev?.event === "result") {
          result = ev.result && typeof ev.result === "object" ? ev.result : ev;
        } else if (ev?.event === "error") {
          const msg =
            typeof ev.error === "string"
              ? ev.error.trim()
              : typeof ev.error?.message === "string"
                ? ev.error.message.trim()
                : typeof ev.message === "string"
                  ? ev.message.trim()
                  : "";
          if (msg) streamError = msg;
        }
      } catch {
        // ignore non-JSON line
      }
    }
    if (result) {
      const status = typeof result.status === "string" ? result.status.trim() : "";
      const errText =
        typeof result.error === "string"
          ? result.error.trim()
          : typeof result.error?.message === "string"
            ? result.error.message.trim()
            : "";
      if (status && status.toUpperCase() !== "SUCCESS") {
        const fallback = typeof result.response === "string" ? result.response.trim() : "";
        return {
          text: "",
          error: errText || fallback || streamError || `AGY stopped with status "${status}".`,
        };
      }
      if (errText) {
        return { text: "", error: errText };
      }
      const text =
        typeof result.response === "string"
          ? result.response.trim()
          : typeof result.text === "string"
            ? result.text.trim()
            : "";
      return { text: text || stdout.trim() };
    }
    if (streamError) {
      return { text: "", error: streamError };
    }
    return { text: stdout.trim() };
  }

  return { text: stdout };
}

export function parseOpenCodeModelsOutput(stdout) {
  const seen = new Set();
  const models = [];

  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.replace(ANSI_ESCAPE_RE, "").trim();
    if (!line) continue;

    const token = line.split(/\s+/)[0] || "";
    if (!OPENCODE_MODEL_ID_RE.test(token)) continue;
    if (OPENCODE_MODEL_FILE_EXT_RE.test(token)) continue;
    if (seen.has(token)) continue;

    seen.add(token);
    models.push(token);
  }

  return models;
}

export function parseAgyModelsOutput(stdout) {
  const seenRaw = new Set();
  const parsed = [];

  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.replace(ANSI_ESCAPE_RE, "").trim();
    if (!line || line.endsWith("...") || /^(fetching|usage|error|available)/i.test(line)) {
      continue;
    }

    let id = "";
    let label = "";

    const tabIdx = line.indexOf("\t");
    if (tabIdx > 0) {
      id = line.slice(0, tabIdx).trim();
      label = line.slice(tabIdx + 1).trim();
    } else {
      const multiSpace = line.match(/^([a-zA-Z0-9._:/-]+)\s{2,}(.+)$/);
      if (multiSpace) {
        id = multiSpace[1].trim();
        label = multiSpace[2].trim();
      } else if (/^[a-zA-Z0-9._:/-]+$/.test(line) && /[-/.]/.test(line)) {
        id = line;
        label = line;
      }
    }

    if (!id || /\s/.test(id) || seenRaw.has(id)) continue;
    seenRaw.add(id);
    parsed.push({ id, label: label || id });
  }

  const seenCollapsed = new Set();
  const collapsed = [];
  for (const m of parsed) {
    const trimmed = m.id.trim();
    const base = trimmed.replace(AGY_MODEL_EFFORT_SUFFIX_RE, "");
    const id = base || trimmed;
    if (!id || seenCollapsed.has(id)) continue;
    seenCollapsed.add(id);
    const label = m.label.replace(AGY_LABEL_EFFORT_SUFFIX_RE, "").trim() || id;
    collapsed.push({ id, label });
  }

  return collapsed;
}

export function parseCodexModelsPayload(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return [];

  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    const start = trimmed.indexOf("{");
    const end = trimmed.lastIndexOf("}");
    if (start < 0 || end <= start) return [];
    try {
      parsed = JSON.parse(trimmed.slice(start, end + 1));
    } catch {
      return [];
    }
  }

  const list =
    parsed && typeof parsed === "object" && Array.isArray(parsed.models)
      ? parsed.models
      : [];

  const seen = new Set();
  const models = [];
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const slug = typeof item.slug === "string" ? item.slug.trim() : "";
    if (!slug || seen.has(slug)) continue;
    if (item.visibility !== "list") continue;
    if (CODEX_INTERNAL_MODEL_SLUGS.has(slug.toLowerCase())) continue;
    seen.add(slug);
    const displayName =
      typeof item.display_name === "string" ? item.display_name.trim() : "";
    models.push({ id: slug, label: displayName || slug });
  }

  return models;
}

function runCliSubcommand(provider, args, timeoutMs = MODELS_TIMEOUT_MS) {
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
      target = resolveSpawnTarget(binary, args);
    } catch (err) {
      err.status = 500;
      reject(err);
      return;
    }

    const runDir = createSandboxDir();
    if (provider === "opencode") {
      prepareOpenCodeSandbox(runDir);
    }
    const child = spawn(target.cmd, target.args, {
      shell: false,
      cwd: runDir,
      env: buildMinimalEnv(provider),
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      ...(process.platform !== "win32" ? { detached: true } : {}),
    });
    registerActiveChild(child);

    const stdoutChunks = [];
    const stderrChunks = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      unregisterActiveChild(child);
      killChildProcessTree(child);
      cleanupSandboxDir(runDir);
      const err = new Error(`CLI "${provider}" ${args.join(" ")} command timed out.`);
      err.status = 504;
      reject(err);
    }, timeoutMs);

    child.stdout.on("data", (chunk) => {
      stdoutBytes = appendBoundedOutput(stdoutChunks, stdoutBytes, chunk);
    });
    child.stderr.on("data", (chunk) => {
      stderrBytes = appendBoundedOutput(stderrChunks, stderrBytes, chunk);
    });
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      unregisterActiveChild(child);
      cleanupSandboxDir(runDir);
      err.status = 502;
      reject(err);
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      unregisterActiveChild(child);
      cleanupSandboxDir(runDir);
      const stdout = Buffer.concat(stdoutChunks).toString("utf8");
      const stderr = Buffer.concat(stderrChunks).toString("utf8");
      if (code !== 0) {
        const err = new Error(stderr.trim() || `CLI "${provider}" exited with code ${code}.`);
        err.status = 502;
        reject(err);
        return;
      }
      resolve(stdout);
    });

    child.stdin.on("error", () => {});
    child.stdin.end();
  });
}

export async function listOpenCodeModels({ timeoutMs = MODELS_TIMEOUT_MS } = {}) {
  const stdout = await runCliSubcommand("opencode", ["models"], timeoutMs);
  return parseOpenCodeModelsOutput(stdout);
}

export async function listAgyModels({ timeoutMs = MODELS_TIMEOUT_MS } = {}) {
  const stdout = await runCliSubcommand("agy", ["models"], timeoutMs);
  return parseAgyModelsOutput(stdout);
}

export async function listCodexModels({ timeoutMs = MODELS_TIMEOUT_MS } = {}) {
  let primarySucceeded = false;
  try {
    const stdout = await runCliSubcommand("codex", ["debug", "models"], timeoutMs);
    primarySucceeded = true;
    const models = parseCodexModelsPayload(stdout);
    if (models.length > 0) return models;
  } catch (err) {
    if (err?.status === 404 || err?.status === 500) {
      throw err;
    }
  }

  try {
    const bundledStdout = await runCliSubcommand(
      "codex",
      ["debug", "models", "--bundled"],
      timeoutMs
    );
    return parseCodexModelsPayload(bundledStdout);
  } catch (err) {
    if (primarySucceeded) return [];
    throw err;
  }
}

export function runCliProcess(
  { provider, model, effort, prompt, timeoutMs = RUN_TIMEOUT_MS, signal: optSignal },
  { signal: extraSignal } = {}
) {
  const signal = extraSignal ?? optSignal;
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      const err = new Error("Client disconnected; CLI request aborted.");
      err.status = 499;
      err.code = "ABORT_ERR";
      reject(err);
      return;
    }

    const binary = resolveCliBinary(provider);
    if (!binary) {
      const err = new Error(`CLI "${provider}" is not installed on PATH.`);
      err.status = 404;
      reject(err);
      return;
    }

    let target;
    try {
      target = resolveSpawnTarget(binary, buildCliArgs(provider, model, effort));
    } catch (err) {
      err.status = 500;
      reject(err);
      return;
    }

    const runDir = createSandboxDir();
    if (provider === "opencode") {
      prepareOpenCodeSandbox(runDir);
    }
    const child = spawn(target.cmd, target.args, {
      shell: false,
      cwd: runDir,
      env: buildMinimalEnv(provider),
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      ...(process.platform !== "win32" ? { detached: true } : {}),
    });
    registerActiveChild(child);

    const stdoutChunks = [];
    const stderrChunks = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let settled = false;

    const onAbort = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      unregisterActiveChild(child);
      killChildProcessTree(child);
      cleanupSandboxDir(runDir);
      const err = new Error("Client disconnected; CLI request aborted.");
      err.status = 499;
      err.code = "ABORT_ERR";
      reject(err);
    };

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", onAbort);
      unregisterActiveChild(child);
      killChildProcessTree(child);
      cleanupSandboxDir(runDir);
      const err = new Error(`CLI "${provider}" timed out.`);
      err.status = 504;
      reject(err);
    }, timeoutMs);

    if (signal) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener("abort", onAbort, { once: true });
    }

    child.stdout.on("data", (chunk) => {
      stdoutBytes = appendBoundedOutput(stdoutChunks, stdoutBytes, chunk);
    });
    child.stderr.on("data", (chunk) => {
      stderrBytes = appendBoundedOutput(stderrChunks, stderrBytes, chunk);
    });
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      unregisterActiveChild(child);
      cleanupSandboxDir(runDir);
      err.status = 502;
      reject(err);
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      unregisterActiveChild(child);
      cleanupSandboxDir(runDir);
      const stdout = Buffer.concat(stdoutChunks).toString("utf8");
      const stderr = Buffer.concat(stderrChunks).toString("utf8");
      if (code !== 0) {
        const err = new Error(stderr.trim() || `CLI "${provider}" exited with code ${code}.`);
        err.status = 502;
        reject(err);
        return;
      }
      const extracted = extractCliOutput(provider, stdout);
      if (extracted.error) {
        const err = new Error(extracted.error);
        err.status = 502;
        reject(err);
        return;
      }
      resolve({ text: extracted.text, provider, model: model || null });
    });

    child.stdin.on("error", () => {});
    child.stdin.end(buildCliStdin(provider, prompt), "utf8");
  });
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    [BRIDGE_HEADER_NAME]: BRIDGE_HEADER_VALUE,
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
  allowDevOrigin = false,
  enabledProviders = DEFAULT_ENABLED_PROVIDERS,
  idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS,
  authRateLimitMax = AUTH_RATE_LIMIT_MAX_FAILURES,
  authRateLimitWindowMs = AUTH_RATE_LIMIT_WINDOW_MS,
  now = () => Date.now(),
  onIdleShutdown,
  onShutdown,
  runCli = runCliProcess,
  getProviders = detectProviders,
  getOpenCodeModels = listOpenCodeModels,
  getAgyModels = listAgyModels,
  getCodexModels = listCodexModels,
}) {
  if (!token || token.length < MIN_TOKEN_LENGTH) {
    throw new Error(`Bridge token must be at least ${MIN_TOKEN_LENGTH} characters.`);
  }

  const enabledSet = new Set(enabledProviders);
  let runInFlight = false;
  let modelsInFlight = false;
  let idleTimer = null;
  let closed = false;
  let failedAuthTimestamps = [];

  const clearIdleTimer = () => {
    if (idleTimer !== null) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  };

  let server;
  const resetIdleTimer = () => {
    clearIdleTimer();
    if (closed || !idleTimeoutMs || idleTimeoutMs <= 0) return;
    idleTimer = setTimeout(() => {
      idleTimer = null;
      if (closed) return;
      if (runInFlight || modelsInFlight) {
        resetIdleTimer();
        return;
      }
      if (onIdleShutdown) {
        onIdleShutdown(server);
      } else {
        server.close();
      }
    }, idleTimeoutMs);
    idleTimer.unref?.();
  };

  server = http.createServer(async (req, res) => {
    const addr = server.address();
    const activePort = addr && typeof addr === "object" && addr.port ? addr.port : port;
    if (!isAllowedHostHeader(req.headers.host, activePort)) {
      sendJson(res, 403, { ok: false, error: "Host not allowed." });
      return;
    }

    const origin = req.headers.origin;
    const corsHeaders = { Vary: "Origin" };

    if (origin !== undefined) {
      if (!isOriginAllowed(origin, { allowedOrigins, allowDevOrigin })) {
        sendJson(res, 403, { ok: false, error: "Origin not allowed." }, corsHeaders);
        return;
      }
      corsHeaders["Access-Control-Allow-Origin"] = origin;
    }

    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        ...corsHeaders,
        [BRIDGE_HEADER_NAME]: BRIDGE_HEADER_VALUE,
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
      const hasAuthHeader =
        typeof req.headers.authorization === "string" &&
        req.headers.authorization.trim().length > 0;
      if (hasAuthHeader) {
        const nowMs = now();
        const cutoff = nowMs - authRateLimitWindowMs;
        failedAuthTimestamps = failedAuthTimestamps.filter((ts) => ts > cutoff);
        if (failedAuthTimestamps.length >= authRateLimitMax) {
          sendJson(
            res,
            429,
            { ok: false, error: "Too many failed authentication attempts." },
            { ...corsHeaders, "Retry-After": String(Math.ceil(authRateLimitWindowMs / 1000)) }
          );
          return;
        }
        failedAuthTimestamps.push(nowMs);
      }
      sendJson(res, 401, { ok: false, error: "Unauthorized." }, corsHeaders);
      return;
    }

    resetIdleTimer();

    let reqUrl;
    try {
      reqUrl = new URL(req.url || "/", `http://${HOST}:${port}`);
    } catch {
      sendJson(res, 400, { ok: false, error: "Invalid request URL." }, corsHeaders);
      return;
    }
    const urlPath = reqUrl.pathname;

    if (req.method === "POST" && urlPath === "/shutdown") {
      terminateActiveChildren();
      cleanupAllSandboxDirs();
      sendJson(res, 200, { ok: true }, corsHeaders);
      setImmediate(() => {
        if (onShutdown) {
          onShutdown(server);
        } else {
          server.close();
        }
      });
      return;
    }

    if (req.method === "GET" && urlPath === "/health") {
      const providers = getProviders(enabledSet).filter((p) => enabledSet.has(p));
      sendJson(
        res,
        200,
        {
          ok: true,
          version: VERSION,
          port,
          pid: process.pid,
          enabledProviders: [...enabledSet],
          providers,
        },
        corsHeaders
      );
      return;
    }

    if (req.method === "GET" && urlPath === "/models") {
      const provider = (reqUrl.searchParams.get("provider") || "").trim();
      if (!MODEL_LIST_PROVIDERS.has(provider)) {
        sendJson(
          res,
          400,
          { ok: false, error: "Only provider=opencode, provider=agy, or provider=codex is supported." },
          corsHeaders
        );
        return;
      }
      if (!enabledSet.has(provider)) {
        sendJson(res, 403, { ok: false, error: disabledProviderMessage(provider) }, corsHeaders);
        return;
      }
      if (modelsInFlight) {
        sendJson(res, 429, { ok: false, error: "Another models request is already running" }, corsHeaders);
        return;
      }
      modelsInFlight = true;
      try {
        const models =
          provider === "opencode"
            ? await getOpenCodeModels()
            : provider === "agy"
              ? await getAgyModels()
              : await getCodexModels();
        sendJson(res, 200, { ok: true, models }, corsHeaders);
      } catch (err) {
        sendJson(res, err.status || 502, { ok: false, error: err.message }, corsHeaders);
      } finally {
        modelsInFlight = false;
        resetIdleTimer();
      }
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
      if (!enabledSet.has(provider)) {
        sendJson(res, 403, { ok: false, error: disabledProviderMessage(provider) }, corsHeaders);
        return;
      }

      const hasModel = body?.model !== undefined && body?.model !== null && body?.model !== "";
      const model = hasModel ? (typeof body.model === "string" ? body.model.trim() : "") : "";
      if (hasModel && !MODEL_RE.test(model)) {
        sendJson(res, 400, { ok: false, error: "Invalid model identifier." }, corsHeaders);
        return;
      }

      const hasEffort = body?.effort !== undefined && body?.effort !== null && body?.effort !== "";
      const effort = hasEffort ? (typeof body.effort === "string" ? body.effort.trim() : "") : "";
      if (hasEffort && !ALLOWED_EFFORTS.has(effort)) {
        sendJson(res, 400, { ok: false, error: "Invalid effort level." }, corsHeaders);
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
      if (res.destroyed || res.writableEnded || req.aborted) {
        return;
      }

      runInFlight = true;
      const abortController = new AbortController();
      const onClientDisconnect = () => {
        if (!res.writableEnded) {
          abortController.abort();
        }
      };
      res.once("close", onClientDisconnect);
      req.once("aborted", onClientDisconnect);

      try {
        const result = await runCli(
          {
            provider,
            model: model || undefined,
            effort: effort || undefined,
            prompt,
          },
          { signal: abortController.signal }
        );
        if (!res.writableEnded && !res.destroyed && !abortController.signal.aborted) {
          sendJson(res, 200, { ok: true, ...result }, corsHeaders);
        }
      } catch (err) {
        if (!res.writableEnded && !res.destroyed && !abortController.signal.aborted) {
          sendJson(res, err.status || 502, { ok: false, error: err.message }, corsHeaders);
        }
      } finally {
        res.off("close", onClientDisconnect);
        req.off("aborted", onClientDisconnect);
        runInFlight = false;
        resetIdleTimer();
      }
      return;
    }

    sendJson(res, 404, { ok: false, error: "Not found." }, corsHeaders);
  });

  server.on("listening", resetIdleTimer);
  server.on("close", () => {
    closed = true;
    clearIdleTimer();
  });

  return server;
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

export async function probeRunningBridge({
  token = "",
  port = DEFAULT_PORT,
  fetchImpl = fetch,
} = {}) {
  let optionsRes;
  try {
    optionsRes = await fetchImpl(`http://${HOST}:${port}/health`, {
      method: "OPTIONS",
      signal: AbortSignal.timeout(1500),
    });
  } catch {
    return { status: "none", health: null };
  }

  const headerVal = optionsRes.headers?.get?.(BRIDGE_HEADER_NAME.toLowerCase());
  if (headerVal !== BRIDGE_HEADER_VALUE) {
    return { status: "other-service", health: null };
  }

  if (!token) {
    return { status: "bridge", health: null };
  }

  try {
    const res = await fetchImpl(`http://${HOST}:${port}/health`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(1500),
    });
    if (!res.ok) return { status: "bridge", health: null };
    const health = await res.json();
    return { status: "bridge", health };
  } catch {
    return { status: "bridge", health: null };
  }
}

async function stopDaemon({ quiet = false } = {}) {
  const state = readState();
  if (!state) {
    if (!quiet) console.log("framin-bridge is not running.");
    return { stopped: false, conflict: false };
  }
  const port = state.port || DEFAULT_PORT;

  if (!isPidAlive(state.pid)) {
    removeState();
    if (!quiet) console.log(`Removed stale state file (pid ${state.pid} is not running).`);
    return { stopped: false, conflict: false };
  }

  const probe = await probeRunningBridge({ token: state.token, port });
  if (probe.status === "other-service") {
    if (!quiet) {
      console.error(
        `Port ${port} is occupied by another service (not framin-bridge). Keeping state file and leaving pid ${state.pid} untouched.`
      );
    }
    return { stopped: false, conflict: true };
  }

  if (probe.status !== "bridge" || !probe.health?.ok || probe.health.pid !== state.pid) {
    if (!quiet) {
      console.error(
        `Could not verify pid ${state.pid} as framin-bridge on port ${port}. Keeping ${STATE_FILE} intact.`
      );
    }
    return { stopped: false, conflict: false };
  }

  try {
    await fetch(`http://${HOST}:${port}/shutdown`, {
      method: "POST",
      headers: { Authorization: `Bearer ${state.token}` },
      signal: AbortSignal.timeout(1500),
    });
  } catch {
    // fall through to verified signal kill
  }
  for (let i = 0; i < 20 && isPidAlive(state.pid); i += 1) await sleep(100);
  if (isPidAlive(state.pid)) {
    try {
      process.kill(state.pid, "SIGTERM");
    } catch {
      // ignore race
    }
    for (let i = 0; i < 20 && isPidAlive(state.pid); i += 1) await sleep(100);
  }
  if (isPidAlive(state.pid)) {
    try {
      process.kill(state.pid, "SIGKILL");
    } catch {
      // ignore race
    }
    for (let i = 0; i < 10 && isPidAlive(state.pid); i += 1) await sleep(100);
  }

  if (isPidAlive(state.pid)) {
    if (!quiet) {
      console.error(
        `framin-bridge (pid ${state.pid}) did not exit cleanly. Keeping ${STATE_FILE} intact.`
      );
    }
    return { stopped: false, conflict: false };
  }

  removeState();
  if (!quiet) {
    console.log(`Stopped framin-bridge (pid ${state.pid}).`);
  }
  return { stopped: true, conflict: false };
}

export function parseStartFlags(args = []) {
  let token = "";
  let tokenStdin = false;
  let allowDevOrigin = false;
  let allowCodex = false;
  let allowOpenCode = false;
  let allowAgy = false;
  let providersList = null;
  let idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg.startsWith("--token=")) {
      token = arg.slice("--token=".length).trim();
    } else if (arg === "--token" && args[i + 1]) {
      token = args[++i].trim();
    } else if (arg === "--token-stdin") {
      tokenStdin = true;
    } else if (arg === "--allow-dev-origin") {
      allowDevOrigin = true;
    } else if (arg === "--allow-codex") {
      allowCodex = true;
    } else if (arg === "--allow-opencode") {
      allowOpenCode = true;
    } else if (arg === "--allow-agy") {
      allowAgy = true;
    } else if (arg.startsWith("--providers=")) {
      providersList = arg.slice("--providers=".length);
    } else if (arg === "--providers" && args[i + 1] !== undefined) {
      providersList = args[++i];
    } else if (arg.startsWith("--idle-timeout-ms=")) {
      const raw = Number(arg.slice("--idle-timeout-ms=".length));
      if (!Number.isInteger(raw) || raw < 0) {
        throw new Error("--idle-timeout-ms must be a non-negative integer.");
      }
      idleTimeoutMs = raw;
    } else if (arg === "--idle-timeout-ms" && args[i + 1] !== undefined) {
      const raw = Number(args[++i]);
      if (!Number.isInteger(raw) || raw < 0) {
        throw new Error("--idle-timeout-ms must be a non-negative integer.");
      }
      idleTimeoutMs = raw;
    }
  }

  let enabledProviders;
  if (providersList !== null) {
    const items = providersList
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (items.length === 0) {
      throw new Error("--providers must specify at least one provider.");
    }
    for (const item of items) {
      if (!ALLOWED_PROVIDERS.has(item)) {
        throw new Error(`Unsupported provider in --providers: "${item}".`);
      }
    }
    enabledProviders = new Set(items);
  } else {
    enabledProviders = new Set(DEFAULT_ENABLED_PROVIDERS);
  }
  if (allowCodex) enabledProviders.add("codex");
  if (allowOpenCode) enabledProviders.add("opencode");
  if (allowAgy) enabledProviders.add("agy");

  return { token, tokenStdin, allowDevOrigin, enabledProviders, idleTimeoutMs };
}

function readTokenFromStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.on("data", (chunk) => chunks.push(chunk));
    process.stdin.on("end", () => resolve(Buffer.concat(chunks).toString("utf8").trim()));
    process.stdin.on("error", reject);
  });
}

async function startDaemon(args) {
  let flags;
  try {
    flags = parseStartFlags(args);
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }

  let token = flags.token;
  if (!token && flags.tokenStdin) {
    token = await readTokenFromStdin();
  }
  if (!token && process.env.FRAMIN_BRIDGE_TOKEN) {
    token = process.env.FRAMIN_BRIDGE_TOKEN.trim();
  }
  if (!token || token.length < MIN_TOKEN_LENGTH) {
    console.error(
      `Usage: framin-bridge start (--token=<token> | --token-stdin | FRAMIN_BRIDGE_TOKEN env) [--allow-codex] [--allow-opencode] [--allow-agy] [--providers=...] [--allow-dev-origin] (token >= ${MIN_TOKEN_LENGTH} chars)`
    );
    process.exit(1);
  }

  if (readState()) {
    const stopRes = await stopDaemon({ quiet: true });
    if (stopRes?.conflict) {
      console.error(
        `Port ${DEFAULT_PORT} is already occupied by another service. Aborting without sending your token.`
      );
      process.exit(1);
    }
  }

  const existing = await probeRunningBridge({ port: DEFAULT_PORT });
  if (existing.status === "other-service") {
    console.error(
      `Port ${DEFAULT_PORT} is already occupied by another service. Aborting without sending your token.`
    );
    process.exit(1);
  }

  const serveArgs = [
    fileURLToPath(import.meta.url),
    "--serve",
    `--providers=${[...flags.enabledProviders].join(",")}`,
    ...(flags.allowDevOrigin ? ["--allow-dev-origin"] : []),
    ...(flags.idleTimeoutMs !== DEFAULT_IDLE_TIMEOUT_MS
      ? [`--idle-timeout-ms=${flags.idleTimeoutMs}`]
      : []),
  ];

  const child = spawn(process.execPath, serveArgs, {
    detached: true,
    stdio: "ignore",
    shell: false,
    cwd: os.tmpdir(),
    env: buildDaemonEnv(token),
    windowsHide: true,
  });
  child.unref();

  const state = { pid: child.pid, port: DEFAULT_PORT, token, startedAt: new Date().toISOString() };
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), { mode: 0o600 });
  if (process.platform !== "win32") {
    try {
      fs.chmodSync(STATE_FILE, 0o600);
    } catch {
      // ignore if filesystem does not support POSIX mode bits
    }
  }

  for (let i = 0; i < 30; i += 1) {
    const probe = await probeRunningBridge({ token, port: DEFAULT_PORT });
    if (probe.status === "other-service") {
      console.error(
        `Port ${DEFAULT_PORT} is already occupied by another service. Aborting without sending your token.`
      );
      try {
        process.kill(child.pid, "SIGTERM");
      } catch {
        // ignore race
      }
      removeState();
      process.exit(1);
    }
    if (probe.status === "bridge" && probe.health?.ok && probe.health.pid === child.pid) {
      const list = probe.health.providers?.length ? probe.health.providers.join(", ") : "none";
      console.log(
        `framin-bridge v${VERSION} running at http://${HOST}:${DEFAULT_PORT} (pid ${child.pid}) · CLIs: ${list}`
      );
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
  const port = state.port || DEFAULT_PORT;
  const probe = alive ? await probeRunningBridge({ token: state.token, port }) : null;
  if (alive && probe?.status === "bridge" && probe.health?.ok && probe.health.pid === state.pid) {
    const list = probe.health.providers?.length ? probe.health.providers.join(", ") : "none";
    console.log(
      `framin-bridge: running (pid ${state.pid}, port ${port}, CLIs: ${list})`
    );
    return;
  }
  if (probe?.status === "other-service") {
    console.log(`framin-bridge: port ${port} occupied by another service`);
    return;
  }
  console.log(`framin-bridge: stale state file (pid ${state.pid} not responding)`);
}

function runServer(args = []) {
  const flags = parseStartFlags(args);
  const token = process.env.FRAMIN_BRIDGE_TOKEN || "";
  delete process.env.FRAMIN_BRIDGE_TOKEN;
  let shuttingDown = false;
  let server;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    terminateActiveChildren();
    cleanupAllSandboxDirs();
    if (readState()?.pid === process.pid) {
      removeState();
    }
    if (server) {
      server.close(() => process.exit(0));
    } else {
      process.exit(0);
    }
  };
  server = createBridgeServer({
    token,
    port: DEFAULT_PORT,
    allowDevOrigin: flags.allowDevOrigin,
    enabledProviders: flags.enabledProviders,
    idleTimeoutMs: flags.idleTimeoutMs,
    onIdleShutdown: shutdown,
    onShutdown: shutdown,
  });
  server.listen(DEFAULT_PORT, HOST);
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  if (command === "--serve") {
    runServer(rest);
  } else if (command === "start") {
    await startDaemon(rest);
  } else if (command === "stop") {
    await stopDaemon();
  } else if (command === "status") {
    await showStatus();
  } else {
    console.log(
      "Usage: framin-bridge <start (--token=<token> | --token-stdin | FRAMIN_BRIDGE_TOKEN) [--allow-codex] [--allow-opencode] [--allow-agy] [--providers=...] [--allow-dev-origin] | stop | status>"
    );
    process.exit(command ? 1 : 0);
  }
}

function safeRealpath(filePath, realpathSync = fs.realpathSync) {
  try {
    return realpathSync(filePath);
  } catch {
    return path.resolve(filePath);
  }
}

export function isDirectEntrypoint(
  argv1 = process.argv[1],
  moduleUrl = import.meta.url,
  realpathSync = fs.realpathSync
) {
  if (!argv1) return false;
  return (
    safeRealpath(fileURLToPath(moduleUrl), realpathSync) ===
    safeRealpath(argv1, realpathSync)
  );
}

if (isDirectEntrypoint()) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
