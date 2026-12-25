import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  ALLOWED_PROVIDERS,
  buildCliArgs,
  buildCliStdin,
  createBridgeServer,
  extractCliOutput,
  isDirectEntrypoint,
  parseAgyModelsOutput,
  parseCodexModelsPayload,
  parseOpenCodeModelsOutput,
  VERSION,
} from "../bin/framin-bridge.mjs";

const TEST_TOKEN = "test-bridge-token-1234567890";
const ALLOWED_ORIGIN = "https://framin.studio";

describe("framin-bridge HTTP server", () => {
  let server;
  let baseUrl;
  let lastRunArgs;

  before(async () => {
    server = createBridgeServer({
      token: TEST_TOKEN,
      port: 4317,
      getProviders: () => ["claude", "codex", "opencode", "agy"],
      getOpenCodeModels: async () => ["opencode/gpt-5", "anthropic/claude-sonnet-4"],
      getAgyModels: async () => [
        { id: "gemini-4-neon", label: "Gemini 4 Neon" },
        { id: "gemini-4-helium", label: "Gemini 4 Helium" },
      ],
      getCodexModels: async () => [
        { id: "gpt-5.4", label: "GPT-5.4" },
        { id: "o4-mini", label: "o4-mini" },
      ],
      runCli: async (args) => {
        lastRunArgs = args;
        return { text: `echo:${args.prompt}`, provider: args.provider, model: args.model || null };
      },
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  it("handles OPTIONS preflight with Private Network Access header for allowed origins", async () => {
    for (const origin of [
      "https://framin.studio",
      "https://www.framin.studio",
      "http://127.0.0.1:5173",
      "http://localhost:5173",
    ]) {
      const res = await fetch(`${baseUrl}/run`, {
        method: "OPTIONS",
        headers: { Origin: origin },
      });
      assert.equal(res.status, 204);
      assert.equal(res.headers.get("access-control-allow-origin"), origin);
      assert.equal(res.headers.get("access-control-allow-private-network"), "true");
      assert.equal(res.headers.get("vary"), "Origin");
      assert.match(res.headers.get("access-control-allow-headers") || "", /Authorization/);
    }
  });

  it("rejects disallowed Origin headers with 403", async () => {
    const res = await fetch(`${baseUrl}/health`, {
      headers: {
        Origin: "https://evil.example.com",
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
    });
    assert.equal(res.status, 403);
    assert.equal(res.headers.get("access-control-allow-origin"), null);

    const preflight = await fetch(`${baseUrl}/run`, {
      method: "OPTIONS",
      headers: { Origin: "https://evil.example.com" },
    });
    assert.equal(preflight.status, 403);
  });

  it("enforces Bearer token auth with 401 on missing or wrong token", async () => {
    const missing = await fetch(`${baseUrl}/health`, {
      headers: { Origin: ALLOWED_ORIGIN },
    });
    assert.equal(missing.status, 401);

    const wrong = await fetch(`${baseUrl}/health`, {
      headers: {
        Origin: ALLOWED_ORIGIN,
        Authorization: "Bearer wrong-token-0000000000000000",
      },
    });
    assert.equal(wrong.status, 401);
  });

  it("exposes v1.1.2 and the strict provider whitelist", () => {
    assert.equal(VERSION, "1.1.2");
    assert.deepEqual([...ALLOWED_PROVIDERS], ["claude", "codex", "opencode", "agy"]);
    assert.equal(ALLOWED_PROVIDERS.has("gemini"), false);
  });

  it("returns ok, version, port, and installed providers from GET /health", async () => {
    const res = await fetch(`${baseUrl}/health`, {
      headers: {
        Origin: ALLOWED_ORIGIN,
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
    });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), {
      ok: true,
      version: VERSION,
      port: 4317,
      providers: ["claude", "codex", "opencode", "agy"],
    });
  });

  it("accepts all whitelisted providers and rejects non-whitelisted providers on POST /run", async () => {
    for (const badProvider of ["gemini", "bash"]) {
      const res = await fetch(`${baseUrl}/run`, {
        method: "POST",
        headers: {
          Origin: ALLOWED_ORIGIN,
          Authorization: `Bearer ${TEST_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ provider: badProvider, prompt: "whoami" }),
      });
      assert.equal(res.status, 400);
      const json = await res.json();
      assert.equal(json.ok, false);
    }

    for (const provider of ["claude", "codex", "opencode", "agy"]) {
      const res = await fetch(`${baseUrl}/run`, {
        method: "POST",
        headers: {
          Origin: ALLOWED_ORIGIN,
          Authorization: `Bearer ${TEST_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ provider, prompt: `hi ${provider}` }),
      });
      assert.equal(res.status, 200);
      assert.equal(lastRunArgs.provider, provider);
      assert.equal(lastRunArgs.effort, undefined);
    }
  });

  it("validates optional model identifier strictly against safe regex", async () => {
    const bad = await fetch(`${baseUrl}/run`, {
      method: "POST",
      headers: {
        Origin: ALLOWED_ORIGIN,
        Authorization: `Bearer ${TEST_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        provider: "claude",
        model: "claude; rm -rf /",
        prompt: "hi",
      }),
    });
    assert.equal(bad.status, 400);

    const good = await fetch(`${baseUrl}/run`, {
      method: "POST",
      headers: {
        Origin: ALLOWED_ORIGIN,
        Authorization: `Bearer ${TEST_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        provider: "claude",
        model: "claude-sonnet-4-20250514",
        prompt: "Block a shot",
      }),
    });
    assert.equal(good.status, 200);
    assert.deepEqual(lastRunArgs, {
      provider: "claude",
      model: "claude-sonnet-4-20250514",
      effort: undefined,
      prompt: "Block a shot",
    });
    assert.deepEqual(await good.json(), {
      ok: true,
      text: "echo:Block a shot",
      provider: "claude",
      model: "claude-sonnet-4-20250514",
    });
  });

  it("validates optional effort against low, medium, and high", async () => {
    for (const effort of ["low", "medium", "high"]) {
      const res = await fetch(`${baseUrl}/run`, {
        method: "POST",
        headers: {
          Origin: ALLOWED_ORIGIN,
          Authorization: `Bearer ${TEST_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          provider: "claude",
          effort,
          prompt: "Block a shot",
        }),
      });
      assert.equal(res.status, 200);
      assert.equal(lastRunArgs.effort, effort);
    }

    for (const badEffort of ["max", "high; rm -rf /", 123, "   "]) {
      const res = await fetch(`${baseUrl}/run`, {
        method: "POST",
        headers: {
          Origin: ALLOWED_ORIGIN,
          Authorization: `Bearer ${TEST_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          provider: "agy",
          effort: badEffort,
          prompt: "Block a shot",
        }),
      });
      assert.equal(res.status, 400);
      assert.equal((await res.json()).ok, false);
    }
  });

  it("enforces auth, origin, and provider validation on GET /models", async () => {
    const forbidden = await fetch(`${baseUrl}/models?provider=opencode`, {
      headers: {
        Origin: "https://evil.example.com",
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
    });
    assert.equal(forbidden.status, 403);

    const missingAuth = await fetch(`${baseUrl}/models?provider=opencode`, {
      headers: { Origin: ALLOWED_ORIGIN },
    });
    assert.equal(missingAuth.status, 401);

    const wrongAuth = await fetch(`${baseUrl}/models?provider=opencode`, {
      headers: {
        Origin: ALLOWED_ORIGIN,
        Authorization: "Bearer wrong-token-0000000000000000",
      },
    });
    assert.equal(wrongAuth.status, 401);

    for (const query of ["", "?provider=claude", "?provider=gemini"]) {
      const bad = await fetch(`${baseUrl}/models${query}`, {
        headers: {
          Origin: ALLOWED_ORIGIN,
          Authorization: `Bearer ${TEST_TOKEN}`,
        },
      });
      assert.equal(bad.status, 400);
      assert.equal((await bad.json()).ok, false);
    }

    const opencodeRes = await fetch(`${baseUrl}/models?provider=opencode`, {
      headers: {
        Origin: ALLOWED_ORIGIN,
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
    });
    assert.equal(opencodeRes.status, 200);
    assert.deepEqual(await opencodeRes.json(), {
      ok: true,
      models: ["opencode/gpt-5", "anthropic/claude-sonnet-4"],
    });

    const agyRes = await fetch(`${baseUrl}/models?provider=agy`, {
      headers: {
        Origin: ALLOWED_ORIGIN,
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
    });
    assert.equal(agyRes.status, 200);
    assert.deepEqual(await agyRes.json(), {
      ok: true,
      models: [
        { id: "gemini-4-neon", label: "Gemini 4 Neon" },
        { id: "gemini-4-helium", label: "Gemini 4 Helium" },
      ],
    });

    const codexRes = await fetch(`${baseUrl}/models?provider=codex`, {
      headers: {
        Origin: ALLOWED_ORIGIN,
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
    });
    assert.equal(codexRes.status, 200);
    assert.deepEqual(await codexRes.json(), {
      ok: true,
      models: [
        { id: "gpt-5.4", label: "GPT-5.4" },
        { id: "o4-mini", label: "o4-mini" },
      ],
    });
  });

  it("rejects empty prompts and short server tokens", async () => {
    assert.throws(() => createBridgeServer({ token: "too-short" }));

    const res = await fetch(`${baseUrl}/run`, {
      method: "POST",
      headers: {
        Origin: ALLOWED_ORIGIN,
        Authorization: `Bearer ${TEST_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ provider: "agy", prompt: "   " }),
    });
    assert.equal(res.status, 400);
  });

  it("enforces single-flight concurrency on POST /run with 429 and releases lock in finally", async () => {
    let releaseFirst;
    let calls = 0;
    const gate = new Promise((resolve) => {
      releaseFirst = resolve;
    });
    const concurrentServer = createBridgeServer({
      token: TEST_TOKEN,
      port: 4317,
      getProviders: () => ["claude"],
      runCli: async ({ prompt }) => {
        calls += 1;
        if (calls === 1) await gate;
        return { text: `done:${prompt}`, provider: "claude", model: null };
      },
    });
    await new Promise((resolve) => concurrentServer.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${concurrentServer.address().port}/run`;
    const headers = {
      Origin: ALLOWED_ORIGIN,
      Authorization: `Bearer ${TEST_TOKEN}`,
      "Content-Type": "application/json",
    };

    try {
      const firstPromise = fetch(url, {
        method: "POST",
        headers,
        body: JSON.stringify({ provider: "claude", prompt: "first" }),
      });
      await new Promise((resolve) => setTimeout(resolve, 25));

      const secondRes = await fetch(url, {
        method: "POST",
        headers,
        body: JSON.stringify({ provider: "claude", prompt: "second" }),
      });
      assert.equal(secondRes.status, 429);
      assert.deepEqual(await secondRes.json(), {
        ok: false,
        error: "Another request is already running",
      });

      releaseFirst();
      const firstRes = await firstPromise;
      assert.equal(firstRes.status, 200);
      assert.deepEqual(await firstRes.json(), {
        ok: true,
        text: "done:first",
        provider: "claude",
        model: null,
      });

      const thirdRes = await fetch(url, {
        method: "POST",
        headers,
        body: JSON.stringify({ provider: "claude", prompt: "third" }),
      });
      assert.equal(thirdRes.status, 200);
      assert.deepEqual(await thirdRes.json(), {
        ok: true,
        text: "done:third",
        provider: "claude",
        model: null,
      });
    } finally {
      await new Promise((resolve) => concurrentServer.close(resolve));
    }
  });
});

describe("framin-bridge CLI helpers", () => {
  it("builds safe args for claude, codex, opencode, and agy", () => {
    assert.deepEqual(buildCliArgs("claude"), [
      "--print",
      "--tools",
      "",
      "--strict-mcp-config",
      "--output-format",
      "text",
    ]);
    assert.deepEqual(buildCliArgs("claude", "sonnet", "high"), [
      "--print",
      "--tools",
      "",
      "--strict-mcp-config",
      "--output-format",
      "text",
      "--effort",
      "high",
      "--model",
      "sonnet",
    ]);

    assert.deepEqual(buildCliArgs("codex"), [
      "exec",
      "--sandbox",
      "read-only",
      "--skip-git-repo-check",
      "-",
    ]);
    assert.deepEqual(buildCliArgs("codex", "o4-mini"), [
      "exec",
      "--sandbox",
      "read-only",
      "--skip-git-repo-check",
      "--model",
      "o4-mini",
      "-",
    ]);

    assert.deepEqual(buildCliArgs("opencode"), ["run", "--format", "json"]);
    assert.deepEqual(buildCliArgs("opencode", "opencode/gpt-5"), [
      "run",
      "--format",
      "json",
      "--model",
      "opencode/gpt-5",
    ]);

    assert.deepEqual(buildCliArgs("agy"), [
      "--input-format",
      "stream-json",
      "--output-format",
      "stream-json",
      "--disable-slash-commands",
    ]);
    assert.deepEqual(buildCliArgs("agy", "gemini-4-neon", "medium"), [
      "--input-format",
      "stream-json",
      "--output-format",
      "stream-json",
      "--disable-slash-commands",
      "--effort",
      "medium",
      "--model",
      "gemini-4-neon",
    ]);

    assert.throws(() => buildCliArgs("gemini"), /Unsupported provider/);
  });

  it("formats stdin and parses NDJSON output for agy and opencode", () => {
    assert.equal(
      buildCliStdin("agy", "Block a shot"),
      `${JSON.stringify({ event: "user", message: { content: "Block a shot" } })}\n`
    );
    assert.equal(buildCliStdin("claude", "Block a shot"), "Block a shot");

    const agyOk = [
      JSON.stringify({ event: "init", session_id: "s1" }),
      JSON.stringify({
        event: "result",
        result: { status: "SUCCESS", response: '{"summary":"ok","actions":[]}' },
      }),
    ].join("\n");
    assert.deepEqual(extractCliOutput("agy", agyOk), {
      text: '{"summary":"ok","actions":[]}',
    });

    const agyFailed = JSON.stringify({
      event: "result",
      result: { status: "FAILED", error: "bad effort" },
    });
    assert.deepEqual(extractCliOutput("agy", agyFailed), {
      text: "",
      error: "bad effort",
    });

    const agyStreamError = JSON.stringify({
      event: "error",
      error: { message: "stream failed" },
    });
    assert.deepEqual(extractCliOutput("agy", agyStreamError), {
      text: "",
      error: "stream failed",
    });

    const opencodeOut = [
      JSON.stringify({ type: "reasoning", part: { type: "reasoning" } }),
      JSON.stringify({ part: { type: "text", text: "first line" } }),
      JSON.stringify({ text: "second line" }),
    ].join("\n");
    assert.deepEqual(extractCliOutput("opencode", opencodeOut), {
      text: "first line\nsecond line",
    });
  });

  it("strips ANSI codes and keeps unique valid provider/model ids from opencode models output", () => {
    const raw = [
      "\u001b[32mAvailable models:\u001b[0m",
      "",
      "\u001b[36mopencode/gpt-5\u001b[0m",
      "anthropic/claude-sonnet-4  extra note",
      "opencode/gpt-5",
      "openai/o4-mini:free",
      "not-a-model-id",
      "src/index.ts",
      "config/settings.json",
    ].join("\n");

    assert.deepEqual(parseOpenCodeModelsOutput(raw), [
      "opencode/gpt-5",
      "anthropic/claude-sonnet-4",
      "openai/o4-mini:free",
    ]);
  });

  it("parses AGY models output, strips ANSI, and collapses per-effort duplicates", () => {
    const raw = [
      "\u001b[33mFetching models...\u001b[0m",
      "Available models:",
      "\u001b[36mgemini-4-neon-high\u001b[0m\tGemini 4 Neon (High)",
      "gemini-4-neon-low\tGemini 4 Neon (Low)",
      "gemini-4-helium-medium  Gemini 4 Helium (Medium)",
      "gemini-4-carbon-xhigh",
      "claude-sonnet-5-5-max\tClaude Sonnet 5.5 (Max)",
      "Usage: agy models",
    ].join("\n");

    assert.deepEqual(parseAgyModelsOutput(raw), [
      { id: "gemini-4-neon", label: "Gemini 4 Neon" },
      { id: "gemini-4-helium", label: "Gemini 4 Helium" },
      { id: "gemini-4-carbon", label: "gemini-4-carbon-xhigh" },
      { id: "claude-sonnet-5-5", label: "Claude Sonnet 5.5" },
    ]);
  });

  it("parses Codex debug models JSON and filters visibility and internal slugs", () => {
    const payload = JSON.stringify({
      models: [
        { slug: "gpt-5.4", display_name: "GPT-5.4", visibility: "list" },
        { slug: "gpt-5.4", display_name: "GPT-5.4 Dup", visibility: "list" },
        { slug: "o4-mini", visibility: "list" },
        { slug: "hidden-model", display_name: "Hidden", visibility: "hide" },
        { slug: "codex-auto-review", display_name: "Auto Review", visibility: "list" },
        { slug: "gpt-reserve", display_name: "Reserve", visibility: "list" },
      ],
    });
    assert.deepEqual(parseCodexModelsPayload(payload), [
      { id: "gpt-5.4", label: "GPT-5.4" },
      { id: "o4-mini", label: "o4-mini" },
    ]);

    const wrapped = `debug log line\n${payload}\ntrailing log`;
    assert.deepEqual(parseCodexModelsPayload(wrapped), [
      { id: "gpt-5.4", label: "GPT-5.4" },
      { id: "o4-mini", label: "o4-mini" },
    ]);
    assert.deepEqual(parseCodexModelsPayload("not json at all"), []);
    assert.deepEqual(parseCodexModelsPayload(""), []);
  });

  it("resolves symlinked bin entrypoints via realpathSync with path.resolve fallback", () => {
    const realScript = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      "../bin/framin-bridge.mjs"
    );
    const moduleUrl = pathToFileURL(realScript).href;
    const symlinkBin = path.resolve(path.dirname(realScript), "../node_modules/.bin/framin-bridge");

    assert.equal(
      isDirectEntrypoint(symlinkBin, moduleUrl, (p) =>
        path.resolve(p) === symlinkBin ? realScript : path.resolve(p)
      ),
      true
    );
    assert.equal(
      isDirectEntrypoint("/other/script.mjs", moduleUrl, (p) => path.resolve(p)),
      false
    );
    assert.equal(isDirectEntrypoint("", moduleUrl), false);
    assert.equal(
      isDirectEntrypoint(realScript, moduleUrl, () => {
        throw new Error("EACCES");
      }),
      true
    );

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "framin-bridge-symlink-"));
    try {
      const linkPath = path.join(tmpDir, "framin-bridge-link.mjs");
      let entryPath = realScript;
      try {
        fs.symlinkSync(realScript, linkPath, "file");
        entryPath = linkPath;
      } catch (err) {
        if (err?.code !== "EPERM" && err?.code !== "EACCES") throw err;
      }
      const res = spawnSync(process.execPath, [entryPath], {
        encoding: "utf8",
        windowsHide: true,
        timeout: 5000,
      });
      assert.equal(res.status, 0);
      assert.match(res.stdout, /Usage: framin-bridge/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
