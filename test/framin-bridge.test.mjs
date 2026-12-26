import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  ALLOWED_PROVIDERS,
  appendBoundedOutput,
  BRIDGE_HEADER_NAME,
  BRIDGE_HEADER_VALUE,
  buildCliArgs,
  buildCliStdin,
  buildDaemonEnv,
  buildMinimalEnv,
  cleanupSandboxDir,
  createBridgeServer,
  createSandboxDir,
  DEFAULT_ENABLED_PROVIDERS,
  extractCliOutput,
  isAllowedHostHeader,
  isDirectEntrypoint,
  MODEL_RE,
  OPENCODE_DENY_CONFIG,
  parseAgyModelsOutput,
  parseCodexModelsPayload,
  parseOpenCodeModelsOutput,
  parseStartFlags,
  prepareOpenCodeSandbox,
  probeRunningBridge,
  registerActiveChild,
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
      enabledProviders: ALLOWED_PROVIDERS,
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

  it("allows only production origins by default and dev origins only with allowDevOrigin", async () => {
    for (const origin of ["https://framin.studio", "https://www.framin.studio"]) {
      const res = await fetch(`${baseUrl}/run`, {
        method: "OPTIONS",
        headers: { Origin: origin },
      });
      assert.equal(res.status, 204);
      assert.equal(res.headers.get("access-control-allow-origin"), origin);
      assert.equal(res.headers.get("access-control-allow-private-network"), "true");
      assert.equal(res.headers.get(BRIDGE_HEADER_NAME.toLowerCase()), BRIDGE_HEADER_VALUE);
      assert.equal(res.headers.get("vary"), "Origin");
      assert.match(res.headers.get("access-control-allow-headers") || "", /Authorization/);
    }

    for (const devOrigin of ["http://127.0.0.1:5173", "http://localhost:5173"]) {
      const blocked = await fetch(`${baseUrl}/run`, {
        method: "OPTIONS",
        headers: { Origin: devOrigin },
      });
      assert.equal(blocked.status, 403);
      assert.equal(blocked.headers.get("access-control-allow-origin"), null);
    }

    const devServer = createBridgeServer({
      token: TEST_TOKEN,
      port: 4317,
      allowDevOrigin: true,
      getProviders: () => ["claude"],
    });
    await new Promise((resolve) => devServer.listen(0, "127.0.0.1", resolve));
    const devUrl = `http://127.0.0.1:${devServer.address().port}`;
    try {
      for (const devOrigin of ["http://127.0.0.1:5173", "http://localhost:3000"]) {
        const res = await fetch(`${devUrl}/run`, {
          method: "OPTIONS",
          headers: { Origin: devOrigin },
        });
        assert.equal(res.status, 204);
        assert.equal(res.headers.get("access-control-allow-origin"), devOrigin);
      }
      const evil = await fetch(`${devUrl}/run`, {
        method: "OPTIONS",
        headers: { Origin: "http://evil.localhost.com" },
      });
      assert.equal(evil.status, 403);
    } finally {
      await new Promise((resolve) => devServer.close(resolve));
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

  it("returns X-Framin-Bridge header on OPTIONS /health and 401 responses", async () => {
    const probe = await fetch(`${baseUrl}/health`, { method: "OPTIONS" });
    assert.equal(probe.status, 204);
    assert.equal(probe.headers.get(BRIDGE_HEADER_NAME.toLowerCase()), BRIDGE_HEADER_VALUE);

    const missing = await fetch(`${baseUrl}/health`, {
      headers: { Origin: ALLOWED_ORIGIN },
    });
    assert.equal(missing.status, 401);
    assert.equal(missing.headers.get(BRIDGE_HEADER_NAME.toLowerCase()), BRIDGE_HEADER_VALUE);

    const wrong = await fetch(`${baseUrl}/health`, {
      headers: {
        Origin: ALLOWED_ORIGIN,
        Authorization: "Bearer wrong-token-0000000000000000",
      },
    });
    assert.equal(wrong.status, 401);
    assert.equal(wrong.headers.get(BRIDGE_HEADER_NAME.toLowerCase()), BRIDGE_HEADER_VALUE);
  });

  it("exposes v1.2.3 and strict default/opt-in provider sets", () => {
    assert.equal(VERSION, "1.2.3");
    assert.deepEqual([...ALLOWED_PROVIDERS], ["claude", "codex", "opencode", "agy"]);
    assert.deepEqual([...DEFAULT_ENABLED_PROVIDERS], ["claude"]);
    assert.equal(ALLOWED_PROVIDERS.has("gemini"), false);
  });

  it("rejects disallowed Host headers with 403 to block DNS rebinding", async () => {
    assert.equal(isAllowedHostHeader("127.0.0.1:4317", 4317), true);
    assert.equal(isAllowedHostHeader("localhost:4317", 4317), true);
    assert.equal(isAllowedHostHeader("evil.example.com:4317", 4317), false);
    assert.equal(isAllowedHostHeader("127.0.0.1:9999", 4317), false);
    assert.equal(isAllowedHostHeader(undefined, 4317), false);

    const port = server.address().port;
    const status = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port,
          path: "/health",
          method: "GET",
          headers: {
            Host: `evil.example.com:${port}`,
            Authorization: `Bearer ${TEST_TOKEN}`,
          },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode);
        }
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(status, 403);
  });

  it("rate limits failed Authorization attempts with HTTP 429 while never locking out valid tokens or missing headers", async () => {
    let clock = 1_000_000;
    const rlServer = createBridgeServer({
      token: TEST_TOKEN,
      port: 4317,
      now: () => clock,
      getProviders: () => ["claude"],
    });
    await new Promise((resolve) => rlServer.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${rlServer.address().port}/health`;
    try {
      // Missing Authorization headers must NOT count toward lockout.
      for (let i = 0; i < 25; i += 1) {
        const res = await fetch(url);
        assert.equal(res.status, 401);
      }

      // First 20 invalid Authorization headers return 401.
      for (let i = 0; i < 20; i += 1) {
        const res = await fetch(url, {
          headers: { Authorization: "Bearer wrong-token-0000000000000000" },
        });
        assert.equal(res.status, 401);
      }

      // 21st invalid Authorization header hits lockout (429).
      const blocked = await fetch(url, {
        headers: { Authorization: "Bearer wrong-token-0000000000000000" },
      });
      assert.equal(blocked.status, 429);
      assert.equal(blocked.headers.get("retry-after"), "60");

      // Valid token MUST still succeed even during lockout.
      const validDuringLockout = await fetch(url, {
        headers: { Authorization: `Bearer ${TEST_TOKEN}` },
      });
      assert.equal(validDuringLockout.status, 200);

      // Bad token recovers after the window advances.
      clock += 61_000;
      const afterReset = await fetch(url, {
        headers: { Authorization: "Bearer wrong-token-0000000000000000" },
      });
      assert.equal(afterReset.status, 401);
    } finally {
      await new Promise((resolve) => rlServer.close(resolve));
    }
  });

  it("supports authenticated POST /shutdown, terminates active child CLI, and cleans up temp directories", async () => {
    let shutdownCalled = false;
    let resolveShutdown;
    const done = new Promise((resolve) => {
      resolveShutdown = resolve;
    });
    const tempDir = createSandboxDir();
    const activeChild = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)"], {
      stdio: "ignore",
      windowsHide: true,
      ...(process.platform !== "win32" ? { detached: true } : {}),
    });
    const childClosed = new Promise((resolve) => activeChild.once("close", resolve));
    registerActiveChild(activeChild);

    const shutServer = createBridgeServer({
      token: TEST_TOKEN,
      port: 4317,
      onShutdown: (srv) => {
        shutdownCalled = true;
        srv.close(resolveShutdown);
      },
      getProviders: () => ["claude"],
    });
    await new Promise((resolve) => shutServer.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${shutServer.address().port}/shutdown`;

    const unauth = await fetch(url, { method: "POST" });
    assert.equal(unauth.status, 401);
    assert.equal(shutdownCalled, false);
    assert.equal(fs.existsSync(tempDir), true);

    const ok = await fetch(url, {
      method: "POST",
      headers: { Authorization: `Bearer ${TEST_TOKEN}` },
    });
    assert.equal(ok.status, 200);
    assert.deepEqual(await ok.json(), { ok: true });
    await Promise.all([done, childClosed]);
    assert.equal(shutdownCalled, true);
    assert.equal(fs.existsSync(tempDir), false);
  });

  it("returns ok, version, port, pid, enabledProviders, and installed providers from GET /health", async () => {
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
      pid: process.pid,
      enabledProviders: ["claude", "codex", "opencode", "agy"],
      providers: ["claude", "codex", "opencode", "agy"],
    });
  });

  it("enables only claude by default, returns HTTP 403 for codex/opencode/agy, and excludes them from /health providers", async () => {
    const defaultServer = createBridgeServer({
      token: TEST_TOKEN,
      port: 4317,
      getProviders: () => ["claude", "codex", "opencode", "agy"],
      runCli: async (args) => ({ text: "ok", provider: args.provider, model: null }),
      getCodexModels: async () => [{ id: "gpt-5.4", label: "GPT-5.4" }],
      getOpenCodeModels: async () => ["opencode/gpt-5"],
      getAgyModels: async () => [{ id: "gemini-4-neon", label: "Gemini 4 Neon" }],
    });
    await new Promise((resolve) => defaultServer.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${defaultServer.address().port}`;
    const headers = {
      Origin: ALLOWED_ORIGIN,
      Authorization: `Bearer ${TEST_TOKEN}`,
      "Content-Type": "application/json",
    };

    try {
      const health = await (await fetch(`${url}/health`, { headers })).json();
      assert.deepEqual(health.enabledProviders, ["claude"]);
      assert.deepEqual(health.providers, ["claude"]);

      const runCodex = await fetch(`${url}/run`, {
        method: "POST",
        headers,
        body: JSON.stringify({ provider: "codex", prompt: "hi" }),
      });
      assert.equal(runCodex.status, 403);
      assert.match((await runCodex.json()).error, /--allow-codex/);

      const modelsCodex = await fetch(`${url}/models?provider=codex`, { headers });
      assert.equal(modelsCodex.status, 403);
      assert.match((await modelsCodex.json()).error, /--allow-codex/);

      const runOpenCode = await fetch(`${url}/run`, {
        method: "POST",
        headers,
        body: JSON.stringify({ provider: "opencode", prompt: "hi" }),
      });
      assert.equal(runOpenCode.status, 403);
      assert.match((await runOpenCode.json()).error, /--allow-opencode/);

      const runAgy = await fetch(`${url}/run`, {
        method: "POST",
        headers,
        body: JSON.stringify({ provider: "agy", prompt: "hi" }),
      });
      assert.equal(runAgy.status, 403);
      assert.match((await runAgy.json()).error, /--allow-agy/);

      const modelsOpenCode = await fetch(`${url}/models?provider=opencode`, { headers });
      assert.equal(modelsOpenCode.status, 403);
      assert.match((await modelsOpenCode.json()).error, /--allow-opencode/);

      const modelsAgy = await fetch(`${url}/models?provider=agy`, { headers });
      assert.equal(modelsAgy.status, 403);
      assert.match((await modelsAgy.json()).error, /--allow-agy/);

      const runClaude = await fetch(`${url}/run`, {
        method: "POST",
        headers,
        body: JSON.stringify({ provider: "claude", prompt: "hi" }),
      });
      assert.equal(runClaude.status, 200);
    } finally {
      await new Promise((resolve) => defaultServer.close(resolve));
    }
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

  it("validates optional model identifier strictly against safe regex and rejects leading dashes", async () => {
    assert.equal(MODEL_RE.test("--dangerously-skip-permissions"), false);
    assert.equal(MODEL_RE.test("-m"), false);
    assert.equal(MODEL_RE.test("claude-sonnet-4-20250514"), true);

    for (const badModel of ["claude; rm -rf /", "-m", "--dangerously-skip-permissions"]) {
      const bad = await fetch(`${baseUrl}/run`, {
        method: "POST",
        headers: {
          Origin: ALLOWED_ORIGIN,
          Authorization: `Bearer ${TEST_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          provider: "claude",
          model: badModel,
          prompt: "hi",
        }),
      });
      assert.equal(bad.status, 400);
    }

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

  it("enforces single-flight concurrency on GET /models with 429 and releases lock in finally", async () => {
    let releaseFirst;
    let calls = 0;
    const gate = new Promise((resolve) => {
      releaseFirst = resolve;
    });
    const modelsServer = createBridgeServer({
      token: TEST_TOKEN,
      port: 4317,
      enabledProviders: ["claude", "codex"],
      getCodexModels: async () => {
        calls += 1;
        if (calls === 1) await gate;
        return [{ id: "gpt-5.4", label: "GPT-5.4" }];
      },
    });
    await new Promise((resolve) => modelsServer.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${modelsServer.address().port}/models?provider=codex`;
    const headers = {
      Origin: ALLOWED_ORIGIN,
      Authorization: `Bearer ${TEST_TOKEN}`,
    };

    try {
      const firstPromise = fetch(url, { headers });
      await new Promise((resolve) => setTimeout(resolve, 25));

      const secondRes = await fetch(url, { headers });
      assert.equal(secondRes.status, 429);
      assert.deepEqual(await secondRes.json(), {
        ok: false,
        error: "Another models request is already running",
      });

      releaseFirst();
      const firstRes = await firstPromise;
      assert.equal(firstRes.status, 200);

      const thirdRes = await fetch(url, { headers });
      assert.equal(thirdRes.status, 200);
    } finally {
      await new Promise((resolve) => modelsServer.close(resolve));
    }
  });

  it("terminates the running CLI child process on client disconnect and allows immediate follow-up POST /run", async () => {
    const tmpBin = fs.mkdtempSync(path.join(os.tmpdir(), "framin-bridge-abort-"));
    const pidFile = path.join(tmpBin, "child.pid");
    const fakeScript = path.join(tmpBin, "fake-claude.mjs");
    fs.writeFileSync(
      fakeScript,
      [
        'import fs from "node:fs";',
        'let input = "";',
        'process.stdin.setEncoding("utf8");',
        'process.stdin.on("data", (c) => (input += c));',
        'process.stdin.on("end", () => {',
        '  if (input.startsWith("SLEEP:")) {',
        '    const target = input.slice("SLEEP:".length).trim();',
        '    fs.writeFileSync(target, String(process.pid), "utf8");',
        '    setTimeout(() => {}, 30000);',
        '    return;',
        '  }',
        '  process.stdout.write("ok:" + input);',
        '});',
      ].join("\n"),
      "utf8"
    );
    if (process.platform === "win32") {
      fs.writeFileSync(
        path.join(tmpBin, "claude.cmd"),
        '@echo off\r\n"%~dp0\\fake-claude.mjs" %*\r\n',
        "utf8"
      );
    } else {
      const shim = path.join(tmpBin, "claude");
      fs.writeFileSync(shim, `#!/usr/bin/env node\n${fs.readFileSync(fakeScript, "utf8")}`, "utf8");
      fs.chmodSync(shim, 0o755);
    }

    const origPath = process.env.PATH;
    process.env.PATH = `${tmpBin}${path.delimiter}${origPath || ""}`;

    const abortServer = createBridgeServer({
      token: TEST_TOKEN,
      port: 4317,
      enabledProviders: ["claude"],
    });
    await new Promise((resolve) => abortServer.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${abortServer.address().port}/run`;
    const headers = {
      Origin: ALLOWED_ORIGIN,
      Authorization: `Bearer ${TEST_TOKEN}`,
      "Content-Type": "application/json",
    };

    const isAlive = (pid) => {
      try {
        process.kill(pid, 0);
        return true;
      } catch {
        return false;
      }
    };

    try {
      const controller = new AbortController();
      const firstPromise = fetch(url, {
        method: "POST",
        headers,
        signal: controller.signal,
        body: JSON.stringify({ provider: "claude", prompt: `SLEEP:${pidFile}` }),
      }).catch((err) => {
        if (err?.name !== "AbortError") throw err;
        return null;
      });

      const deadline = Date.now() + 3000;
      while (!fs.existsSync(pidFile) && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      assert.equal(fs.existsSync(pidFile), true, "fake CLI should have written its PID file");
      const childPid = Number(fs.readFileSync(pidFile, "utf8").trim());
      assert.equal(Number.isInteger(childPid) && childPid > 0, true);
      assert.equal(isAlive(childPid), true, "spawned child process should be running");

      // Simulate pressing Stop in Framin Studio.
      controller.abort();
      await firstPromise;

      // Give the loopback TCP FIN a brief moment to trigger disconnect handling, then send follow-up.
      await new Promise((r) => setTimeout(r, 50));
      const followUp = await fetch(url, {
        method: "POST",
        headers,
        body: JSON.stringify({ provider: "claude", prompt: "FAST" }),
      });
      assert.equal(followUp.status, 200);
      assert.deepEqual(await followUp.json(), {
        ok: true,
        text: "ok:FAST",
        provider: "claude",
        model: null,
      });

      // Confirm the aborted child process was actually terminated.
      const killDeadline = Date.now() + 3000;
      while (isAlive(childPid) && Date.now() < killDeadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      assert.equal(isAlive(childPid), false, "aborted child process must be killed");
    } finally {
      process.env.PATH = origPath;
      await new Promise((resolve) => abortServer.close(resolve));
      fs.rmSync(tmpBin, { recursive: true, force: true });
    }
  });

  it("triggers idle auto-shutdown after inactivity and resets on authenticated requests", async () => {
    let shutdownCount = 0;
    let resolveShutdown;
    const shutdownPromise = new Promise((resolve) => {
      resolveShutdown = resolve;
    });

    const idleServer = createBridgeServer({
      token: TEST_TOKEN,
      port: 4317,
      idleTimeoutMs: 80,
      onIdleShutdown: () => {
        shutdownCount += 1;
        idleServer.close(resolveShutdown);
      },
      getProviders: () => ["claude"],
    });
    await new Promise((resolve) => idleServer.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${idleServer.address().port}/health`;
    const headers = {
      Origin: ALLOWED_ORIGIN,
      Authorization: `Bearer ${TEST_TOKEN}`,
    };

    await new Promise((resolve) => setTimeout(resolve, 45));
    const ping = await fetch(url, { headers });
    assert.equal(ping.status, 200);
    assert.equal(shutdownCount, 0);

    await shutdownPromise;
    assert.equal(shutdownCount, 1);
  });
});

describe("framin-bridge CLI helpers", () => {
  it("builds safe args for claude, codex, opencode, and agy", () => {
    assert.deepEqual(buildCliArgs("claude"), [
      "--print",
      "--tools",
      "",
      "--strict-mcp-config",
      "--disable-slash-commands",
      "--output-format",
      "text",
    ]);
    assert.deepEqual(buildCliArgs("claude", "sonnet", "high"), [
      "--print",
      "--tools",
      "",
      "--strict-mcp-config",
      "--disable-slash-commands",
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
      "--sandbox",
      "--input-format",
      "stream-json",
      "--output-format",
      "stream-json",
      "--disable-slash-commands",
    ]);
    assert.deepEqual(buildCliArgs("agy", "gemini-4-neon", "medium"), [
      "--sandbox",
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

  it("parses opt-in provider, token-stdin, dev-origin, and idle timeout flags", () => {
    const def = parseStartFlags(["--token=1234567890abcdef"]);
    assert.deepEqual([...def.enabledProviders], ["claude"]);
    assert.equal(def.allowDevOrigin, false);
    assert.equal(def.tokenStdin, false);

    const optIn = parseStartFlags([
      "--token-stdin",
      "--allow-codex",
      "--allow-opencode",
      "--allow-agy",
      "--allow-dev-origin",
      "--idle-timeout-ms=5000",
    ]);
    assert.deepEqual([...optIn.enabledProviders], ["claude", "codex", "opencode", "agy"]);
    assert.equal(optIn.tokenStdin, true);
    assert.equal(optIn.allowDevOrigin, true);
    assert.equal(optIn.idleTimeoutMs, 5000);

    const explicit = parseStartFlags(["--providers=claude,opencode"]);
    assert.deepEqual([...explicit.enabledProviders], ["claude", "opencode"]);

    assert.throws(() => parseStartFlags(["--providers=bash"]), /Unsupported provider/);
    assert.throws(() => parseStartFlags(["--providers="]), /at least one provider/);
  });

  it("hardens claude and opencode envs and builds minimal daemon env", () => {
    const claudeEnv = buildMinimalEnv("claude");
    assert.equal(claudeEnv.CLAUDE_CODE_DISABLE_FILE_MENTIONS, "1");
    assert.equal(claudeEnv.CLAUDE_CODE_DISABLE_CLAUDE_MDS, "1");
    assert.equal(buildMinimalEnv("opencode").OPENCODE_PERMISSION, '{"*":"deny"}');
    assert.equal(claudeEnv.OPENCODE_PERMISSION, undefined);

    const daemonEnv = buildDaemonEnv("tok-secret-1234567890", {
      PATH: "/usr/bin",
      HOME: "/home/user",
      UNRELATED_SECRET: "should-be-dropped",
      AWS_SECRET_ACCESS_KEY: "should-be-dropped",
    });
    assert.equal(daemonEnv.PATH, "/usr/bin");
    assert.equal(daemonEnv.HOME, "/home/user");
    assert.equal(daemonEnv.FRAMIN_BRIDGE_TOKEN, "tok-secret-1234567890");
    assert.equal(daemonEnv.UNRELATED_SECRET, undefined);
    assert.equal(daemonEnv.AWS_SECRET_ACCESS_KEY, undefined);

    const dir = createSandboxDir();
    try {
      const cfgPath = prepareOpenCodeSandbox(dir);
      assert.equal(fs.readFileSync(cfgPath, "utf8"), OPENCODE_DENY_CONFIG);
      assert.deepEqual(JSON.parse(OPENCODE_DENY_CONFIG).permission, { "*": "deny" });
    } finally {
      cleanupSandboxDir(dir);
    }
    assert.equal(fs.existsSync(dir), false);
  });

  it("strictly caps buffered output at MAX_OUTPUT_BYTES", () => {
    const chunks = [];
    let bytes = 0;
    bytes = appendBoundedOutput(chunks, bytes, Buffer.from("abcdef"), 8);
    bytes = appendBoundedOutput(chunks, bytes, Buffer.from("ghijkl"), 8);
    bytes = appendBoundedOutput(chunks, bytes, Buffer.from("mnop"), 8);
    assert.equal(bytes, 8);
    assert.equal(Buffer.concat(chunks).toString("utf8"), "abcdefgh");
  });

  it("never sends a Bearer token when OPTIONS /health omits X-Framin-Bridge", async () => {
    const calls = [];
    const conflictRes = await probeRunningBridge({
      token: TEST_TOKEN,
      port: 4317,
      fetchImpl: async (url, init) => {
        calls.push({ url, method: init?.method || "GET", headers: init?.headers });
        return { ok: true, headers: new Headers() };
      },
    });
    assert.equal(conflictRes.status, "other-service");
    assert.deepEqual(calls, [{ url: "http://127.0.0.1:4317/health", method: "OPTIONS", headers: undefined }]);

    const bridgeCalls = [];
    const bridgeRes = await probeRunningBridge({
      token: TEST_TOKEN,
      port: 4317,
      fetchImpl: async (url, init) => {
        bridgeCalls.push({ url, method: init?.method || "GET" });
        if (init?.method === "OPTIONS") {
          return {
            ok: true,
            headers: new Headers({ [BRIDGE_HEADER_NAME]: BRIDGE_HEADER_VALUE }),
          };
        }
        return {
          ok: true,
          json: async () => ({
            ok: true,
            version: VERSION,
            port: 4317,
            pid: 4242,
            providers: ["claude"],
          }),
        };
      },
    });
    assert.equal(bridgeRes.status, "bridge");
    assert.equal(bridgeRes.health?.pid, 4242);
    assert.deepEqual(bridgeCalls, [
      { url: "http://127.0.0.1:4317/health", method: "OPTIONS" },
      { url: "http://127.0.0.1:4317/health", method: "GET" },
    ]);
  });
});
