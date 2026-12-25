import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { createBridgeServer, VERSION } from "../bin/framin-bridge.mjs";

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
      getProviders: () => ["claude", "gemini"],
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
      providers: ["claude", "gemini"],
    });
  });

  it("rejects non-whitelisted providers on POST /run", async () => {
    const res = await fetch(`${baseUrl}/run`, {
      method: "POST",
      headers: {
        Origin: ALLOWED_ORIGIN,
        Authorization: `Bearer ${TEST_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ provider: "bash", prompt: "whoami" }),
    });
    assert.equal(res.status, 400);
    const json = await res.json();
    assert.equal(json.ok, false);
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
      prompt: "Block a shot",
    });
    assert.deepEqual(await good.json(), {
      ok: true,
      text: "echo:Block a shot",
      provider: "claude",
      model: "claude-sonnet-4-20250514",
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
      body: JSON.stringify({ provider: "gemini", prompt: "   " }),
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
