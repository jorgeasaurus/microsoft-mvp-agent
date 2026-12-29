import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  EXIT_CODES,
  MVP_ACTIVITY_TYPE_RULES,
  SPA_REFRESH_TOKEN_MAX_LIFETIME_MS,
} from "../dist/core/constants.js";
import { MemorySessionStore, type StoredSession } from "../dist/core/keychain.js";
import {
  MemoryPkceStateStore,
  RemoteConfigError,
  UpstashRedisRateLimiter,
  UpstashRedisSessionStore,
  createRateLimiterFromEnv,
  decryptJson,
  encryptJson,
  parseEncryptionKey,
} from "../dist/core/remote-store.js";
import {
  createDepsFromEnv,
  handleAuthLoginGet,
  handleAuthLoginRequest,
  handleAuthPushRequest,
  handleConfigError,
  handleMcpRequest,
  handleMetadataRequest,
  resetPublicMetadataCache,
  resetRateLimits,
  verifyBearerApiKey,
} from "../dist/vercel/handlers.js";
import { makeFakeJwt } from "./fake-tokens.ts";

const FIXTURE_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "fixtures"
);
const LIVE_SITECONTENT = JSON.parse(
  fs.readFileSync(path.join(FIXTURE_DIR, "sitecontent.json"), "utf8")
);

const API_KEY = "test-vercel-mcp-api-key-super-secret";
const PREVIOUS_API_KEY = "test-vercel-mcp-api-key-previous-secret";
const ENC_KEY_HEX = crypto.randomBytes(32).toString("hex");

function makeSession(): StoredSession {
  const now = Date.now();
  return {
    upn: "remote-mvp@example.com",
    userProfileId: 9090,
    userProfileIdentifier: "12345678-1234-1234-1234-1234567890ab",
    tenant: "MVP",
    refreshToken: "0.AXoA_remote_refresh_token_secret_9876543210",
    mvpAccessToken: makeFakeJwt({ sub: "remote" }, "sig_remote_123456"),
    mvpAccessTokenExpiresAt: now + 3600_000,
    refreshTokenIssuedAt: now,
    refreshTokenMaxExpiresAt: now + SPA_REFRESH_TOKEN_MAX_LIFETIME_MS,
  };
}

describe("AES-256-GCM Encryption & Upstash Redis SessionStore", () => {
  it("encrypts/decrypts payloads with AAD, rejects tampered ciphertexts, wrong AAD, and short IV/tags", () => {
    const key = parseEncryptionKey(ENC_KEY_HEX);
    const enc = encryptJson(
      { hello: "world", secret: "0.AXoA_test" },
      key,
      "mvp:session:default"
    );
    assert.ok(!enc.includes("0.AXoA_test"));
    assert.ok(enc.startsWith("v2."));
    assert.deepEqual(decryptJson(enc, key, "mvp:session:default"), {
      hello: "world",
      secret: "0.AXoA_test",
    });

    // Wrong AAD (e.g. swapping PKCE & session envelopes) must fail
    assert.throws(() => decryptJson(enc, key, "mvp:pkce:state1"));

    // Tampered ciphertext must fail
    const parts = enc.split(".");
    parts[3] = parts[3]!.slice(0, -2) + "AA";
    assert.throws(() => decryptJson(parts.join("."), key, "mvp:session:default"));

    // Short authTag must fail explicitly
    const shortTag = [parts[0], parts[1], Buffer.from("short").toString("base64url"), enc.split(".")[3]].join(".");
    assert.throws(() => decryptJson(shortTag, key, "mvp:session:default"), /tag length/);
  });

  it("stores encrypted sessions with <=24h TTL and atomic GETDEL PKCE state via Upstash REST", async () => {
    const kv = new Map<string, string>();
    const commands: Array<Array<string | number>> = [];

    const mockFetch: typeof fetch = async (_input, init) => {
      const cmd = JSON.parse(String(init?.body)) as Array<string | number>;
      commands.push(cmd);
      const [op, key, arg2, arg3] = cmd;
      if (op === "SETEX") {
        kv.set(String(key), String(arg3));
        return new Response(JSON.stringify({ result: "OK" }), { status: 200 });
      }
      if (op === "GET") {
        return new Response(
          JSON.stringify({ result: kv.get(String(key)) ?? null }),
          { status: 200 }
        );
      }
      if (op === "GETDEL") {
        const val = kv.get(String(key)) ?? null;
        kv.delete(String(key));
        return new Response(JSON.stringify({ result: val }), { status: 200 });
      }
      if (op === "DEL") {
        kv.delete(String(key));
        return new Response(JSON.stringify({ result: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ error: "unsupported" }), {
        status: 400,
      });
    };

    const store = new UpstashRedisSessionStore({
      restUrl: "https://mock.upstash.io",
      restToken: "mock-token",
      encryptionKey: ENC_KEY_HEX,
      fetchImpl: mockFetch,
    });

    const session = makeSession();
    await store.save(session);

    // Ciphertext stored in Redis must never contain plaintext tokens
    const rawStored = kv.get("mvp:session:default")!;
    assert.ok(rawStored.startsWith("v2."));
    assert.ok(!rawStored.includes(session.refreshToken));
    assert.ok(!rawStored.includes(session.mvpAccessToken!));

    const setexCmd = commands.find((c) => c[0] === "SETEX");
    assert.ok(Number(setexCmd?.[2]) <= 86400);

    const loaded = await store.load();
    assert.deepEqual(loaded, session);

    // PKCE state is single-use via atomic GETDEL
    await store.savePending("state-1", {
      codeVerifier: "verifier-secret",
      redirectUri: "https://mvp.microsoft.com",
      createdAt: Date.now(),
    });
    const first = await store.consumePending("state-1");
    assert.equal(first?.codeVerifier, "verifier-secret");
    assert.ok(commands.some((c) => c[0] === "GETDEL" && c[1] === "mvp:pkce:state-1"));
    const second = await store.consumePending("state-1");
    assert.equal(second, null);
  });
});

describe("Vercel Streamable HTTP MCP & Remote Auth Routes", () => {
  it("rejects unauthenticated requests with 401", async () => {
    const store = new MemorySessionStore();
    const res = await handleMcpRequest(
      new Request("https://mvp.vercel.app/api/mcp", { method: "POST" }),
      { store, apiKey: API_KEY }
    );
    assert.equal(res.status, 401);

    const pushRes = await handleAuthPushRequest(
      new Request("https://mvp.vercel.app/api/auth/push", {
        method: "POST",
        headers: { Authorization: "Bearer wrong-key" },
      }),
      { store, apiKey: API_KEY }
    );
    assert.equal(pushRes.status, 401);
  });

  it("enforces ALLOW_REMOTE_DELETE=false by default and serves tools/list + tools/call over HTTP", async () => {
    const store = new MemorySessionStore();
    const mockFetch: typeof fetch = async (input) => {
      if (String(input).includes("/SiteContent/Activity/Common/Data")) {
        return new Response(JSON.stringify(LIVE_SITECONTENT), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    };

    const listReq = new Request("https://mvp.vercel.app/api/mcp", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${API_KEY}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
        params: {},
      }),
    });

    const listRes = await handleMcpRequest(listReq, {
      store,
      apiKey: API_KEY,
      allowDelete: false,
      fetchImpl: mockFetch,
    });
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as {
      result: { tools: Array<{ name: string }> };
    };
    const names = listBody.result.tools.map((t) => t.name);
    assert.equal(names.length, 9);
    assert.ok(!names.includes("mvp_delete_activity"));

    // Push a session via /api/auth/push and verify /api/mcp sees it redacted
    const session = makeSession();
    const pushRes = await handleAuthPushRequest(
      new Request("https://mvp.vercel.app/api/auth/push", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(session),
      }),
      { store, apiKey: API_KEY, fetchImpl: mockFetch }
    );
    assert.equal(pushRes.status, 200);
    const pushText = await pushRes.text();
    assert.ok(!pushText.includes(session.refreshToken));
    assert.ok(!pushText.includes(session.mvpAccessToken!));

    const statusRes = await handleMcpRequest(
      new Request("https://mvp.vercel.app/api/mcp", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${API_KEY}`,
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "mvp_auth_status", arguments: {} },
        }),
      }),
      { store, apiKey: API_KEY, allowDelete: false, fetchImpl: mockFetch }
    );
    assert.equal(statusRes.status, 200);
    const statusBody = (await statusRes.json()) as {
      result: { content: Array<{ text: string }> };
    };
    const statusParsed = JSON.parse(statusBody.result.content[0]!.text) as {
      authenticated: boolean;
      upn: string;
    };
    assert.equal(statusParsed.authenticated, true);
    assert.equal(statusParsed.upn, "remote-mvp@example.com");
  });

  it("supports GET /login HTML fallback and POST start + complete PKCE exchange", async () => {
    const store = new MemorySessionStore();
    const pkceStore = new MemoryPkceStateStore();
    let tokenCalls = 0;

    const graphToken = makeFakeJwt({ sub: "g" }, "sig_graph");
    const mvpToken = makeFakeJwt({ sub: "m" }, "sig_mvp_token");

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes("/oauth2/v2.0/token")) {
        tokenCalls++;
        if (tokenCalls === 1) {
          return new Response(
            JSON.stringify({
              access_token: graphToken,
              refresh_token: "0.AXoA_graph_refresh_token_1234567890",
              expires_in: 3600,
            }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({
            access_token: mvpToken,
            refresh_token: "0.AXoA_mvp_refresh_token_9876543210",
            expires_in: 28800,
          }),
          { status: 200 }
        );
      }
      if (url.includes("graph.microsoft.com/v1.0/me")) {
        return new Response(
          JSON.stringify({ userPrincipalName: "web-login@example.com" }),
          { status: 200 }
        );
      }
      if (url.includes("/UserStatus/")) {
        return new Response(
          JSON.stringify({
            userStatusModel: {
              id: 5555,
              userProfileIdentifier: "aaaaaaaa-bbbb-cccc-dddd-ffffffffffff",
            },
          }),
          { status: 200 }
        );
      }
      return new Response("Not Found", { status: 404 });
    };

    const getRes = await handleAuthLoginRequest(
      new Request("https://mvp.vercel.app/api/auth/login", { method: "GET" }),
      { store, pkceStore, apiKey: API_KEY, fetchImpl: mockFetch }
    );
    assert.equal(getRes.status, 200);
    assert.ok((await getRes.text()).includes("Start Microsoft Sign-In"));

    const startRes = await handleAuthLoginRequest(
      new Request("https://mvp.vercel.app/api/auth/login", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ action: "start" }),
      }),
      { store, pkceStore, apiKey: API_KEY, fetchImpl: mockFetch }
    );
    assert.equal(startRes.status, 200);
    const startData = (await startRes.json()) as {
      authorizeUrl: string;
      state: string;
    };
    assert.ok(startData.authorizeUrl.includes("login.microsoftonline.com"));

    const completeRes = await handleAuthLoginRequest(
      new Request("https://mvp.vercel.app/api/auth/login", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          action: "complete",
          state: startData.state,
          redirectUrl: `https://mvp.microsoft.com/#code=fake-auth-code&state=${startData.state}`,
        }),
      }),
      { store, pkceStore, apiKey: API_KEY, fetchImpl: mockFetch }
    );
    assert.equal(completeRes.status, 200);
    const completeText = await completeRes.text();
    assert.ok(!completeText.includes("0.AXoA_"));
    assert.ok(!completeText.includes(graphToken));
    assert.ok(!completeText.includes(mvpToken));
    const completeJson = JSON.parse(completeText) as {
      loggedIn: boolean;
      status: { upn: string; userProfileId: number };
    };
    assert.equal(completeJson.loggedIn, true);
    assert.equal(completeJson.status.upn, "web-login@example.com");
    assert.equal(completeJson.status.userProfileId, 5555);
  });

  it("supports dual-key rotation via MCP_API_KEY_PREVIOUS across all authenticated routes", async () => {
    resetRateLimits();
    const store = new MemorySessionStore();
    const pkceStore = new MemoryPkceStateStore();
    const wrongKeySameLength = "x".repeat(API_KEY.length);

    // verifyBearerApiKey unit checks
    const makeAuthReq = (token: string) =>
      new Request("https://mvp.vercel.app/api/mcp", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });

    // Previous key unset behaves exactly as before
    assert.equal(verifyBearerApiKey(makeAuthReq(API_KEY), API_KEY), true);
    assert.equal(verifyBearerApiKey(makeAuthReq(PREVIOUS_API_KEY), API_KEY), false);
    assert.equal(verifyBearerApiKey(makeAuthReq(wrongKeySameLength), API_KEY), false);

    // Previous key set accepts both current and previous keys, rejects wrong/short/empty keys
    assert.equal(verifyBearerApiKey(makeAuthReq(API_KEY), API_KEY, PREVIOUS_API_KEY), true);
    assert.equal(verifyBearerApiKey(makeAuthReq(PREVIOUS_API_KEY), API_KEY, PREVIOUS_API_KEY), true);
    assert.equal(verifyBearerApiKey(makeAuthReq(API_KEY), API_KEY, API_KEY), true);
    assert.equal(verifyBearerApiKey(makeAuthReq(wrongKeySameLength), API_KEY, PREVIOUS_API_KEY), false);
    assert.equal(verifyBearerApiKey(makeAuthReq("short-wrong-key"), API_KEY, PREVIOUS_API_KEY), false);
    assert.equal(verifyBearerApiKey(makeAuthReq(API_KEY), API_KEY, ""), false);
    assert.equal(verifyBearerApiKey(makeAuthReq(API_KEY), API_KEY, "too-short"), false);
    // Comma-separated keys inside MCP_API_KEY are not split
    assert.equal(verifyBearerApiKey(makeAuthReq(API_KEY), `${API_KEY},${PREVIOUS_API_KEY}`), false);

    // createDepsFromEnv: unset vs valid vs empty/whitespace/short MCP_API_KEY_PREVIOUS
    const baseEnv = {
      MCP_API_KEY: API_KEY,
      SESSION_ENCRYPTION_KEY: ENC_KEY_HEX,
      UPSTASH_REDIS_REST_URL: "https://mock.upstash.io",
      UPSTASH_REDIS_REST_TOKEN: "tok",
    };
    const singleDeps = createDepsFromEnv(baseEnv);
    assert.equal(singleDeps.apiKey, API_KEY);
    assert.equal(singleDeps.previousApiKey, undefined);

    const dualDepsFromEnv = createDepsFromEnv({
      ...baseEnv,
      MCP_API_KEY_PREVIOUS: `  ${PREVIOUS_API_KEY}  `,
    });
    assert.equal(dualDepsFromEnv.apiKey, API_KEY);
    assert.equal(dualDepsFromEnv.previousApiKey, PREVIOUS_API_KEY);

    for (const invalidPrev of ["", "   ", "too-short", "a".repeat(31)]) {
      assert.throws(
        () =>
          createDepsFromEnv({
            ...baseEnv,
            MCP_API_KEY_PREVIOUS: invalidPrev,
          }),
        RemoteConfigError
      );
    }

    const dualDeps = {
      store,
      pkceStore,
      apiKey: API_KEY,
      previousApiKey: PREVIOUS_API_KEY,
    };

    // /api/mcp accepts current and previous keys, rejects wrong key
    const makeMcpReq = (token: string, id: number) =>
      new Request("https://mvp.vercel.app/api/mcp", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          method: "tools/list",
          params: {},
        }),
      });

    assert.equal((await handleMcpRequest(makeMcpReq(PREVIOUS_API_KEY, 1), dualDeps)).status, 200);
    assert.equal((await handleMcpRequest(makeMcpReq(API_KEY, 2), dualDeps)).status, 200);
    assert.equal((await handleMcpRequest(makeMcpReq(wrongKeySameLength, 3), dualDeps)).status, 401);
    assert.equal(
      (await handleMcpRequest(makeMcpReq(PREVIOUS_API_KEY, 4), { store, apiKey: API_KEY })).status,
      401
    );

    // /api/auth/push accepts current and previous keys, rejects wrong key
    const makePushReq = (token: string) =>
      new Request("https://mvp.vercel.app/api/auth/push", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(makeSession()),
      });

    assert.equal((await handleAuthPushRequest(makePushReq(PREVIOUS_API_KEY), dualDeps)).status, 200);
    assert.equal((await handleAuthPushRequest(makePushReq(API_KEY), dualDeps)).status, 200);
    assert.equal((await handleAuthPushRequest(makePushReq(wrongKeySameLength), dualDeps)).status, 401);

    // /api/auth/login POST accepts current and previous keys, rejects wrong key
    const makeLoginReq = (token: string) =>
      new Request("https://mvp.vercel.app/api/auth/login", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ action: "start" }),
      });

    assert.equal((await handleAuthLoginRequest(makeLoginReq(PREVIOUS_API_KEY), dualDeps)).status, 200);
    assert.equal((await handleAuthLoginRequest(makeLoginReq(API_KEY), dualDeps)).status, 200);
    assert.equal((await handleAuthLoginRequest(makeLoginReq(wrongKeySameLength), dualDeps)).status, 401);

    resetRateLimits();
  });
});

describe("Vercel Landing Page, /api/metadata & Contract Parity", () => {
  const repoRoot = path.resolve(FIXTURE_DIR, "../..");

  it("enforces M8/M9/Low remote hardening: 405 on GET/DELETE /mcp, >=32-byte key, config vs runtime errors, CSP on /login, DELETE /api/auth/push, and /api/metadata query rejection", async () => {
    const store = new MemorySessionStore(makeSession());

    // Stateless MCP returns 405 on GET and DELETE
    const getRes = await handleMcpRequest(
      new Request("https://mvp.vercel.app/api/mcp", { method: "GET" }),
      { store, apiKey: API_KEY }
    );
    assert.equal(getRes.status, 405);
    assert.equal(getRes.headers.get("allow"), "POST");

    const delMcpRes = await handleMcpRequest(
      new Request("https://mvp.vercel.app/api/mcp", { method: "DELETE" }),
      { store, apiKey: API_KEY }
    );
    assert.equal(delMcpRes.status, 405);

    // Short MCP_API_KEY (<32 bytes) rejected at config time
    assert.throws(
      () =>
        createDepsFromEnv({
          MCP_API_KEY: "too-short",
          SESSION_ENCRYPTION_KEY: ENC_KEY_HEX,
          UPSTASH_REDIS_REST_URL: "https://mock.upstash.io",
          UPSTASH_REDIS_REST_TOKEN: "tok",
        }),
      RemoteConfigError
    );

    // handleConfigError separates 503 (no env var names) from 502 runtime errors
    const cfgRes = handleConfigError(new RemoteConfigError("missing key"));
    assert.equal(cfgRes.status, 503);
    const cfgText = await cfgRes.text();
    assert.ok(!cfgText.includes("UPSTASH_REDIS_REST_TOKEN"));
    const runtimeRes = handleConfigError(new Error("Redis connection refused"));
    assert.equal(runtimeRes.status, 502);

    // /login HTML includes strict CSP + Referrer-Policy
    const loginHtmlRes = handleAuthLoginGet();
    assert.equal(loginHtmlRes.status, 200);
    assert.ok(loginHtmlRes.headers.get("content-security-policy")?.includes("frame-ancestors 'none'"));
    assert.equal(loginHtmlRes.headers.get("referrer-policy"), "no-referrer");

    // DELETE /api/auth/push clears remote session
    const clearRes = await handleAuthPushRequest(
      new Request("https://mvp.vercel.app/api/auth/push", {
        method: "DELETE",
        headers: { Authorization: `Bearer ${API_KEY}` },
      }),
      { store, apiKey: API_KEY }
    );
    assert.equal(clearRes.status, 200);
    assert.equal(store.load(), null);

    // M9: /api/metadata rejects query strings (prevents CDN cache bypass)
    resetPublicMetadataCache();
    resetRateLimits();
    const badMetaRes = await handleMetadataRequest(
      new Request("https://mvp.vercel.app/api/metadata?bust=123", { method: "GET" })
    );
    assert.equal(badMetaRes.status, 400);

    // Rate limiting returns 429 + Retry-After after 20 requests/min on /api/auth/push
    resetRateLimits();
    let lastStatus = 0;
    let retryAfter: string | null = null;
    for (let i = 0; i < 21; i++) {
      const r = await handleAuthPushRequest(
        new Request("https://mvp.vercel.app/api/auth/push", {
          method: "POST",
          headers: { "x-vercel-forwarded-for": "203.0.113.42" },
        }),
        { store, apiKey: API_KEY }
      );
      lastStatus = r.status;
      retryAfter = r.headers.get("retry-after");
    }
    assert.equal(lastStatus, 429);
    assert.ok(Number(retryAfter) >= 1);
    resetRateLimits();
  });

  it("serves public cached live SiteContent via handleMetadataRequest", async () => {
    const mockFetch: typeof fetch = async () =>
      new Response(JSON.stringify(LIVE_SITECONTENT), { status: 200 });
    const res = await handleMetadataRequest(
      new Request("https://mvp.vercel.app/api/metadata", { method: "GET" }),
      { fetchImpl: mockFetch }
    );
    assert.equal(res.status, 200);
    assert.ok(res.headers.get("cache-control")?.includes("s-maxage=3600"));
    const body = (await res.json()) as { activityTypes: unknown[] };
    assert.equal(body.activityTypes.length, 13);
  });

  it("keeps public/index.html, public/docs.html, public/bayer-field.js, public/site-data.json, public/llms.txt, and public/SKILL.md in exact parity with src/", () => {
    const html = fs.readFileSync(
      path.join(repoRoot, "public/index.html"),
      "utf8"
    );
    const docsHtml = fs.readFileSync(
      path.join(repoRoot, "public/docs.html"),
      "utf8"
    );
    const bayerJs = fs.readFileSync(
      path.join(repoRoot, "public/bayer-field.js"),
      "utf8"
    );

    // Simple Get Started landing page links to /docs and GitHub
    assert.ok(html.includes('id="bg-canvas"'));
    assert.ok(html.includes('id="get-started"'));
    assert.ok(html.includes('id="setup-picker"'));
    assert.ok(html.includes('href="/docs"'));
    assert.ok(html.includes('href="/docs#self-hosting"'));
    assert.ok(html.includes("https://github.com/jorgeasaurus/microsoft-mvp-agent"));
    assert.ok(html.includes('rel="alternate" type="text/plain" href="/llms.txt"'));
    assert.ok(html.includes('data-value="grok"'));
    assert.ok(html.includes('grok mcp add microsoft-mvp -- node'));
    assert.ok(html.includes('data-value="agent"'));
    assert.ok(!html.includes('href="/login"'), "Home page should keep /login in /docs#self-hosting");
    assert.ok(!html.includes('id="playground"'));

    // Technical stub /docs hosts the playground, contracts, and self-hosting anchor
    assert.ok(docsHtml.includes('id="playground"'));
    assert.ok(docsHtml.includes('id="contracts"'));
    assert.ok(docsHtml.includes('data-hash="self-hosting"'));
    assert.ok(docsHtml.includes("https://github.com/jorgeasaurus/microsoft-mvp-agent"));

    // Open Graph & Twitter social card tags + valid 1200x630 PNG asset
    assert.ok(html.includes('property="og:image" content="https://mvp.jorgeasaur.us/og-image.png"'));
    assert.ok(html.includes('name="twitter:card" content="summary_large_image"'));
    assert.ok(docsHtml.includes('property="og:image" content="https://mvp.jorgeasaur.us/og-image.png"'));
    assert.ok(docsHtml.includes('name="twitter:card" content="summary_large_image"'));
    const ogPng = fs.readFileSync(path.join(repoRoot, "public/og-image.png"));
    assert.equal(ogPng.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
    assert.equal(ogPng.readUInt32BE(16), 1200);
    assert.equal(ogPng.readUInt32BE(20), 630);

    // Vercel Web Analytics script on both public pages (omitted on /login)
    assert.ok(html.includes('/_vercel/insights/script.js'));
    assert.ok(docsHtml.includes('/_vercel/insights/script.js'));

    // Verify JS parses cleanly on all scripts
    assert.doesNotThrow(() => new Function(bayerJs));
    const homeScript = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(homeScript?.[1]);
    assert.doesNotThrow(() => new Function(homeScript[1]!));
    const docsScript = docsHtml.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(docsScript?.[1]);
    assert.doesNotThrow(() => new Function(docsScript[1]!));

    // Verify build-generated site-data.json matches src/core/constants.ts
    const siteData = JSON.parse(
      fs.readFileSync(path.join(repoRoot, "public/site-data.json"), "utf8")
    ) as {
      exitCodes: Record<string, number>;
      mcpTools: Array<{ name: string }>;
      activityTypes: Array<{ name: string }>;
    };
    assert.deepEqual(siteData.exitCodes, EXIT_CODES);
    assert.equal(siteData.mcpTools.length, 10);
    assert.equal(
      siteData.activityTypes.length,
      Object.keys(MVP_ACTIVITY_TYPE_RULES).length
    );
    for (const typeName of Object.keys(MVP_ACTIVITY_TYPE_RULES)) {
      assert.ok(
        siteData.activityTypes.some((t) => t.name === typeName),
        `Missing activity type '${typeName}' in public/site-data.json`
      );
    }

    // Verify public/llms.txt contains every MCP tool & activity type
    const llms = fs.readFileSync(
      path.join(repoRoot, "public/llms.txt"),
      "utf8"
    );
    assert.ok(llms.includes("https://github.com/jorgeasaurus/microsoft-mvp-agent"));
    assert.ok(llms.includes("/docs"));
    for (const tool of siteData.mcpTools) {
      assert.ok(llms.includes(tool.name), `Missing tool '${tool.name}' in public/llms.txt`);
    }
    for (const typeName of Object.keys(MVP_ACTIVITY_TYPE_RULES)) {
      assert.ok(llms.includes(typeName), `Missing type '${typeName}' in public/llms.txt`);
    }

    // Verify public/SKILL.md and public/references/activity-rules.md match canonical skills/
    const srcSkill = fs.readFileSync(
      path.join(repoRoot, "skills/microsoft-mvp/SKILL.md"),
      "utf8"
    );
    const pubSkill = fs.readFileSync(
      path.join(repoRoot, "public/SKILL.md"),
      "utf8"
    );
    assert.equal(pubSkill, srcSkill);

    const srcRules = fs.readFileSync(
      path.join(repoRoot, "skills/microsoft-mvp/references/activity-rules.md"),
      "utf8"
    );
    const pubRules = fs.readFileSync(
      path.join(repoRoot, "public/references/activity-rules.md"),
      "utf8"
    );
    assert.equal(pubRules, srcRules);

    const vercelCfg = JSON.parse(
      fs.readFileSync(path.join(repoRoot, "vercel.json"), "utf8")
    ) as {
      outputDirectory: string;
      rewrites: Array<{ source: string }>;
      headers: Array<{ source: string; headers: Array<{ key: string; value: string }> }>;
    };
    assert.equal(vercelCfg.outputDirectory, "public");
    assert.ok(vercelCfg.rewrites.some((r) => r.source === "/docs"));
    assert.ok(vercelCfg.rewrites.some((r) => r.source === "/mcp"));
    assert.ok(vercelCfg.rewrites.some((r) => r.source === "/login"));
    const globalHeaders = vercelCfg.headers.find((h) => h.source === "/(.*)")?.headers ?? [];
    assert.ok(globalHeaders.some((h) => h.key === "Content-Security-Policy"));
    assert.ok(globalHeaders.some((h) => h.key === "Permissions-Policy"));
    const loginHeaders = vercelCfg.headers.find((h) => h.source === "/login")?.headers ?? [];
    assert.ok(
      loginHeaders
        .find((h) => h.key === "Content-Security-Policy")
        ?.value.includes("default-src 'none'")
    );
    assert.equal(
      loginHeaders.find((h) => h.key === "Referrer-Policy")?.value,
      "no-referrer"
    );
  });

  it("backs Vercel rate limiting with Upstash Redis atomic INCR+EXPIRE across isolates and keeps /login script JSON parsing safe", async () => {
    const counters = new Map<string, { count: number; ttl: number }>();
    const seenCommands: Array<Array<string | number>> = [];

    const mockRedisFetch: typeof fetch = async (_input, init) => {
      const cmd = JSON.parse(String(init?.body)) as Array<string | number>;
      seenCommands.push(cmd);
      if (cmd[0] === "EVAL") {
        const script = String(cmd[1]);
        const redisKey = String(cmd[3]);
        const windowSec = Number(cmd[4]);
        assert.ok(script.includes("INCR") && script.includes("EXPIRE"));
        const entry = counters.get(redisKey) ?? { count: 0, ttl: windowSec };
        entry.count++;
        counters.set(redisKey, entry);
        return new Response(
          JSON.stringify({ result: [entry.count, entry.ttl] }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ result: null }), { status: 200 });
    };

    const redisStore = new UpstashRedisSessionStore({
      restUrl: "https://mock.upstash.io",
      restToken: "mock-token",
      encryptionKey: ENC_KEY_HEX,
      fetchImpl: mockRedisFetch,
    });

    // Simulate separate serverless isolates clearing process-local state between requests
    for (let i = 0; i < 20; i++) {
      resetRateLimits();
      const res = await handleAuthPushRequest(
        new Request("https://mvp.vercel.app/api/auth/push", {
          method: "POST",
          headers: { "x-vercel-forwarded-for": "198.51.100.7" },
        }),
        { store: redisStore, apiKey: API_KEY }
      );
      assert.equal(res.status, 401);
    }

    // 21st request from a "fresh isolate" (resetRateLimits) still hits Redis 429
    resetRateLimits();
    const blocked = await handleAuthPushRequest(
      new Request("https://mvp.vercel.app/api/auth/push", {
        method: "POST",
        headers: { "x-vercel-forwarded-for": "198.51.100.7" },
      }),
      { store: redisStore, apiKey: API_KEY }
    );
    assert.equal(blocked.status, 429);
    assert.equal(blocked.headers.get("retry-after"), "60");
    assert.ok(
      seenCommands.some(
        (c) => c[0] === "EVAL" && c[3] === "mvp:rl:auth_push:198.51.100.7"
      )
    );

    // /api/metadata also enforces UpstashRedisRateLimiter when configured
    const metaLimiter = new UpstashRedisRateLimiter({
      restUrl: "https://mock.upstash.io",
      restToken: "mock-token",
      fetchImpl: mockRedisFetch,
    });
    const mockSiteFetch: typeof fetch = async () =>
      new Response(JSON.stringify(LIVE_SITECONTENT), { status: 200 });
    for (let i = 0; i < 60; i++) {
      const r = await handleMetadataRequest(
        new Request("https://mvp.vercel.app/api/metadata", {
          method: "GET",
          headers: { "x-vercel-forwarded-for": "198.51.100.9" },
        }),
        { fetchImpl: mockSiteFetch, rateLimiter: metaLimiter }
      );
      assert.equal(r.status, 200);
    }
    const metaBlocked = await handleMetadataRequest(
      new Request("https://mvp.vercel.app/api/metadata", {
        method: "GET",
        headers: { "x-vercel-forwarded-for": "198.51.100.9" },
      }),
      { fetchImpl: mockSiteFetch, rateLimiter: metaLimiter }
    );
    assert.equal(metaBlocked.status, 429);

    // createRateLimiterFromEnv returns null when unconfigured and limiter when env is set
    assert.equal(createRateLimiterFromEnv({}), null);
    assert.ok(
      createRateLimiterFromEnv({
        UPSTASH_REDIS_REST_URL: "https://mock.upstash.io",
        UPSTASH_REDIS_REST_TOKEN: "tok",
      }) instanceof UpstashRedisRateLimiter
    );

    // /login inline script compiles cleanly and uses safe JSON parsing (no bare res.json())
    const loginHtml = await handleAuthLoginGet().text();
    const loginScript = loginHtml.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(loginScript?.[1]);
    assert.doesNotThrow(() => new Function(loginScript[1]!));
    assert.ok(loginScript[1]!.includes("parseJsonSafe"));
    assert.ok(!loginScript[1]!.includes("res.json()"));
  });
});
