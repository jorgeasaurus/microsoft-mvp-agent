import crypto from "node:crypto";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";
import {
  MvpAuthManager,
  buildPkceAuthRequest,
  parseRedirectFragment,
} from "../core/auth.js";
import type { SessionStore, StoredSession } from "../core/keychain.js";
import { MetadataCache } from "../core/metadata.js";
import { redactObject, safeErrorMessage } from "../core/redact.js";
import {
  RemoteConfigError,
  createRateLimiterFromEnv,
  createRemoteStoreFromEnv,
  type PkceStateStore,
  type RateLimiter,
} from "../core/remote-store.js";
import { createMvpMcpServer } from "../mcp/server.js";

const MIN_API_KEY_BYTES = 32;
const PUBLIC_METADATA_TTL_MS = 10 * 60 * 1000;
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_BUCKETS = 2000;

interface RateLimitBucket {
  count: number;
  resetAt: number;
}

const rateLimitBuckets = new Map<string, RateLimitBucket>();
let sharedMetadataRateLimiter: RateLimiter | null | undefined;

export function resetRateLimits(): void {
  rateLimitBuckets.clear();
  sharedMetadataRateLimiter = undefined;
}

function getClientIp(request: Request): string {
  const vercelFwd = request.headers.get("x-vercel-forwarded-for");
  if (vercelFwd) return vercelFwd.split(",")[0]!.trim() || "unknown";
  const fwd = request.headers.get("x-forwarded-for");
  if (fwd) return fwd.split(",")[0]!.trim() || "unknown";
  const realIp = request.headers.get("x-real-ip");
  if (realIp) return realIp.trim() || "unknown";
  return "local";
}

function isRateLimiter(value: unknown): value is RateLimiter {
  return (
    value !== null &&
    typeof value === "object" &&
    typeof (value as { consume?: unknown }).consume === "function"
  );
}

function rateLimitedResponse(retryAfterSeconds: number): Response {
  return jsonResponse(
    {
      error: "RATE_LIMITED",
      message: "Too many requests. Retry shortly.",
      retryAfterSeconds,
    },
    429,
    { "Retry-After": String(retryAfterSeconds) }
  );
}

function checkRateLimitInMemory(
  key: string,
  limit: number,
  windowMs: number
): Response | null {
  const now = Date.now();
  const existing = rateLimitBuckets.get(key);

  if (!existing || now >= existing.resetAt) {
    if (rateLimitBuckets.size >= RATE_LIMIT_MAX_BUCKETS) {
      for (const [k, v] of rateLimitBuckets) {
        if (now >= v.resetAt) rateLimitBuckets.delete(k);
      }
      if (rateLimitBuckets.size >= RATE_LIMIT_MAX_BUCKETS) {
        const oldestKey = rateLimitBuckets.keys().next().value;
        if (oldestKey) rateLimitBuckets.delete(oldestKey);
      }
    }
    rateLimitBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return null;
  }

  existing.count++;
  if (existing.count > limit) {
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil((existing.resetAt - now) / 1000)
    );
    return rateLimitedResponse(retryAfterSeconds);
  }
  return null;
}

async function checkRateLimit(
  request: Request,
  scope: string,
  limit: number,
  options?: {
    windowMs?: number;
    rateLimiter?: RateLimiter;
    fallbackOnError?: boolean;
  }
): Promise<Response | null> {
  const windowMs = options?.windowMs ?? RATE_LIMIT_WINDOW_MS;
  const key = `${scope}:${getClientIp(request)}`;

  if (options?.rateLimiter) {
    try {
      const result = await options.rateLimiter.consume(key, limit, windowMs);
      if (!result.allowed) {
        return rateLimitedResponse(result.retryAfterSeconds);
      }
      return null;
    } catch (err) {
      if (!options.fallbackOnError) {
        throw err;
      }
    }
  }

  return checkRateLimitInMemory(key, limit, windowMs);
}

let sharedPublicMetadataCache: MetadataCache | null = null;

export function resetPublicMetadataCache(): void {
  sharedPublicMetadataCache = null;
}

export interface VercelHandlerDeps {
  store: SessionStore;
  pkceStore?: PkceStateStore;
  rateLimiter?: RateLimiter;
  apiKey: string;
  previousApiKey?: string;
  allowDelete?: boolean;
  confirmationSecret?: string | Buffer;
  fetchImpl?: typeof fetch;
}

const StoredSessionSchema = z.object({
  upn: z.string().min(1),
  userProfileId: z.number().int().positive(),
  userProfileIdentifier: z.string().min(1),
  tenant: z.string().min(1).default("MVP"),
  refreshToken: z.string().min(10),
  mvpAccessToken: z.string().optional(),
  mvpAccessTokenExpiresAt: z.number().optional(),
  refreshTokenIssuedAt: z.number().positive(),
  refreshTokenMaxExpiresAt: z.number().positive(),
});

function jsonResponse(
  payload: unknown,
  status = 200,
  extraHeaders?: Record<string, string>
): Response {
  return new Response(JSON.stringify(redactObject(payload), null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

function timingSafeEqualBuffers(supplied: Buffer, expected: Buffer): boolean {
  const sameLength = supplied.length === expected.length;
  const eq = crypto.timingSafeEqual(sameLength ? supplied : expected, expected);
  return sameLength && eq;
}

export function verifyBearerApiKey(
  request: Request,
  expectedApiKey: string,
  previousApiKey?: string
): boolean {
  if (
    !expectedApiKey ||
    !expectedApiKey.trim() ||
    Buffer.byteLength(expectedApiKey, "utf8") < MIN_API_KEY_BYTES
  ) {
    return false;
  }

  const expectedKeys = [expectedApiKey];
  if (previousApiKey !== undefined) {
    if (
      !previousApiKey ||
      !previousApiKey.trim() ||
      Buffer.byteLength(previousApiKey, "utf8") < MIN_API_KEY_BYTES
    ) {
      return false;
    }
    expectedKeys.push(previousApiKey);
  }

  const authHeader = request.headers.get("authorization") ?? "";
  if (!authHeader.startsWith("Bearer ")) return false;
  const supplied = authHeader.slice("Bearer ".length).trim();
  const suppliedBuf = Buffer.from(supplied, "utf8");

  let matched = 0;
  for (const key of expectedKeys) {
    matched |= timingSafeEqualBuffers(suppliedBuf, Buffer.from(key, "utf8"))
      ? 1
      : 0;
  }
  return matched > 0;
}

export function createDepsFromEnv(
  env: NodeJS.ProcessEnv = process.env
): VercelHandlerDeps {
  const apiKey = (env.MCP_API_KEY ?? "").trim();
  if (!apiKey) {
    throw new RemoteConfigError("Remote MCP authentication key is not configured.");
  }
  if (Buffer.byteLength(apiKey, "utf8") < MIN_API_KEY_BYTES) {
    throw new RemoteConfigError(
      `Remote MCP authentication key must be at least ${MIN_API_KEY_BYTES} bytes.`
    );
  }
  let previousApiKey: string | undefined;
  if (env.MCP_API_KEY_PREVIOUS !== undefined) {
    const trimmedPrevious = env.MCP_API_KEY_PREVIOUS.trim();
    if (!trimmedPrevious) {
      throw new RemoteConfigError(
        "Previous remote MCP authentication key must not be empty when set."
      );
    }
    if (Buffer.byteLength(trimmedPrevious, "utf8") < MIN_API_KEY_BYTES) {
      throw new RemoteConfigError(
        `Previous remote MCP authentication key must be at least ${MIN_API_KEY_BYTES} bytes.`
      );
    }
    previousApiKey = trimmedPrevious;
  }
  const store = createRemoteStoreFromEnv(env);
  const confirmSecret = env.SESSION_ENCRYPTION_KEY
    ? crypto
        .createHash("sha256")
        .update(`mvp-confirm-v1:${env.SESSION_ENCRYPTION_KEY.trim()}`)
        .digest()
    : undefined;
  return {
    store,
    pkceStore: store,
    rateLimiter: store,
    apiKey,
    ...(previousApiKey !== undefined ? { previousApiKey } : {}),
    allowDelete: env.ALLOW_REMOTE_DELETE === "true",
    confirmationSecret: confirmSecret,
  };
}

function resolveDepsRateLimiter(deps: VercelHandlerDeps): RateLimiter | undefined {
  return deps.rateLimiter ?? (isRateLimiter(deps.store) ? deps.store : undefined);
}

export async function handleMcpRequest(
  request: Request,
  deps: VercelHandlerDeps
): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse(
      {
        error: "METHOD_NOT_ALLOWED",
        message: "Stateless MCP endpoint accepts POST only.",
      },
      405,
      { Allow: "POST" }
    );
  }

  const limited = await checkRateLimit(request, "mcp", 60, {
    rateLimiter: resolveDepsRateLimiter(deps),
  });
  if (limited) return limited;

  if (!verifyBearerApiKey(request, deps.apiKey, deps.previousApiKey)) {
    return jsonResponse(
      { error: "UNAUTHORIZED", message: "Valid Bearer MCP_API_KEY required." },
      401
    );
  }

  const server = createMvpMcpServer({
    store: deps.store,
    fetchImpl: deps.fetchImpl,
    allowDelete: deps.allowDelete ?? false,
    confirmationSecret: deps.confirmationSecret,
  });
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });

  try {
    await server.connect(transport);
    return await transport.handleRequest(request);
  } catch (err) {
    return jsonResponse(
      { error: "MCP_TRANSPORT_ERROR", message: safeErrorMessage(err) },
      500
    );
  } finally {
    await transport.close().catch(() => {});
    await server.close().catch(() => {});
  }
}

export async function handleAuthPushRequest(
  request: Request,
  deps: VercelHandlerDeps
): Promise<Response> {
  if (request.method !== "POST" && request.method !== "DELETE") {
    return jsonResponse({ error: "METHOD_NOT_ALLOWED" }, 405, {
      Allow: "POST, DELETE",
    });
  }
  const limited = await checkRateLimit(request, "auth_push", 20, {
    rateLimiter: resolveDepsRateLimiter(deps),
  });
  if (limited) return limited;
  if (!verifyBearerApiKey(request, deps.apiKey, deps.previousApiKey)) {
    return jsonResponse(
      { error: "UNAUTHORIZED", message: "Valid Bearer MCP_API_KEY required." },
      401
    );
  }

  if (request.method === "DELETE") {
    await deps.store.clear();
    return jsonResponse({ cleared: true });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return jsonResponse(
      { error: "INVALID_JSON", message: "Request body must be valid JSON." },
      400
    );
  }

  const parsed = StoredSessionSchema.safeParse(body);
  if (!parsed.success) {
    return jsonResponse(
      {
        error: "INVALID_SESSION_PAYLOAD",
        issues: parsed.error.issues.map((i) => ({
          field: i.path.join("."),
          message: i.message,
        })),
      },
      400
    );
  }

  const session: StoredSession = parsed.data;
  await deps.store.save(session);
  const auth = new MvpAuthManager({
    store: deps.store,
    fetchImpl: deps.fetchImpl,
  });

  return jsonResponse({
    pushed: true,
    status: await auth.getStatus(),
  });
}

const LOGIN_PAGE_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Microsoft MVP MCP — Remote Login</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 640px; margin: 2.5rem auto; padding: 0 1rem; color: #111; line-height: 1.5; }
    h1 { font-size: 1.35rem; margin-bottom: 0.25rem; }
    .muted { color: #555; font-size: 0.92rem; }
    label { display: block; font-weight: 600; margin-top: 1.1rem; }
    input, textarea { width: 100%; box-sizing: border-box; padding: 0.6rem; margin-top: 0.3rem; border: 1px solid #ccc; border-radius: 6px; font-family: ui-monospace, monospace; font-size: 0.9rem; }
    button { margin-top: 0.85rem; padding: 0.6rem 1rem; border: 0; border-radius: 6px; background: #0067b8; color: #fff; font-weight: 600; cursor: pointer; }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    pre { background: #f5f5f5; padding: 0.8rem; border-radius: 6px; overflow-x: auto; font-size: 0.85rem; }
    .step { border: 1px solid #e5e5e5; border-radius: 8px; padding: 1rem; margin-top: 1rem; }
  </style>
</head>
<body>
  <h1>Microsoft MVP MCP — Remote Sign-In</h1>
  <p class="muted">Fallback login when away from your computer. Entra SPA refresh tokens last 24 hours. From your machine, prefer <code>mvp auth login --push</code>.</p>

  <div class="step">
    <label for="apiKey">1. MCP API Key (never sent in URL)</label>
    <input id="apiKey" type="password" placeholder="Bearer MCP_API_KEY" autocomplete="off" />
    <button id="startBtn" type="button">Start Microsoft Sign-In</button>
    <div id="authLinkWrap" style="margin-top:0.75rem;display:none;">
      <a id="authLink" target="_blank" rel="noopener noreferrer">Open Microsoft Sign-In Tab</a>
    </div>
  </div>

  <div class="step">
    <label for="redirectUrl">2. Paste Redirect URL (<code>https://mvp.microsoft.com/#code=...</code>)</label>
    <textarea id="redirectUrl" rows="3" placeholder="https://mvp.microsoft.com/#code=...&state=..."></textarea>
    <button id="completeBtn" type="button" disabled>Complete Remote Login</button>
  </div>

  <pre id="output">Ready.</pre>

  <script>
    let currentState = "";
    const out = document.getElementById("output");
    const apiKeyEl = document.getElementById("apiKey");
    const startBtn = document.getElementById("startBtn");
    const completeBtn = document.getElementById("completeBtn");
    const redirectEl = document.getElementById("redirectUrl");
    const authLinkWrap = document.getElementById("authLinkWrap");
    const authLink = document.getElementById("authLink");

    async function parseJsonSafe(res) {
      const text = await res.text();
      if (!text) return {};
      try {
        const parsed = JSON.parse(text);
        return parsed && typeof parsed === "object" ? parsed : {};
      } catch {
        return { error: "Non-JSON response (HTTP " + res.status + ")" };
      }
    }

    async function postLogin(payload) {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": "Bearer " + apiKeyEl.value.trim(),
        },
        body: JSON.stringify(payload),
      });
      const json = await parseJsonSafe(res);
      if (!res.ok) throw new Error(json.message || json.error || ("HTTP " + res.status));
      if (typeof json.error === "string" && json.error.indexOf("Non-JSON response") === 0) {
        throw new Error(json.error);
      }
      return json;
    }

    startBtn.addEventListener("click", async () => {
      out.textContent = "Generating PKCE login URL...";
      try {
        const data = await postLogin({ action: "start" });
        currentState = data.state;
        authLink.href = data.authorizeUrl;
        authLinkWrap.style.display = "block";
        completeBtn.disabled = false;
        window.open(data.authorizeUrl, "_blank", "noopener,noreferrer");
        out.textContent = "Sign in on the opened tab, then paste the full https://mvp.microsoft.com/#code=... redirect URL below.";
      } catch (err) {
        out.textContent = "Error: " + err.message;
      }
    });

    completeBtn.addEventListener("click", async () => {
      out.textContent = "Exchanging code and storing encrypted session...";
      try {
        const data = await postLogin({
          action: "complete",
          state: currentState,
          redirectUrl: redirectEl.value.trim(),
        });
        redirectEl.value = "";
        out.textContent = JSON.stringify(data, null, 2);
      } catch (err) {
        out.textContent = "Error: " + err.message;
      }
    });
  </script>
</body>
</html>`;

export function handleConfigError(err: unknown): Response {
  if (err instanceof RemoteConfigError) {
    return jsonResponse(
      {
        error: "SERVICE_NOT_CONFIGURED",
        message: "Remote MCP server environment is not fully configured.",
      },
      503
    );
  }
  return jsonResponse(
    {
      error: "REMOTE_SERVICE_ERROR",
      message: safeErrorMessage(err),
    },
    502
  );
}

export function handleAuthLoginGet(): Response {
  return new Response(LOGIN_PAGE_HTML, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy":
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    },
  });
}

export async function handleAuthLoginRequest(
  request: Request,
  deps: VercelHandlerDeps
): Promise<Response> {
  if (request.method === "GET") {
    return handleAuthLoginGet();
  }

  if (request.method !== "POST") {
    return jsonResponse({ error: "METHOD_NOT_ALLOWED" }, 405, {
      Allow: "GET, POST",
    });
  }

  const limited = await checkRateLimit(request, "auth_login", 20, {
    rateLimiter: resolveDepsRateLimiter(deps),
  });
  if (limited) return limited;

  if (!verifyBearerApiKey(request, deps.apiKey, deps.previousApiKey)) {
    return jsonResponse(
      { error: "UNAUTHORIZED", message: "Valid Bearer MCP_API_KEY required." },
      401
    );
  }

  if (!deps.pkceStore) {
    return jsonResponse(
      {
        error: "PKCE_STORE_UNAVAILABLE",
        message: "Server PKCE state store is not configured.",
      },
      500
    );
  }

  let body: Record<string, unknown>;
  try {
    body = (await request.json()) as Record<string, unknown>;
  } catch {
    return jsonResponse(
      { error: "INVALID_JSON", message: "Request body must be valid JSON." },
      400
    );
  }

  if (body.action === "start") {
    const pkce = buildPkceAuthRequest();
    await deps.pkceStore.savePending(
      pkce.state,
      {
        codeVerifier: pkce.codeVerifier,
        redirectUri: pkce.redirectUri,
        createdAt: Date.now(),
      },
      300
    );
    return jsonResponse({
      authorizeUrl: pkce.authorizeUrl,
      state: pkce.state,
      expiresInSeconds: 300,
    });
  }

  if (body.action === "complete") {
    const state = typeof body.state === "string" ? body.state.trim() : "";
    const redirectUrl =
      typeof body.redirectUrl === "string" ? body.redirectUrl.trim() : "";
    if (!state || !redirectUrl) {
      return jsonResponse(
        {
          error: "INVALID_INPUT",
          message: "Both `state` and `redirectUrl` are required.",
        },
        400
      );
    }

    // Validate the redirect fragment BEFORE consuming the single-use PKCE state
    let code: string;
    try {
      ({ code } = parseRedirectFragment(redirectUrl, state));
    } catch (err) {
      return jsonResponse(
        { error: "INVALID_REDIRECT_URL", message: safeErrorMessage(err) },
        400
      );
    }

    const pending = await deps.pkceStore.consumePending(state);
    if (!pending) {
      return jsonResponse(
        {
          error: "STATE_EXPIRED_OR_INVALID",
          message:
            "PKCE state not found or expired (5-minute limit). Start login again.",
        },
        400
      );
    }

    try {
      const auth = new MvpAuthManager({
        store: deps.store,
        fetchImpl: deps.fetchImpl,
      });
      await auth.exchangeAuthorizationCode(code, {
        authorizeUrl: "",
        codeVerifier: pending.codeVerifier,
        state,
        redirectUri: pending.redirectUri,
      });
      return jsonResponse({
        loggedIn: true,
        status: await auth.getStatus(),
      });
    } catch (err) {
      return jsonResponse(
        { error: "LOGIN_EXCHANGE_FAILED", message: safeErrorMessage(err) },
        400
      );
    }
  }

  return jsonResponse(
    {
      error: "INVALID_ACTION",
      message: "Expected action 'start' or 'complete'.",
    },
    400
  );
}

export async function handleMetadataRequest(
  request: Request,
  options?: {
    fetchImpl?: typeof fetch;
    ttlMs?: number;
    rateLimiter?: RateLimiter;
  }
): Promise<Response> {
  if (request.method !== "GET") {
    return jsonResponse({ error: "METHOD_NOT_ALLOWED" }, 405, { Allow: "GET" });
  }
  let rateLimiter = options?.rateLimiter;
  let fallbackOnError = false;
  if (!rateLimiter && !options?.fetchImpl) {
    if (sharedMetadataRateLimiter === undefined) {
      sharedMetadataRateLimiter = createRateLimiterFromEnv(process.env);
    }
    rateLimiter = sharedMetadataRateLimiter ?? undefined;
    fallbackOnError = true;
  }
  const limited = await checkRateLimit(request, "metadata", 60, {
    rateLimiter,
    fallbackOnError,
  });
  if (limited) return limited;
  const url = new URL(request.url);
  if (url.search && url.search.length > 0) {
    return jsonResponse(
      {
        error: "UNEXPECTED_QUERY_PARAMS",
        message: "Query parameters are not accepted on /api/metadata.",
      },
      400
    );
  }
  try {
    let cache: MetadataCache;
    if (options?.fetchImpl) {
      cache = new MetadataCache({
        fetchImpl: options.fetchImpl,
        ttlMs: options.ttlMs ?? PUBLIC_METADATA_TTL_MS,
      });
    } else {
      if (!sharedPublicMetadataCache) {
        sharedPublicMetadataCache = new MetadataCache({
          ttlMs: options?.ttlMs ?? PUBLIC_METADATA_TTL_MS,
        });
      }
      cache = sharedPublicMetadataCache;
    }

    const meta = await cache.get(false);
    return new Response(JSON.stringify(redactObject(meta)), {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "public, s-maxage=3600, stale-while-revalidate=86400",
      },
    });
  } catch (err) {
    return jsonResponse(
      { error: "METADATA_FETCH_FAILED", message: safeErrorMessage(err) },
      502
    );
  }
}
