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
  createRemoteStoreFromEnv,
  type PkceStateStore,
} from "../core/remote-store.js";
import { createMvpMcpServer } from "../mcp/server.js";

export interface VercelHandlerDeps {
  store: SessionStore;
  pkceStore?: PkceStateStore;
  apiKey: string;
  allowDelete?: boolean;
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

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(redactObject(payload), null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

export function verifyBearerApiKey(
  request: Request,
  expectedApiKey: string
): boolean {
  if (!expectedApiKey) return false;
  const authHeader = request.headers.get("authorization") ?? "";
  if (!authHeader.startsWith("Bearer ")) return false;
  const supplied = authHeader.slice("Bearer ".length).trim();
  const a = Buffer.from(supplied, "utf8");
  const b = Buffer.from(expectedApiKey, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function createDepsFromEnv(
  env: NodeJS.ProcessEnv = process.env
): VercelHandlerDeps {
  const apiKey = env.MCP_API_KEY ?? "";
  if (!apiKey) {
    throw new Error("Missing MCP_API_KEY environment variable.");
  }
  const store = createRemoteStoreFromEnv(env);
  return {
    store,
    pkceStore: store,
    apiKey,
    allowDelete: env.ALLOW_REMOTE_DELETE === "true",
  };
}

export async function handleMcpRequest(
  request: Request,
  deps: VercelHandlerDeps
): Promise<Response> {
  if (!verifyBearerApiKey(request, deps.apiKey)) {
    return jsonResponse(
      { error: "UNAUTHORIZED", message: "Valid Bearer MCP_API_KEY required." },
      401
    );
  }

  const server = createMvpMcpServer({
    store: deps.store,
    fetchImpl: deps.fetchImpl,
    allowDelete: deps.allowDelete ?? false,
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
  if (request.method !== "POST") {
    return jsonResponse({ error: "METHOD_NOT_ALLOWED" }, 405);
  }
  if (!verifyBearerApiKey(request, deps.apiKey)) {
    return jsonResponse(
      { error: "UNAUTHORIZED", message: "Valid Bearer MCP_API_KEY required." },
      401
    );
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
  <p class="muted">Fallback login when away from your laptop. Entra SPA refresh tokens last 24 hours. From your Mac, prefer <code>mvp auth login --push</code>.</p>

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

    async function postLogin(payload) {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": "Bearer " + apiKeyEl.value.trim(),
        },
        body: JSON.stringify(payload),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.message || json.error || ("HTTP " + res.status));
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
  return jsonResponse(
    {
      error: "SERVICE_NOT_CONFIGURED",
      message: safeErrorMessage(err),
      requiredEnvVars: [
        "MCP_API_KEY",
        "SESSION_ENCRYPTION_KEY",
        "UPSTASH_REDIS_REST_URL",
        "UPSTASH_REDIS_REST_TOKEN",
      ],
    },
    503
  );
}

export function handleAuthLoginGet(): Response {
  return new Response(LOGIN_PAGE_HTML, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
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
    return jsonResponse({ error: "METHOD_NOT_ALLOWED" }, 405);
  }

  if (!verifyBearerApiKey(request, deps.apiKey)) {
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

    const pending = await deps.pkceStore.consumePending(state);
    if (!pending) {
      return jsonResponse(
        {
          error: "STATE_EXPIRED_OR_INVALID",
          message: "PKCE state not found or expired (5-minute limit). Start login again.",
        },
        400
      );
    }

    try {
      const { code } = parseRedirectFragment(redirectUrl, state);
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
    { error: "INVALID_ACTION", message: "Expected action 'start' or 'complete'." },
    400
  );
}

export async function handleMetadataRequest(
  request: Request,
  options?: { fetchImpl?: typeof fetch }
): Promise<Response> {
  if (request.method !== "GET") {
    return jsonResponse({ error: "METHOD_NOT_ALLOWED" }, 405);
  }
  try {
    const cache = new MetadataCache({ fetchImpl: options?.fetchImpl });
    const meta = await cache.get(true);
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
