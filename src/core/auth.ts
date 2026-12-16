import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import readline from "node:readline/promises";
import {
  DEFAULT_TENANT,
  ENTRA_AUTHORIZE_URL,
  ENTRA_TOKEN_URL,
  GRAPH_ME_URL,
  GRAPH_SCOPE,
  MVP_API_BASE,
  MVP_API_SCOPE,
  MVP_PORTAL_ORIGIN,
  MVP_SPA_CLIENT_ID,
  SPA_REFRESH_TOKEN_MAX_LIFETIME_MS,
} from "./constants.js";
import type { SessionStore, StoredSession } from "./keychain.js";
import { redactSecrets } from "./redact.js";

export class AuthRequiredError extends Error {
  readonly code: "NO_SESSION" | "SPA_REFRESH_EXPIRED" | "REFRESH_FAILED";

  constructor(
    code: "NO_SESSION" | "SPA_REFRESH_EXPIRED" | "REFRESH_FAILED",
    message: string
  ) {
    super(redactSecrets(message));
    this.name = "AuthRequiredError";
    this.code = code;
  }
}

export interface RedactedAuthStatus {
  authenticated: boolean;
  upn?: string;
  userProfileId?: number;
  tenant?: string;
  accessTokenValid: boolean;
  accessTokenExpiresInMinutes?: number;
  refreshTokenAgeHours?: number;
  refreshTokenMaxRemainingHours?: number;
  refreshTokenLikelyExpired: boolean;
  reauthRequired: boolean;
  reason?: string;
}

export interface PkceAuthRequest {
  authorizeUrl: string;
  codeVerifier: string;
  state: string;
  redirectUri: string;
}

export function buildPkceAuthRequest(
  redirectUri = MVP_PORTAL_ORIGIN
): PkceAuthRequest {
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  const codeChallenge = crypto
    .createHash("sha256")
    .update(codeVerifier)
    .digest("base64url");
  const state = crypto.randomBytes(16).toString("base64url");

  const params = new URLSearchParams({
    client_id: MVP_SPA_CLIENT_ID,
    response_type: "code",
    redirect_uri: redirectUri,
    response_mode: "fragment",
    scope: GRAPH_SCOPE,
    state,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
    prompt: "select_account",
  });

  return {
    authorizeUrl: `${ENTRA_AUTHORIZE_URL}?${params.toString()}`,
    codeVerifier,
    state,
    redirectUri,
  };
}

export function parseRedirectFragment(
  redirectUrl: string,
  expectedState: string
): { code: string } {
  const hashIdx = redirectUrl.indexOf("#");
  if (hashIdx < 0) {
    throw new Error(
      "Invalid redirect URL: expected URL fragment (#code=...) from Entra ID."
    );
  }

  const fragment = redirectUrl.slice(hashIdx + 1);
  const params = new URLSearchParams(fragment);

  const err = params.get("error");
  if (err) {
    const desc = redactSecrets(params.get("error_description") ?? "");
    throw new Error(`Authentication failed (${err}): ${desc}`);
  }

  const returnedState = params.get("state");
  if (returnedState !== expectedState) {
    throw new Error(
      "OAuth state mismatch. Possible stale login attempt or CSRF."
    );
  }

  const code = params.get("code");
  if (!code) {
    throw new Error("No authorization code found in redirect URL fragment.");
  }

  return { code };
}

export function findLocalChromiumBinary(
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env,
  existsFn: (p: string) => boolean = fs.existsSync
): string | null {
  const candidates =
    platform === "darwin"
      ? [
          "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
          "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
          "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ]
      : platform === "win32"
        ? [
            ...(env.LOCALAPPDATA
              ? [
                  path.join(
                    env.LOCALAPPDATA,
                    "Microsoft",
                    "Edge",
                    "Application",
                    "msedge.exe"
                  ),
                  path.join(
                    env.LOCALAPPDATA,
                    "Google",
                    "Chrome",
                    "Application",
                    "chrome.exe"
                  ),
                  path.join(
                    env.LOCALAPPDATA,
                    "BraveSoftware",
                    "Brave-Browser",
                    "Application",
                    "brave.exe"
                  ),
                ]
              : []),
            path.join(
              env["PROGRAMFILES(X86)"] || "C:\\Program Files (x86)",
              "Microsoft",
              "Edge",
              "Application",
              "msedge.exe"
            ),
            path.join(
              env.PROGRAMFILES || "C:\\Program Files",
              "Microsoft",
              "Edge",
              "Application",
              "msedge.exe"
            ),
            path.join(
              env.PROGRAMFILES || "C:\\Program Files",
              "Google",
              "Chrome",
              "Application",
              "chrome.exe"
            ),
            path.join(
              env["PROGRAMFILES(X86)"] || "C:\\Program Files (x86)",
              "Google",
              "Chrome",
              "Application",
              "chrome.exe"
            ),
          ]
        : [
            "/usr/bin/microsoft-edge",
            "/usr/bin/google-chrome",
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
          ];

  for (const candidate of candidates) {
    if (existsFn(candidate)) return candidate;
  }
  return null;
}

export function getAuthBrowserProfileDir(
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env
): string {
  if (platform === "win32") {
    const base =
      env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
    return path.join(base, "microsoft-mvp-agent", "auth-browser-profile");
  }
  return path.join(
    os.homedir(),
    ".config",
    "microsoft-mvp",
    "auth-browser-profile"
  );
}

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => reject(new Error("Failed to allocate ephemeral port")));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForCdpTarget(
  port: number,
  timeoutMs = 15_000
): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/list`);
      if (res.ok) {
        const targets = (await res.json()) as Array<{
          type?: string;
          webSocketDebuggerUrl?: string;
        }>;
        const page = targets.find(
          (t) => t.type === "page" && t.webSocketDebuggerUrl
        );
        if (page?.webSocketDebuggerUrl) {
          return page.webSocketDebuggerUrl;
        }
      }
    } catch {
      // Browser still starting
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error("Timed out waiting for Chromium DevTools endpoint.");
}

/**
 * Launches local Edge/Chrome with an isolated login profile and intercepts
 * the https://mvp.microsoft.com/#code=... redirect via CDP BEFORE the MVP SPA
 * runs history.replaceState and clears window.location.hash.
 */
export async function captureAuthCodeViaBrowserCdp(
  pkce: PkceAuthRequest,
  options?: { timeoutMs?: number; browserPath?: string }
): Promise<string> {
  const browserBin = options?.browserPath ?? findLocalChromiumBinary();
  if (!browserBin) {
    throw new Error(
      "No local Edge/Chrome browser found for automatic redirect capture. Retry with --manual."
    );
  }

  const port = await getFreePort();
  const profileDir = getAuthBrowserProfileDir();
  fs.mkdirSync(profileDir, { recursive: true });

  const child = spawn(
    browserBin,
    [
      `--remote-debugging-port=${port}`,
      `--user-data-dir=${profileDir}`,
      "--no-first-run",
      "--no-default-browser-check",
      pkce.authorizeUrl,
    ],
    { stdio: "ignore" }
  );

  const timeoutMs = options?.timeoutMs ?? 180_000;
  let ws: WebSocket | null = null;

  try {
    const wsUrl = await waitForCdpTarget(port);
    ws = new WebSocket(wsUrl);

    const capturedUrl = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error("Timed out waiting for interactive Microsoft login."));
      }, timeoutMs);

      const finish = (fn: () => void) => {
        clearTimeout(timer);
        fn();
      };

      let msgId = 1;
      const sendCdp = (method: string, params: Record<string, unknown> = {}) => {
        ws?.send(JSON.stringify({ id: msgId++, method, params }));
      };

      const maybeCapture = (url: string | undefined) => {
        if (
          url &&
          url.startsWith(pkce.redirectUri) &&
          (url.includes("#code=") || url.includes("#error="))
        ) {
          finish(() => resolve(url));
        }
      };

      ws!.addEventListener("open", () => {
        sendCdp("Network.enable");
        sendCdp("Page.enable");
        sendCdp("Fetch.enable", {
          patterns: [{ urlPattern: `${pkce.redirectUri}*` }],
        });
      });

      ws!.addEventListener("message", (event) => {
        try {
          const msg = JSON.parse(String(event.data)) as {
            method?: string;
            params?: Record<string, unknown>;
          };
          if (msg.method === "Fetch.requestPaused") {
            const req = msg.params?.request as { url?: string } | undefined;
            maybeCapture(req?.url);
            const requestId = msg.params?.requestId;
            if (typeof requestId === "string") {
              sendCdp("Fetch.continueRequest", { requestId });
            }
          } else if (msg.method === "Network.requestWillBeSent") {
            const req = msg.params?.request as { url?: string } | undefined;
            const redirectResp = msg.params?.redirectResponse as
              | { headers?: Record<string, string> }
              | undefined;
            maybeCapture(req?.url);
            maybeCapture(
              redirectResp?.headers?.location ?? redirectResp?.headers?.Location
            );
          } else if (msg.method === "Page.frameNavigated") {
            const frame = msg.params?.frame as
              | { url?: string; urlFragment?: string }
              | undefined;
            if (frame?.url) {
              maybeCapture(frame.url + (frame.urlFragment ?? ""));
            }
          }
        } catch {
          // Ignore malformed CDP events
        }
      });

      ws!.addEventListener("error", () => {
        finish(() =>
          reject(new Error("CDP WebSocket error during browser login."))
        );
      });

      child.once("exit", () => {
        finish(() =>
          reject(new Error("Browser window closed before login completed."))
        );
      });
    });

    const { code } = parseRedirectFragment(capturedUrl, pkce.state);
    return code;
  } finally {
    try {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ id: 999999, method: "Browser.close" }));
      }
      ws?.close();
    } catch {
      // ignore
    }
    try {
      child.kill("SIGTERM");
    } catch {
      // ignore
    }
  }
}

export function openUrlInDefaultBrowser(
  url: string,
  platform: NodeJS.Platform = process.platform
): void {
  if (platform === "win32") {
    // PowerShell Start-Process safely handles '&' in OAuth query strings (unlike cmd /c start)
    spawn(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", "Start-Process", url],
      { stdio: "ignore", detached: true, windowsHide: true }
    ).unref();
    return;
  }
  const opener = platform === "darwin" ? "open" : "xdg-open";
  spawn(opener, [url], { stdio: "ignore", detached: true }).unref();
}

export async function captureAuthCodeManually(
  pkce: PkceAuthRequest
): Promise<string> {
  openUrlInDefaultBrowser(pkce.authorizeUrl);

  process.stderr.write(
    "\nBrowser opened for Microsoft MVP sign-in.\n" +
      `After signing in, copy the full redirect URL starting with ${pkce.redirectUri}/#code=...\n` +
      "(Tip: if the SPA clears the hash too fast, open DevTools Network tab -> copy Location header from the authorize 302.)\n"
  );

  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stderr,
  });
  try {
    const pasted = (await rl.question("Paste redirect URL: ")).trim();
    const { code } = parseRedirectFragment(pasted, pkce.state);
    return code;
  } finally {
    rl.close();
  }
}

export class MvpAuthManager {
  private readonly store: SessionStore;
  private readonly baseUrl: string;
  private readonly tenant: string;
  private readonly fetchImpl: typeof fetch;
  private readonly nowFn: () => number;

  constructor(options: {
    store: SessionStore;
    baseUrl?: string;
    tenant?: string;
    fetchImpl?: typeof fetch;
    nowFn?: () => number;
  }) {
    this.store = options.store;
    this.baseUrl = (options.baseUrl ?? MVP_API_BASE).replace(/\/$/, "");
    this.tenant = options.tenant ?? DEFAULT_TENANT;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.nowFn = options.nowFn ?? (() => Date.now());
  }

  async getStatus(): Promise<RedactedAuthStatus> {
    const session = await this.store.load();
    if (!session) {
      return {
        authenticated: false,
        accessTokenValid: false,
        refreshTokenLikelyExpired: true,
        reauthRequired: true,
        reason: "No session stored in OS Keychain. Run `mvp auth login`.",
      };
    }

    const now = this.nowFn();
    const ageHours = (now - session.refreshTokenIssuedAt) / (1000 * 60 * 60);
    const remainingHours = Math.max(
      0,
      (session.refreshTokenMaxExpiresAt - now) / (1000 * 60 * 60)
    );
    const rtExpired = now >= session.refreshTokenMaxExpiresAt;
    const atRemainingMs =
      session.mvpAccessToken && session.mvpAccessTokenExpiresAt
        ? session.mvpAccessTokenExpiresAt - now
        : 0;
    const atValid = atRemainingMs > 60_000;

    return {
      authenticated: !rtExpired,
      upn: session.upn,
      userProfileId: session.userProfileId,
      tenant: session.tenant,
      accessTokenValid: atValid,
      accessTokenExpiresInMinutes: atValid
        ? Math.floor(atRemainingMs / 60_000)
        : 0,
      refreshTokenAgeHours: Number(ageHours.toFixed(2)),
      refreshTokenMaxRemainingHours: Number(remainingHours.toFixed(2)),
      refreshTokenLikelyExpired: rtExpired,
      reauthRequired: rtExpired,
      reason: rtExpired
        ? "Entra ID SPA refresh token exceeded its 24-hour fixed lifetime (AADSTS700084). Run `mvp auth login`."
        : undefined,
    };
  }

  async logout(): Promise<void> {
    await this.store.clear();
  }

  async exchangeAuthorizationCode(
    code: string,
    pkce: PkceAuthRequest
  ): Promise<StoredSession> {
    const now = this.nowFn();

    // Step 1: Exchange auth code for Graph token (SPA Origin + Referer required)
    const graphRes = await this.fetchImpl(ENTRA_TOKEN_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Origin: MVP_PORTAL_ORIGIN,
        Referer: MVP_PORTAL_ORIGIN,
      },
      body: new URLSearchParams({
        client_id: MVP_SPA_CLIENT_ID,
        redirect_uri: pkce.redirectUri,
        scope: GRAPH_SCOPE,
        code,
        code_verifier: pkce.codeVerifier,
        grant_type: "authorization_code",
        client_info: "1",
      }),
    });

    const graphBody = (await graphRes.json()) as Record<string, unknown>;
    if (
      !graphRes.ok ||
      typeof graphBody.access_token !== "string" ||
      typeof graphBody.refresh_token !== "string"
    ) {
      throw new AuthRequiredError(
        "REFRESH_FAILED",
        `Graph token exchange failed (HTTP ${graphRes.status}): ${String(graphBody.error_description ?? graphBody.error ?? "unknown")}`
      );
    }

    // Step 2: Fetch UPN from Microsoft Graph /me
    const meRes = await this.fetchImpl(GRAPH_ME_URL, {
      headers: { Authorization: `Bearer ${graphBody.access_token}` },
    });
    const meBody = (await meRes.json()) as Record<string, unknown>;
    const upn =
      typeof meBody.userPrincipalName === "string"
        ? meBody.userPrincipalName
        : typeof meBody.mail === "string"
          ? meBody.mail
          : "";
    if (!meRes.ok || !upn) {
      throw new Error(
        `Failed to resolve Graph userPrincipalName (HTTP ${meRes.status})`
      );
    }

    // Step 3: Exchange refresh_token for MVP API token
    const mvpRes = await this.fetchImpl(ENTRA_TOKEN_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Origin: MVP_PORTAL_ORIGIN,
        Referer: MVP_PORTAL_ORIGIN,
      },
      body: new URLSearchParams({
        client_id: MVP_SPA_CLIENT_ID,
        refresh_token: graphBody.refresh_token,
        scope: MVP_API_SCOPE,
        grant_type: "refresh_token",
        client_info: "1",
      }),
    });
    const mvpBody = (await mvpRes.json()) as Record<string, unknown>;
    if (!mvpRes.ok || typeof mvpBody.access_token !== "string") {
      throw new AuthRequiredError(
        "REFRESH_FAILED",
        `MVP token exchange failed (HTTP ${mvpRes.status}): ${String(mvpBody.error_description ?? mvpBody.error ?? "unknown")}`
      );
    }

    const expiresIn =
      typeof mvpBody.expires_in === "number" ? mvpBody.expires_in : 3600;
    const refreshToken =
      typeof mvpBody.refresh_token === "string"
        ? mvpBody.refresh_token
        : graphBody.refresh_token;

    // Step 4: Resolve MVP UserStatus profile ID & identifier
    const statusRes = await this.fetchImpl(
      `${this.baseUrl}/UserStatus/${encodeURIComponent(upn)}`,
      {
        headers: {
          Authorization: `Bearer ${mvpBody.access_token}`,
          Accept: "application/json",
        },
      }
    );
    const statusBody = (await statusRes.json()) as {
      userStatusModel?: {
        id?: number;
        userProfileIdentifier?: string;
      };
    };
    const model = statusBody.userStatusModel;
    if (
      !statusRes.ok ||
      !model?.id ||
      !model.userProfileIdentifier ||
      model.userProfileIdentifier === "00000000-0000-0000-0000-000000000000"
    ) {
      throw new Error(
        `Account ${upn} does not have an active MVP profile associated (HTTP ${statusRes.status}).`
      );
    }

    const session: StoredSession = {
      upn,
      userProfileId: model.id,
      userProfileIdentifier: model.userProfileIdentifier,
      tenant: this.tenant,
      refreshToken,
      mvpAccessToken: mvpBody.access_token,
      mvpAccessTokenExpiresAt: now + expiresIn * 1000,
      refreshTokenIssuedAt: now,
      refreshTokenMaxExpiresAt: now + SPA_REFRESH_TOKEN_MAX_LIFETIME_MS,
    };

    await this.store.save(session);
    return session;
  }

  async refreshSession(existing?: StoredSession): Promise<StoredSession> {
    const session = existing ?? (await this.store.load());
    if (!session) {
      throw new AuthRequiredError(
        "NO_SESSION",
        "No MVP session found. Run `mvp auth login`."
      );
    }

    const res = await this.fetchImpl(ENTRA_TOKEN_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Origin: MVP_PORTAL_ORIGIN,
        Referer: MVP_PORTAL_ORIGIN,
      },
      body: new URLSearchParams({
        client_id: MVP_SPA_CLIENT_ID,
        refresh_token: session.refreshToken,
        scope: MVP_API_SCOPE,
        grant_type: "refresh_token",
        client_info: "1",
      }),
    });

    const body = (await res.json()) as Record<string, unknown>;
    if (!res.ok || typeof body.access_token !== "string") {
      const rawDesc = String(body.error_description ?? body.error ?? res.status);
      const isSpaExpiry = rawDesc.includes("AADSTS700084");
      throw new AuthRequiredError(
        isSpaExpiry ? "SPA_REFRESH_EXPIRED" : "REFRESH_FAILED",
        isSpaExpiry
          ? "Entra ID SPA refresh token expired (24h limit, AADSTS700084). Run `mvp auth login`."
          : `Silent token refresh failed (HTTP ${res.status}): ${rawDesc}`
      );
    }

    const now = this.nowFn();
    const expiresIn =
      typeof body.expires_in === "number" ? body.expires_in : 3600;
    const updated: StoredSession = {
      ...session,
      mvpAccessToken: body.access_token,
      mvpAccessTokenExpiresAt: now + expiresIn * 1000,
      refreshToken:
        typeof body.refresh_token === "string"
          ? body.refresh_token
          : session.refreshToken,
    };

    await this.store.save(updated);
    return updated;
  }

  async getValidSession(forceRefresh = false): Promise<StoredSession> {
    const session = await this.store.load();
    if (!session) {
      throw new AuthRequiredError(
        "NO_SESSION",
        "No MVP session found in OS Keychain. Run `mvp auth login`."
      );
    }

    const now = this.nowFn();
    const needsRefresh =
      forceRefresh ||
      !session.mvpAccessToken ||
      !session.mvpAccessTokenExpiresAt ||
      now >= session.mvpAccessTokenExpiresAt - 60_000;

    if (!needsRefresh) {
      return session;
    }

    return this.refreshSession(session);
  }
}
