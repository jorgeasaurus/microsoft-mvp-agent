import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline/promises";
import type { Readable, Writable } from "node:stream";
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

const DEFAULT_FETCH_TIMEOUT_MS = 15_000;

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

/**
 * Launches local Edge/Chrome with an ephemeral profile and --remote-debugging-pipe
 * (zero TCP port exposed, zero authorizeUrl/state in process argv), navigates via CDP,
 * and aborts the final redirect with Fetch.failRequest after capturing #code=...
 * BEFORE the MVP SPA runs history.replaceState.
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

  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "mvp-auth-profile-"));
  const child = spawn(
    browserBin,
    [
      "--remote-debugging-pipe",
      `--user-data-dir=${profileDir}`,
      "--no-first-run",
      "--no-default-browser-check",
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] }
  );

  const writePipe = child.stdio[3] as Writable | null;
  const readPipe = child.stdio[4] as Readable | null;
  if (!writePipe || !readPipe) {
    child.kill("SIGTERM");
    fs.rmSync(profileDir, { recursive: true, force: true });
    throw new Error("Failed to open Chromium DevTools pipe.");
  }

  const timeoutMs = options?.timeoutMs ?? 180_000;

  try {
    const capturedUrl = await new Promise<string>((resolve, reject) => {
      let settled = false;
      const finish = (fn: () => void) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        fn();
      };

      const timer = setTimeout(() => {
        finish(() =>
          reject(new Error("Timed out waiting for interactive Microsoft login."))
        );
      }, timeoutMs);

      let nextId = 1;
      let pageSessionId: string | null = null;
      const pendingCalls = new Map<number, (result: Record<string, unknown>) => void>();

      const sendCdp = (
        method: string,
        params: Record<string, unknown> = {},
        sessionId?: string,
        onResult?: (result: Record<string, unknown>) => void
      ) => {
        if (settled || writePipe.destroyed) return;
        const id = nextId++;
        if (onResult) pendingCalls.set(id, onResult);
        const payload: Record<string, unknown> = { id, method, params };
        if (sessionId) payload.sessionId = sessionId;
        try {
          writePipe.write(`${JSON.stringify(payload)}\0`);
        } catch {
          // ignore pipe errors on teardown
        }
      };

      const maybeCapture = (url: string | undefined): boolean => {
        if (
          url &&
          url.startsWith(pkce.redirectUri) &&
          (url.includes("#code=") || url.includes("#error="))
        ) {
          finish(() => resolve(url));
          return true;
        }
        return false;
      };

      const attachToPageTarget = () => {
        sendCdp("Target.getTargets", {}, undefined, (res) => {
          const infos = (res.targetInfos ?? []) as Array<{
            targetId?: string;
            type?: string;
          }>;
          const page = infos.find((t) => t.type === "page" && t.targetId);
          if (!page?.targetId) {
            if (!settled) setTimeout(attachToPageTarget, 200);
            return;
          }
          sendCdp(
            "Target.attachToTarget",
            { targetId: page.targetId, flatten: true },
            undefined,
            (attachRes) => {
              const sid = attachRes.sessionId;
              if (typeof sid !== "string") {
                finish(() => reject(new Error("Failed to attach to Chromium page target.")));
                return;
              }
              pageSessionId = sid;
              sendCdp("Network.enable", {}, sid);
              sendCdp("Page.enable", {}, sid);
              sendCdp(
                "Fetch.enable",
                { patterns: [{ urlPattern: `${pkce.redirectUri}*` }] },
                sid,
                () => {
                  sendCdp("Page.navigate", { url: pkce.authorizeUrl }, sid);
                }
              );
            }
          );
        });
      };

      let buffer = "";
      readPipe.on("data", (chunk: Buffer) => {
        buffer += chunk.toString("utf8");
        let idx: number;
        while ((idx = buffer.indexOf("\0")) !== -1) {
          const raw = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 1);
          if (!raw) continue;
          try {
            const msg = JSON.parse(raw) as {
              id?: number;
              result?: Record<string, unknown>;
              method?: string;
              params?: Record<string, unknown>;
              sessionId?: string;
            };
            if (typeof msg.id === "number" && pendingCalls.has(msg.id)) {
              const cb = pendingCalls.get(msg.id)!;
              pendingCalls.delete(msg.id);
              cb(msg.result ?? {});
              continue;
            }
            if (msg.method === "Fetch.requestPaused") {
              const req = msg.params?.request as { url?: string } | undefined;
              const requestId = msg.params?.requestId;
              const sid = msg.sessionId ?? pageSessionId ?? undefined;
              const hit = maybeCapture(req?.url);
              if (typeof requestId === "string") {
                if (hit) {
                  sendCdp(
                    "Fetch.failRequest",
                    { requestId, errorReason: "Aborted" },
                    sid
                  );
                } else {
                  sendCdp("Fetch.continueRequest", { requestId }, sid);
                }
              }
            } else if (msg.method === "Network.requestWillBeSent") {
              const req = msg.params?.request as { url?: string } | undefined;
              const redirectResp = msg.params?.redirectResponse as
                | { headers?: Record<string, string> }
                | undefined;
              maybeCapture(req?.url);
              maybeCapture(
                redirectResp?.headers?.location ??
                  redirectResp?.headers?.Location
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
            // Ignore malformed CDP frames
          }
        }
      });

      child.once("error", () => {
        finish(() =>
          reject(new Error("Failed to launch Chromium browser for login."))
        );
      });
      child.once("exit", () => {
        finish(() =>
          reject(new Error("Browser window closed before login completed."))
        );
      });

      attachToPageTarget();
    });

    const { code } = parseRedirectFragment(capturedUrl, pkce.state);
    return code;
  } finally {
    try {
      if (!writePipe.destroyed) {
        writePipe.write(`${JSON.stringify({ id: 999999, method: "Browser.close" })}\0`);
        writePipe.end();
      }
    } catch {
      // ignore
    }
    try {
      child.kill("SIGTERM");
    } catch {
      // ignore
    }
    try {
      fs.rmSync(profileDir, { recursive: true, force: true });
    } catch {
      // ignore best-effort cleanup
    }
  }
}

export type SpawnOpenerFn = (
  command: string,
  args: string[],
  options: { stdio: "ignore"; detached: boolean; windowsHide?: boolean }
) => Pick<ChildProcess, "unref" | "on">;

export function buildBrowserOpenCommand(
  url: string,
  platform: NodeJS.Platform = process.platform
): { command: string; args: string[]; windowsHide?: boolean } {
  if (platform === "win32") {
    // Single-quote the URL in PowerShell so '&' in OAuth query strings is treated literally.
    const psSingleQuoted = `'${url.replace(/'/g, "''")}'`;
    return {
      command: "powershell.exe",
      args: [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        `Start-Process ${psSingleQuoted}`,
      ],
      windowsHide: true,
    };
  }
  const opener = platform === "darwin" ? "open" : "xdg-open";
  return { command: opener, args: [url] };
}

export function openUrlInDefaultBrowser(
  url: string,
  platform: NodeJS.Platform = process.platform,
  spawnFn: SpawnOpenerFn = spawn
): void {
  const { command, args, windowsHide } = buildBrowserOpenCommand(url, platform);
  try {
    const child = spawnFn(command, args, {
      stdio: "ignore",
      detached: true,
      ...(windowsHide ? { windowsHide: true } : {}),
    });
    // Prevent unhandled 'error' events (e.g. ENOENT when xdg-open is absent)
    child.on("error", () => {});
    child.unref();
  } catch {
    // Best-effort browser launch; caller always prints the URL for manual open.
  }
}

export async function captureAuthCodeManually(
  pkce: PkceAuthRequest
): Promise<string> {
  process.stderr.write(
    `\nOpen this URL in your browser to sign in to Microsoft MVP:\n${pkce.authorizeUrl}\n\n`
  );
  openUrlInDefaultBrowser(pkce.authorizeUrl);

  process.stderr.write(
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

async function parseJsonSafe(res: Response): Promise<Record<string, unknown>> {
  const text = await res.text();
  if (!text) return {};
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === "object"
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return { error: `Non-JSON response (HTTP ${res.status})` };
  }
}

export class MvpAuthManager {
  private readonly store: SessionStore;
  private readonly baseUrl: string;
  private readonly tenant: string;
  private readonly fetchImpl: typeof fetch;
  private readonly nowFn: () => number;
  private readonly timeoutMs: number;
  private refreshInFlight: Promise<StoredSession> | null = null;

  constructor(options: {
    store: SessionStore;
    baseUrl?: string;
    tenant?: string;
    fetchImpl?: typeof fetch;
    nowFn?: () => number;
    timeoutMs?: number;
  }) {
    this.store = options.store;
    this.baseUrl = (options.baseUrl ?? MVP_API_BASE).replace(/\/$/, "");
    this.tenant = options.tenant ?? DEFAULT_TENANT;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.timeoutMs = options.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  }

  async getStatus(): Promise<RedactedAuthStatus> {
    const session = await this.store.load();
    if (!session) {
      return {
        authenticated: false,
        accessTokenValid: false,
        refreshTokenLikelyExpired: true,
        reauthRequired: true,
        reason: "No session stored in OS credential store. Run `mvp auth login`.",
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
    // Clean up any legacy persistent auth browser profile containing cookies
    try {
      const legacyProfile = getAuthBrowserProfileDir();
      if (fs.existsSync(legacyProfile)) {
        fs.rmSync(legacyProfile, { recursive: true, force: true });
      }
    } catch {
      // Best-effort cleanup
    }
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
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    const graphBody = await parseJsonSafe(graphRes);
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
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const meBody = await parseJsonSafe(meRes);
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
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const mvpBody = await parseJsonSafe(mvpRes);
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
        signal: AbortSignal.timeout(this.timeoutMs),
      }
    );
    const statusBody = (await parseJsonSafe(statusRes)) as {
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
    if (this.refreshInFlight) {
      return this.refreshInFlight;
    }

    const run = async (): Promise<StoredSession> => {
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
        signal: AbortSignal.timeout(this.timeoutMs),
      });

      const body = await parseJsonSafe(res);
      if (!res.ok || typeof body.access_token !== "string") {
        const rawDesc = String(
          body.error_description ?? body.error ?? res.status
        );
        const isSpaExpiry = rawDesc.includes("AADSTS700084");
        throw new AuthRequiredError(
          isSpaExpiry ? "SPA_REFRESH_EXPIRED" : "REFRESH_FAILED",
          isSpaExpiry
            ? "Entra ID SPA refresh token expired (24h limit, AADSTS700084). Run `mvp auth login`."
            : `Silent token refresh failed (HTTP ${res.status}): ${rawDesc}`
        );
      }

      // Guard against overwriting a newer login/push that arrived while refreshing
      const latest = await this.store.load();
      if (latest && latest.refreshTokenIssuedAt > session.refreshTokenIssuedAt) {
        return latest;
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
    };

    const promise = run().finally(() => {
      if (this.refreshInFlight === promise) {
        this.refreshInFlight = null;
      }
    });
    this.refreshInFlight = promise;
    return promise;
  }

  async getValidSession(forceRefresh = false): Promise<StoredSession> {
    const session = await this.store.load();
    if (!session) {
      throw new AuthRequiredError(
        "NO_SESSION",
        "No MVP session found in OS credential store. Run `mvp auth login`."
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
