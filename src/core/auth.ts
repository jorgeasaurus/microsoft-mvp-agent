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

const CDP_HANDSHAKE_TIMEOUT_MS = 12_000;

export type CdpTransportMode = "pipe" | "port";

/**
 * On POSIX (macOS/Linux), Chromium supports --remote-debugging-pipe over stdio fds 3 & 4
 * (zero TCP port). On Windows, Win32 GUI binaries (msedge.exe/chrome.exe) do not inherit
 * Node's extra stdio pipes reliably, so use --remote-debugging-port=0 with DevToolsActivePort.
 */
export function selectCdpTransport(
  platform: NodeJS.Platform = process.platform
): CdpTransportMode {
  return platform === "win32" ? "port" : "pipe";
}

function removeProfileDirBestEffort(profileDir: string): void {
  try {
    fs.rmSync(profileDir, {
      recursive: true,
      force: true,
      maxRetries: 5,
      retryDelay: 100,
    });
  } catch {
    // Best-effort cleanup; Windows/Edge subprocesses may briefly hold file locks
  }
}

interface CdpChannel {
  send(payload: Record<string, unknown>): void;
  onMessage(handler: (msg: Record<string, unknown>) => void): void;
  close(): void;
}

export function isMatchingRedirectUrl(
  candidateUrl: string | undefined,
  redirectUri: string
): boolean {
  if (!candidateUrl) return false;
  try {
    const candidate = new URL(candidateUrl);
    const expected = new URL(redirectUri);
    if (candidate.origin !== expected.origin) {
      return false;
    }
    const expectedPath = expected.pathname.replace(/\/+$/, "");
    const candidatePath = candidate.pathname.replace(/\/+$/, "");
    if (
      expectedPath !== "" &&
      candidatePath !== expectedPath &&
      !candidatePath.startsWith(`${expectedPath}/`)
    ) {
      return false;
    }
    const fragment = candidate.hash.startsWith("#")
      ? candidate.hash.slice(1)
      : "";
    const params = new URLSearchParams(fragment);
    return params.has("code") || params.has("error");
  } catch {
    return false;
  }
}

export function buildCdpRedirectFetchPattern(redirectUri: string): string {
  const normalized = redirectUri.replace(/\/+$/, "");
  return `${normalized}/*`;
}

function runCdpAuthSession(
  channel: CdpChannel,
  child: ChildProcess,
  pkce: PkceAuthRequest,
  timeoutMs: number
): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    let settled = false;
    let attached = false;
    let pollTimer: NodeJS.Timeout | null = null;

    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(loginTimer);
      clearTimeout(handshakeTimer);
      if (pollTimer) clearTimeout(pollTimer);
      fn();
    };

    const loginTimer = setTimeout(() => {
      finish(() =>
        reject(new Error("Timed out waiting for interactive Microsoft login."))
      );
    }, timeoutMs);

    const handshakeTimer = setTimeout(() => {
      if (!attached) {
        finish(() =>
          reject(
            new Error(
              "Timed out connecting to Chromium DevTools target (browser did not respond to CDP)."
            )
          )
        );
      }
    }, Math.min(timeoutMs, CDP_HANDSHAKE_TIMEOUT_MS));

    let nextId = 1;
    let pageSessionId: string | null = null;
    const pendingCalls = new Map<number, (result: Record<string, unknown>) => void>();

    const sendCdp = (
      method: string,
      params: Record<string, unknown> = {},
      sessionId?: string,
      onResult?: (result: Record<string, unknown>) => void
    ) => {
      if (settled) return;
      const id = nextId++;
      if (onResult) pendingCalls.set(id, onResult);
      const payload: Record<string, unknown> = { id, method, params };
      if (sessionId) payload.sessionId = sessionId;
      try {
        channel.send(payload);
      } catch {
        // ignore transport errors during teardown
      }
    };

    const maybeCapture = (url: string | undefined): boolean => {
      if (url && isMatchingRedirectUrl(url, pkce.redirectUri)) {
        finish(() => resolve(url));
        return true;
      }
      return false;
    };

    const pollForPageTarget = () => {
      if (settled || attached) return;
      sendCdp("Target.getTargets", {}, undefined, (res) => {
        if (settled || attached) return;
        const infos = (res.targetInfos ?? []) as Array<{
          targetId?: string;
          type?: string;
        }>;
        const page = infos.find((t) => t.type === "page" && t.targetId);
        if (!page?.targetId) {
          return;
        }
        attached = true;
        clearTimeout(handshakeTimer);
        if (pollTimer) clearTimeout(pollTimer);
        sendCdp(
          "Target.attachToTarget",
          { targetId: page.targetId, flatten: true },
          undefined,
          (attachRes) => {
            const sid = attachRes.sessionId;
            if (typeof sid !== "string") {
              finish(() =>
                reject(new Error("Failed to attach to Chromium page target."))
              );
              return;
            }
            pageSessionId = sid;
            sendCdp("Network.enable", {}, sid);
            sendCdp("Page.enable", {}, sid);
            sendCdp(
              "Fetch.enable",
              {
                patterns: [
                  { urlPattern: buildCdpRedirectFetchPattern(pkce.redirectUri) },
                ],
              },
              sid,
              () => {
                sendCdp("Page.navigate", { url: pkce.authorizeUrl }, sid);
              }
            );
          }
        );
      });
      pollTimer = setTimeout(pollForPageTarget, 250);
    };

    channel.onMessage((msg) => {
      if (typeof msg.id === "number" && pendingCalls.has(msg.id)) {
        const cb = pendingCalls.get(msg.id)!;
        pendingCalls.delete(msg.id);
        cb((msg.result as Record<string, unknown>) ?? {});
        return;
      }
      if (msg.method === "Fetch.requestPaused") {
        const params = msg.params as Record<string, unknown> | undefined;
        const req = params?.request as { url?: string } | undefined;
        const requestId = params?.requestId;
        const sid =
          (typeof msg.sessionId === "string" ? msg.sessionId : undefined) ??
          pageSessionId ??
          undefined;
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
        const params = msg.params as Record<string, unknown> | undefined;
        const req = params?.request as { url?: string } | undefined;
        const redirectResp = params?.redirectResponse as
          | { headers?: Record<string, string> }
          | undefined;
        maybeCapture(req?.url);
        maybeCapture(
          redirectResp?.headers?.location ?? redirectResp?.headers?.Location
        );
      } else if (msg.method === "Page.frameNavigated") {
        const params = msg.params as Record<string, unknown> | undefined;
        const frame = params?.frame as
          | { url?: string; urlFragment?: string }
          | undefined;
        if (frame?.url) {
          maybeCapture(frame.url + (frame.urlFragment ?? ""));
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

    pollForPageTarget();
  });
}

async function captureViaCdpPipe(
  browserBin: string,
  pkce: PkceAuthRequest,
  timeoutMs: number
): Promise<string> {
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "mvp-auth-profile-"));
  const child = spawn(
    browserBin,
    [
      "--remote-debugging-pipe",
      `--user-data-dir=${profileDir}`,
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-features=msEdgeFirstRunExperience",
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] }
  );

  const writePipe = child.stdio[3] as Writable | null;
  const readPipe = child.stdio[4] as Readable | null;
  if (!writePipe || !readPipe) {
    try {
      child.kill("SIGTERM");
    } catch {
      // ignore
    }
    removeProfileDirBestEffort(profileDir);
    throw new Error("Failed to open Chromium DevTools pipe.");
  }

  let onMsg: ((msg: Record<string, unknown>) => void) | null = null;
  let buffer = "";
  readPipe.on("data", (chunk: Buffer) => {
    buffer += chunk.toString("utf8");
    let idx: number;
    while ((idx = buffer.indexOf("\0")) !== -1) {
      const raw = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 1);
      if (!raw) continue;
      try {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        onMsg?.(parsed);
      } catch {
        // Ignore malformed CDP frames
      }
    }
  });

  const channel: CdpChannel = {
    send(payload) {
      if (!writePipe.destroyed) {
        writePipe.write(`${JSON.stringify(payload)}\0`);
      }
    },
    onMessage(handler) {
      onMsg = handler;
    },
    close() {
      try {
        if (!writePipe.destroyed) {
          writePipe.write(`${JSON.stringify({ id: 999999, method: "Browser.close" })}\0`);
          writePipe.end();
        }
      } catch {
        // ignore
      }
    },
  };

  try {
    const capturedUrl = await runCdpAuthSession(channel, child, pkce, timeoutMs);
    const { code } = parseRedirectFragment(capturedUrl, pkce.state);
    return code;
  } finally {
    channel.close();
    try {
      child.kill("SIGTERM");
    } catch {
      // ignore
    }
    await new Promise((r) => setTimeout(r, 250));
    removeProfileDirBestEffort(profileDir);
  }
}

export const DEVTOOLS_BROWSER_PATH_RE = /^\/devtools\/browser\/[A-Za-z0-9._-]+$/;

export function parseDevToolsActivePort(contents: string): string | null {
  const lines = contents.trim().split(/\r?\n/);
  if (
    lines.length >= 2 &&
    /^\d{1,5}$/.test(lines[0]!) &&
    DEVTOOLS_BROWSER_PATH_RE.test(lines[1]!)
  ) {
    const port = Number(lines[0]);
    if (port >= 1 && port <= 65535) {
      return `ws://127.0.0.1:${port}${lines[1]}`;
    }
  }
  return null;
}

async function waitForDevToolsWsUrl(
  profileDir: string,
  child: ChildProcess,
  stderrChunks: string[],
  timeoutMs: number
): Promise<string> {
  const portFile = path.join(profileDir, "DevToolsActivePort");
  const deadline = Date.now() + timeoutMs;
  let exited = false;
  child.once("exit", () => {
    exited = true;
  });

  while (Date.now() < deadline) {
    if (exited) {
      throw new Error("Browser exited before DevTools endpoint became ready.");
    }
    // Primary: DevToolsActivePort file (works reliably on Windows GUI Edge/Chrome)
    try {
      if (fs.existsSync(portFile)) {
        const wsUrl = parseDevToolsActivePort(fs.readFileSync(portFile, "utf8"));
        if (wsUrl) return wsUrl;
      }
    } catch {
      // File may still be written
    }
    // Secondary: stderr DevTools listening URL
    const joined = stderrChunks.join("");
    const match = joined.match(
      /DevTools listening on (ws:\/\/127\.0\.0\.1:\d{1,5}\/devtools\/browser\/[A-Za-z0-9._-]+)/
    );
    if (match?.[1]) {
      return match[1];
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(
    "Timed out waiting for Chromium DevToolsActivePort (ensure no enterprise policy blocks remote debugging)."
  );
}

async function captureViaCdpPort(
  browserBin: string,
  pkce: PkceAuthRequest,
  timeoutMs: number
): Promise<string> {
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "mvp-auth-profile-"));
  const child = spawn(
    browserBin,
    [
      "--remote-debugging-port=0",
      `--user-data-dir=${profileDir}`,
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-features=msEdgeFirstRunExperience",
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "pipe"] }
  );

  const stderrChunks: string[] = [];
  child.stderr?.on("data", (d: Buffer) => {
    if (stderrChunks.length < 32) stderrChunks.push(d.toString("utf8"));
  });

  let ws: WebSocket | null = null;
  try {
    const wsUrl = await waitForDevToolsWsUrl(
      profileDir,
      child,
      stderrChunks,
      Math.min(timeoutMs, CDP_HANDSHAKE_TIMEOUT_MS)
    );

    ws = await new Promise<WebSocket>((resolve, reject) => {
      const socket = new WebSocket(wsUrl);
      const timer = setTimeout(() => {
        try {
          socket.close();
        } catch {
          // ignore
        }
        reject(new Error("Timed out opening Chromium DevTools WebSocket."));
      }, 5000);
      socket.addEventListener("open", () => {
        clearTimeout(timer);
        resolve(socket);
      });
      socket.addEventListener("error", () => {
        clearTimeout(timer);
        reject(new Error("Failed to connect to Chromium DevTools WebSocket."));
      });
    });

    const activeWs = ws;
    let onMsg: ((msg: Record<string, unknown>) => void) | null = null;
    activeWs.addEventListener("message", (event) => {
      try {
        const parsed = JSON.parse(String(event.data)) as Record<string, unknown>;
        onMsg?.(parsed);
      } catch {
        // Ignore malformed CDP frames
      }
    });
    activeWs.addEventListener("error", () => {
      // Handled via child exit / timeout; avoid unhandled error event during teardown
    });

    const channel: CdpChannel = {
      send(payload) {
        if (activeWs.readyState === WebSocket.OPEN) {
          activeWs.send(JSON.stringify(payload));
        }
      },
      onMessage(handler) {
        onMsg = handler;
      },
      close() {
        try {
          if (activeWs.readyState === WebSocket.OPEN) {
            activeWs.send(JSON.stringify({ id: 999999, method: "Browser.close" }));
          }
          activeWs.close();
        } catch {
          // ignore
        }
      },
    };

    const capturedUrl = await runCdpAuthSession(channel, child, pkce, timeoutMs);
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
    await new Promise((r) => setTimeout(r, 300));
    removeProfileDirBestEffort(profileDir);
  }
}

/**
 * Launches local Edge/Chrome with an ephemeral profile (zero authorizeUrl/state
 * in process argv), navigates via CDP, and aborts the final redirect with
 * Fetch.failRequest after capturing #code=... BEFORE the MVP SPA runs
 * history.replaceState.
 *
 * Uses --remote-debugging-pipe on macOS/Linux (falling back to --remote-debugging-port=0),
 * and --remote-debugging-port=0 + DevToolsActivePort directly on Windows.
 */
export async function captureAuthCodeViaBrowserCdp(
  pkce: PkceAuthRequest,
  options?: { timeoutMs?: number; browserPath?: string; platform?: NodeJS.Platform }
): Promise<string> {
  const browserBin = options?.browserPath ?? findLocalChromiumBinary();
  if (!browserBin) {
    throw new Error(
      "No local Edge/Chrome browser found for automatic redirect capture. Retry with --manual."
    );
  }

  const timeoutMs = options?.timeoutMs ?? 180_000;
  const transport = selectCdpTransport(options?.platform);
  if (transport === "port") {
    return captureViaCdpPort(browserBin, pkce, timeoutMs);
  }
  try {
    return await captureViaCdpPipe(browserBin, pkce, timeoutMs);
  } catch (pipeErr) {
    const msg = pipeErr instanceof Error ? pipeErr.message : String(pipeErr);
    // Only fall back to port transport if the pipe handshake itself failed
    if (
      msg.includes("DevTools pipe") ||
      msg.includes("did not respond to CDP") ||
      msg.includes("Failed to attach")
    ) {
      return captureViaCdpPort(browserBin, pkce, timeoutMs);
    }
    throw pipeErr;
  }
}

export type SpawnOpenerFn = (
  command: string,
  args: string[],
  options: { stdio: "ignore"; detached: boolean; windowsHide?: boolean }
) => {
  unref(): unknown;
  on(event: "error", listener: (err: Error) => void): unknown;
};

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

export async function parseJsonSafe(
  res: Response
): Promise<Record<string, unknown>> {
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

const DEFAULT_REFRESH_LOCK_TTL_MS = 25_000;
const DEFAULT_REFRESH_LOCK_WAIT_MS = 16_000;
const DEFAULT_REFRESH_LOCK_POLL_MS = 75;

function isNewerValidSession(
  candidate: StoredSession,
  baseline: StoredSession,
  nowMs: number
): boolean {
  const hasValidAccess =
    Boolean(candidate.mvpAccessToken) &&
    typeof candidate.mvpAccessTokenExpiresAt === "number" &&
    candidate.mvpAccessTokenExpiresAt > nowMs + 60_000;
  if (!hasValidAccess) return false;
  return (
    candidate.refreshTokenIssuedAt > baseline.refreshTokenIssuedAt ||
    candidate.refreshToken !== baseline.refreshToken ||
    candidate.mvpAccessToken !== baseline.mvpAccessToken
  );
}

export class MvpAuthManager {
  private readonly store: SessionStore;
  private readonly baseUrl: string;
  private readonly tenant: string;
  private readonly fetchImpl: typeof fetch;
  private readonly nowFn: () => number;
  private readonly timeoutMs: number;
  private readonly refreshLockTtlMs: number;
  private readonly refreshLockWaitMs: number;
  private readonly refreshLockPollMs: number;
  private refreshInFlight: Promise<StoredSession> | null = null;

  constructor(options: {
    store: SessionStore;
    baseUrl?: string;
    tenant?: string;
    fetchImpl?: typeof fetch;
    nowFn?: () => number;
    timeoutMs?: number;
    refreshLockTtlMs?: number;
    refreshLockWaitMs?: number;
    refreshLockPollMs?: number;
  }) {
    this.store = options.store;
    this.baseUrl = (options.baseUrl ?? MVP_API_BASE).replace(/\/$/, "");
    this.tenant = options.tenant ?? DEFAULT_TENANT;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.timeoutMs = options.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
    this.refreshLockTtlMs =
      options.refreshLockTtlMs ??
      Math.max(DEFAULT_REFRESH_LOCK_TTL_MS, this.timeoutMs + 10_000);
    this.refreshLockWaitMs =
      options.refreshLockWaitMs ??
      Math.max(DEFAULT_REFRESH_LOCK_WAIT_MS, this.timeoutMs + 1_000);
    this.refreshLockPollMs =
      options.refreshLockPollMs ?? DEFAULT_REFRESH_LOCK_POLL_MS;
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
      const initialSession = existing ?? (await this.store.load());
      if (!initialSession) {
        throw new AuthRequiredError(
          "NO_SESSION",
          "No MVP session found. Run `mvp auth login`."
        );
      }

      let releaseLock: (() => Promise<void>) | null = null;
      if (this.store.acquireRefreshLock) {
        const deadline = Date.now() + this.refreshLockWaitMs;
        while (!releaseLock) {
          try {
            releaseLock = await this.store.acquireRefreshLock(
              this.refreshLockTtlMs
            );
          } catch {
            // Transient lock acquisition error: degrade gracefully to compare-and-check refresh
            break;
          }
          if (releaseLock) break;
          const latestWhileWaiting = await this.store.load();
          if (
            latestWhileWaiting &&
            isNewerValidSession(latestWhileWaiting, initialSession, this.nowFn())
          ) {
            return latestWhileWaiting;
          }
          if (Date.now() >= deadline) {
            throw new Error(
              "Timed out waiting for concurrent token refresh to complete. Retry shortly."
            );
          }
          await new Promise((resolve) =>
            setTimeout(resolve, this.refreshLockPollMs)
          );
        }
      }

      try {
        // Re-check store after acquiring lock (or waiting) so we never redeem a superseded token
        const preRefreshLatest = await this.store.load();
        if (
          preRefreshLatest &&
          isNewerValidSession(preRefreshLatest, initialSession, this.nowFn())
        ) {
          return preRefreshLatest;
        }
        const session = preRefreshLatest ?? initialSession;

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
          // If another instance rotated the refresh token concurrently and already persisted a fresh session, adopt it
          const afterErrLatest = await this.store.load();
          if (
            afterErrLatest &&
            isNewerValidSession(afterErrLatest, session, this.nowFn())
          ) {
            return afterErrLatest;
          }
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

        // Guard against overwriting a newer login/push or rotated refresh token that arrived while refreshing
        const latest = await this.store.load();
        if (
          latest &&
          (latest.refreshTokenIssuedAt > session.refreshTokenIssuedAt ||
            latest.refreshToken !== session.refreshToken)
        ) {
          return latest;
        }

        const now = this.nowFn();
        const expiresIn =
          typeof body.expires_in === "number" ? body.expires_in : 3600;
        const rotatedRefreshToken =
          typeof body.refresh_token === "string" && body.refresh_token.length > 0
            ? body.refresh_token
            : session.refreshToken;
        const refreshTokenRotated = rotatedRefreshToken !== session.refreshToken;
        const updated: StoredSession = {
          ...session,
          mvpAccessToken: body.access_token,
          mvpAccessTokenExpiresAt: now + expiresIn * 1000,
          refreshToken: rotatedRefreshToken,
          refreshTokenIssuedAt: refreshTokenRotated
            ? Math.max(now, session.refreshTokenIssuedAt + 1)
            : session.refreshTokenIssuedAt,
        };

        await this.store.save(updated);
        return updated;
      } finally {
        if (releaseLock) {
          await releaseLock();
        }
      }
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
