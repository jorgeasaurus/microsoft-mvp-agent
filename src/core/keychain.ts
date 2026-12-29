import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export interface StoredSession {
  upn: string;
  userProfileId: number;
  userProfileIdentifier: string;
  tenant: string;
  refreshToken: string;
  mvpAccessToken?: string;
  mvpAccessTokenExpiresAt?: number;
  refreshTokenIssuedAt: number;
  /** Entra ID SPA refresh tokens have a fixed 24h max lifetime (AADSTS700084) */
  refreshTokenMaxExpiresAt: number;
}

export interface SessionStore {
  load(): StoredSession | null | Promise<StoredSession | null>;
  save(session: StoredSession): void | Promise<void>;
  clear(): void | Promise<void>;
  /**
   * Optional distributed lock for cross-instance refresh-token coordination.
   * Returns an async release callback when acquired, or null if held by another instance.
   */
  acquireRefreshLock?(ttlMs?: number): Promise<(() => Promise<void>) | null>;
}

const DEFAULT_SERVICE = "microsoft-mvp-agent";
const DEFAULT_ACCOUNT = "oauth-session";
const SAFE_KEYCHAIN_ID_RE = /^[A-Za-z0-9._-]+$/;

function assertSafeKeychainId(label: string, value: string): string {
  if (!SAFE_KEYCHAIN_ID_RE.test(value)) {
    throw new Error(
      `Invalid ${label}: only letters, numbers, '.', '_', and '-' are allowed.`
    );
  }
  return value;
}

function getExitStatus(err: unknown): number | undefined {
  if (err && typeof err === "object" && "status" in err) {
    const s = (err as { status?: unknown }).status;
    return typeof s === "number" ? s : undefined;
  }
  return undefined;
}

export type ExecCommandFn = (args: string[], input?: string) => string;

function defaultExecSecurity(args: string[], input?: string): string {
  return execFileSync("security", args, {
    encoding: "utf8",
    input,
    stdio: [input !== undefined ? "pipe" : "ignore", "pipe", "pipe"],
  });
}

function defaultExecSecretTool(args: string[], input?: string): string {
  return execFileSync("secret-tool", args, {
    encoding: "utf8",
    input,
    stdio: [input !== undefined ? "pipe" : "ignore", "pipe", "pipe"],
  });
}

/**
 * macOS Keychain session store.
 * Writes base64-encoded session JSON strictly via stdin (`security -i`) so
 * tokens never appear in process argv (`ps`) or command-failure error messages.
 */
export class MacOsKeychainStore implements SessionStore {
  private readonly service: string;
  private readonly account: string;
  private readonly execSecurity: ExecCommandFn;

  constructor(
    service = process.env.MVP_KEYCHAIN_SERVICE || DEFAULT_SERVICE,
    account = process.env.MVP_KEYCHAIN_ACCOUNT || DEFAULT_ACCOUNT,
    execSecurity: ExecCommandFn = defaultExecSecurity
  ) {
    this.service = assertSafeKeychainId("keychain service", service);
    this.account = assertSafeKeychainId("keychain account", account);
    this.execSecurity = execSecurity;
  }

  load(): StoredSession | null {
    let raw: string;
    try {
      raw = this.execSecurity([
        "find-generic-password",
        "-a",
        this.account,
        "-s",
        this.service,
        "-w",
      ]).trim();
    } catch (err) {
      // Exit code 44 is errSecItemNotFound
      if (getExitStatus(err) === 44) {
        return null;
      }
      throw new Error(
        "Failed to read MVP session from macOS Keychain (ensure Keychain is unlocked and accessible)."
      );
    }

    if (!raw) return null;

    try {
      const jsonText = raw.startsWith("{")
        ? raw
        : Buffer.from(raw, "base64").toString("utf8");
      return JSON.parse(jsonText) as StoredSession;
    } catch {
      throw new Error(
        "Stored macOS Keychain MVP session is corrupted. Run `mvp auth login`."
      );
    }
  }

  save(session: StoredSession): void {
    const encoded = Buffer.from(JSON.stringify(session), "utf8").toString(
      "base64"
    );
    const stdinCmd = `add-generic-password -U -a "${this.account}" -s "${this.service}" -w "${encoded}"\n`;
    try {
      this.execSecurity(["-i"], stdinCmd);
    } catch {
      throw new Error(
        "Failed to save MVP session to macOS Keychain (ensure Keychain is unlocked and accessible)."
      );
    }
  }

  clear(): void {
    try {
      this.execSecurity([
        "delete-generic-password",
        "-a",
        this.account,
        "-s",
        this.service,
      ]);
    } catch (err) {
      if (getExitStatus(err) === 44) {
        return;
      }
      throw new Error("Failed to clear MVP session from macOS Keychain.");
    }
  }
}

export type ExecPowerShellFn = (args: string[], input?: string) => string;

function isEnoentError(err: unknown): boolean {
  return (
    err !== null &&
    typeof err === "object" &&
    "code" in err &&
    (err as { code?: unknown }).code === "ENOENT"
  );
}

export function execPowerShellWithFallback(
  args: string[],
  input?: string,
  execFn: (bin: string, binArgs: string[], binInput?: string) => string = (
    bin,
    binArgs,
    binInput
  ) =>
    execFileSync(bin, binArgs, {
      encoding: "utf8",
      input: binInput,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    })
): string {
  // Prefer Windows PowerShell 5.1 (guaranteed built-in System.Security DPAPI), then pwsh 7+
  const binaries = ["powershell.exe", "pwsh.exe"];
  let lastErr: unknown;
  for (const bin of binaries) {
    try {
      return execFn(bin, args, input);
    } catch (err) {
      lastErr = err;
      if (!isEnoentError(err)) {
        throw err;
      }
    }
  }
  throw lastErr ?? new Error("Unable to invoke PowerShell for Windows DPAPI.");
}

function defaultExecPowerShell(args: string[], input?: string): string {
  return execPowerShellWithFallback(args, input);
}

/**
 * Windows OS credential store backed by Windows DPAPI
 * (System.Security.Cryptography.ProtectedData, DataProtectionScope::CurrentUser).
 * Plaintext session JSON is passed strictly over UTF-8 stdin so secrets never
 * appear in command-line arguments or process audit logs.
 */
export class WindowsDpapiSessionStore implements SessionStore {
  readonly filePath: string;
  private readonly execPs: ExecPowerShellFn;

  constructor(options?: {
    service?: string;
    account?: string;
    filePath?: string;
    execPs?: ExecPowerShellFn;
  }) {
    const service =
      options?.service ?? process.env.MVP_KEYCHAIN_SERVICE ?? DEFAULT_SERVICE;
    const account =
      options?.account ?? process.env.MVP_KEYCHAIN_ACCOUNT ?? DEFAULT_ACCOUNT;
    const baseDir =
      process.env.LOCALAPPDATA ||
      path.join(os.homedir(), "AppData", "Local");
    const safeName = `${service}-${account}`.replace(/[^a-zA-Z0-9._-]/g, "_");
    this.filePath =
      options?.filePath ??
      path.join(baseDir, "microsoft-mvp-agent", `${safeName}.dpapi`);
    this.execPs = options?.execPs ?? defaultExecPowerShell;
  }

  load(): StoredSession | null {
    if (!fs.existsSync(this.filePath)) return null;
    try {
      const protectedB64 = fs.readFileSync(this.filePath, "utf8").trim();
      if (!protectedB64) return null;
      // Exchange pure ASCII base64 over stdin/stdout so piped PowerShell never
      // touches [Console]::InputEncoding (which throws on redirected handles).
      const script = [
        "$ErrorActionPreference = 'Stop'",
        "Add-Type -AssemblyName System.Security",
        "$b64 = [Console]::In.ReadToEnd().Trim()",
        "$bytes = [Convert]::FromBase64String($b64)",
        "$plain = [System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)",
        "[Console]::Out.Write([Convert]::ToBase64String($plain))",
      ].join("; ");
      const rawOut = this.execPs(
        ["-NoProfile", "-NonInteractive", "-Command", script],
        protectedB64
      ).trim();
      if (!rawOut) return null;
      const jsonText = rawOut.startsWith("{")
        ? rawOut
        : Buffer.from(rawOut, "base64").toString("utf8");
      return JSON.parse(jsonText) as StoredSession;
    } catch {
      throw new Error(
        "Failed to decrypt Windows DPAPI MVP session (file corrupted or created by another Windows user). Run `mvp auth login`."
      );
    }
  }

  save(session: StoredSession): void {
    try {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      const payloadB64 = Buffer.from(JSON.stringify(session), "utf8").toString(
        "base64"
      );
      const script = [
        "$ErrorActionPreference = 'Stop'",
        "Add-Type -AssemblyName System.Security",
        "$plain = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())",
        "$protected = [System.Security.Cryptography.ProtectedData]::Protect($plain, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)",
        "[Console]::Out.Write([Convert]::ToBase64String($protected))",
      ].join("; ");
      const protectedB64 = this.execPs(
        ["-NoProfile", "-NonInteractive", "-Command", script],
        payloadB64
      ).trim();
      fs.writeFileSync(this.filePath, protectedB64, {
        encoding: "utf8",
        mode: 0o600,
      });
    } catch {
      throw new Error("Failed to save MVP session using Windows DPAPI.");
    }
  }

  clear(): void {
    try {
      fs.rmSync(this.filePath, { force: true });
    } catch {
      // Already absent
    }
  }
}

/**
 * Linux Secret Service store via `secret-tool` (libsecret / GNOME Keyring / KWallet).
 */
export class LinuxSecretToolSessionStore implements SessionStore {
  private readonly service: string;
  private readonly account: string;
  private readonly execSecretTool: ExecCommandFn;

  constructor(
    service = process.env.MVP_KEYCHAIN_SERVICE || DEFAULT_SERVICE,
    account = process.env.MVP_KEYCHAIN_ACCOUNT || DEFAULT_ACCOUNT,
    execSecretTool: ExecCommandFn = defaultExecSecretTool
  ) {
    this.service = assertSafeKeychainId("keychain service", service);
    this.account = assertSafeKeychainId("keychain account", account);
    this.execSecretTool = execSecretTool;
  }

  load(): StoredSession | null {
    let raw: string;
    try {
      raw = this.execSecretTool([
        "lookup",
        "service",
        this.service,
        "account",
        this.account,
      ]).trim();
    } catch (err) {
      // secret-tool returns status 1 when no matching item exists
      if (getExitStatus(err) === 1) {
        return null;
      }
      throw new Error(
        "Failed to read MVP session via Linux secret-tool (ensure libsecret/keyring is unlocked)."
      );
    }
    if (!raw) return null;
    try {
      return JSON.parse(raw) as StoredSession;
    } catch {
      throw new Error(
        "Stored Linux Secret Service MVP session is corrupted. Run `mvp auth login`."
      );
    }
  }

  save(session: StoredSession): void {
    try {
      this.execSecretTool(
        [
          "store",
          "--label",
          `Microsoft MVP Session (${this.account})`,
          "service",
          this.service,
          "account",
          this.account,
        ],
        JSON.stringify(session)
      );
    } catch {
      throw new Error(
        "Failed to save MVP session via Linux secret-tool (ensure libsecret/keyring is available)."
      );
    }
  }

  clear(): void {
    try {
      this.execSecretTool([
        "clear",
        "service",
        this.service,
        "account",
        this.account,
      ]);
    } catch {
      // Already absent
    }
  }
}

export class MemorySessionStore implements SessionStore {
  private session: StoredSession | null;

  constructor(initial: StoredSession | null = null) {
    this.session = initial ? { ...initial } : null;
  }

  load(): StoredSession | null {
    return this.session ? { ...this.session } : null;
  }

  save(session: StoredSession): void {
    this.session = { ...session };
  }

  clear(): void {
    this.session = null;
  }
}

export function createDefaultSessionStore(
  platform: NodeJS.Platform = process.platform
): SessionStore {
  if (process.env.MVP_SESSION_STORE === "memory") {
    return new MemorySessionStore();
  }
  if (platform === "darwin") {
    return new MacOsKeychainStore();
  }
  if (platform === "win32") {
    return new WindowsDpapiSessionStore();
  }
  if (platform === "linux") {
    return new LinuxSecretToolSessionStore();
  }
  throw new Error(
    `Unsupported platform '${platform}' for default OS credential store. Provide a custom SessionStore.`
  );
}
