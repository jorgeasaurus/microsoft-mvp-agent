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
}

const DEFAULT_SERVICE = "microsoft-mvp-agent";
const DEFAULT_ACCOUNT = "oauth-session";

export class MacOsKeychainStore implements SessionStore {
  private readonly service: string;
  private readonly account: string;

  constructor(
    service = process.env.MVP_KEYCHAIN_SERVICE || DEFAULT_SERVICE,
    account = process.env.MVP_KEYCHAIN_ACCOUNT || DEFAULT_ACCOUNT
  ) {
    this.service = service;
    this.account = account;
  }

  load(): StoredSession | null {
    try {
      const raw = execFileSync(
        "security",
        ["find-generic-password", "-a", this.account, "-s", this.service, "-w"],
        { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }
      ).trim();
      if (!raw) return null;
      return JSON.parse(raw) as StoredSession;
    } catch {
      return null;
    }
  }

  save(session: StoredSession): void {
    const payload = JSON.stringify(session);
    execFileSync(
      "security",
      [
        "add-generic-password",
        "-U",
        "-a",
        this.account,
        "-s",
        this.service,
        "-w",
        payload,
      ],
      { stdio: ["ignore", "ignore", "pipe"] }
    );
  }

  clear(): void {
    try {
      execFileSync(
        "security",
        ["delete-generic-password", "-a", this.account, "-s", this.service],
        { stdio: ["ignore", "ignore", "ignore"] }
      );
    } catch {
      // Already absent
    }
  }
}

export type ExecPowerShellFn = (
  args: string[],
  input?: string
) => string;

function defaultExecPowerShell(args: string[], input?: string): string {
  const binaries = ["pwsh.exe", "powershell.exe"];
  let lastErr: unknown;
  for (const bin of binaries) {
    try {
      return execFileSync(bin, args, {
        encoding: "utf8",
        input,
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
      });
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr ?? new Error("Unable to invoke PowerShell for Windows DPAPI.");
}

/**
 * Windows OS credential store backed by Windows DPAPI
 * (System.Security.Cryptography.ProtectedData, DataProtectionScope::CurrentUser).
 * Plaintext session JSON is passed strictly over stdin so secrets never appear
 * in command-line arguments or process audit logs.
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
      options?.filePath ?? path.join(baseDir, "microsoft-mvp-agent", `${safeName}.dpapi`);
    this.execPs = options?.execPs ?? defaultExecPowerShell;
  }

  load(): StoredSession | null {
    if (!fs.existsSync(this.filePath)) return null;
    try {
      const protectedB64 = fs.readFileSync(this.filePath, "utf8").trim();
      if (!protectedB64) return null;
      const script = [
        "$ErrorActionPreference = 'Stop'",
        "Add-Type -AssemblyName System.Security",
        "$b64 = [Console]::In.ReadToEnd().Trim()",
        "$bytes = [Convert]::FromBase64String($b64)",
        "$plain = [System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)",
        "[Console]::Out.Write([System.Text.Encoding]::UTF8.GetString($plain))",
      ].join("; ");
      const raw = this.execPs(
        ["-NoProfile", "-NonInteractive", "-Command", script],
        protectedB64
      ).trim();
      if (!raw) return null;
      return JSON.parse(raw) as StoredSession;
    } catch {
      return null;
    }
  }

  save(session: StoredSession): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    const payload = JSON.stringify(session);
    const script = [
      "$ErrorActionPreference = 'Stop'",
      "Add-Type -AssemblyName System.Security",
      "$plain = [System.Text.Encoding]::UTF8.GetBytes([Console]::In.ReadToEnd())",
      "$protected = [System.Security.Cryptography.ProtectedData]::Protect($plain, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)",
      "[Console]::Out.Write([Convert]::ToBase64String($protected))",
    ].join("; ");
    const protectedB64 = this.execPs(
      ["-NoProfile", "-NonInteractive", "-Command", script],
      payload
    ).trim();
    fs.writeFileSync(this.filePath, protectedB64, { encoding: "utf8", mode: 0o600 });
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

  constructor(
    service = process.env.MVP_KEYCHAIN_SERVICE || DEFAULT_SERVICE,
    account = process.env.MVP_KEYCHAIN_ACCOUNT || DEFAULT_ACCOUNT
  ) {
    this.service = service;
    this.account = account;
  }

  load(): StoredSession | null {
    try {
      const raw = execFileSync(
        "secret-tool",
        ["lookup", "service", this.service, "account", this.account],
        { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }
      ).trim();
      if (!raw) return null;
      return JSON.parse(raw) as StoredSession;
    } catch {
      return null;
    }
  }

  save(session: StoredSession): void {
    execFileSync(
      "secret-tool",
      [
        "store",
        "--label",
        `Microsoft MVP Session (${this.account})`,
        "service",
        this.service,
        "account",
        this.account,
      ],
      {
        input: JSON.stringify(session),
        encoding: "utf8",
        stdio: ["pipe", "ignore", "pipe"],
      }
    );
  }

  clear(): void {
    try {
      execFileSync(
        "secret-tool",
        ["clear", "service", this.service, "account", this.account],
        { stdio: ["ignore", "ignore", "ignore"] }
      );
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
