import crypto from "node:crypto";
import { SPA_REFRESH_TOKEN_MAX_LIFETIME_MS } from "./constants.js";
import type { SessionStore, StoredSession } from "./keychain.js";

export interface PkcePendingState {
  codeVerifier: string;
  redirectUri: string;
  createdAt: number;
}

export interface PkceStateStore {
  savePending(
    state: string,
    pending: PkcePendingState,
    ttlSeconds?: number
  ): Promise<void>;
  consumePending(state: string): Promise<PkcePendingState | null>;
}

const AES_ALGO = "aes-256-gcm";
const ENVELOPE_PREFIX = "v1";

export function parseEncryptionKey(raw: string): Buffer {
  const trimmed = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, "hex");
  }
  const b64 = Buffer.from(trimmed, "base64");
  if (b64.length === 32) {
    return b64;
  }
  throw new Error(
    "SESSION_ENCRYPTION_KEY must be a 32-byte key encoded as 64 hex chars or base64."
  );
}

export function encryptJson(value: unknown, key: Buffer): string {
  if (key.length !== 32) {
    throw new Error("Encryption key must be 32 bytes.");
  }
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(AES_ALGO, key, iv);
  const plaintext = Buffer.from(JSON.stringify(value), "utf8");
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [
    ENVELOPE_PREFIX,
    iv.toString("base64url"),
    tag.toString("base64url"),
    encrypted.toString("base64url"),
  ].join(".");
}

export function decryptJson<T>(envelope: string, key: Buffer): T {
  const parts = envelope.split(".");
  if (parts.length !== 4 || parts[0] !== ENVELOPE_PREFIX) {
    throw new Error("Invalid encrypted session envelope format.");
  }
  const iv = Buffer.from(parts[1]!, "base64url");
  const tag = Buffer.from(parts[2]!, "base64url");
  const ciphertext = Buffer.from(parts[3]!, "base64url");
  const decipher = crypto.createDecipheriv(AES_ALGO, key, iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]);
  return JSON.parse(decrypted.toString("utf8")) as T;
}

export class UpstashRedisSessionStore implements SessionStore, PkceStateStore {
  private readonly restUrl: string;
  private readonly restToken: string;
  private readonly key: Buffer;
  private readonly sessionKey: string;
  private readonly pkcePrefix: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: {
    restUrl: string;
    restToken: string;
    encryptionKey: string | Buffer;
    sessionKey?: string;
    pkcePrefix?: string;
    fetchImpl?: typeof fetch;
  }) {
    this.restUrl = options.restUrl.replace(/\/$/, "");
    this.restToken = options.restToken;
    this.key =
      typeof options.encryptionKey === "string"
        ? parseEncryptionKey(options.encryptionKey)
        : options.encryptionKey;
    this.sessionKey = options.sessionKey ?? "mvp:session:default";
    this.pkcePrefix = options.pkcePrefix ?? "mvp:pkce:";
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  private async redisCommand<T>(command: Array<string | number>): Promise<T> {
    const res = await this.fetchImpl(this.restUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.restToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(command),
    });
    const body = (await res.json()) as { result?: T; error?: string };
    if (!res.ok || body.error) {
      throw new Error(
        `Upstash Redis error (HTTP ${res.status}): ${body.error ?? "unknown"}`
      );
    }
    return body.result as T;
  }

  async load(): Promise<StoredSession | null> {
    const raw = await this.redisCommand<string | null>([
      "GET",
      this.sessionKey,
    ]);
    if (!raw) return null;
    return decryptJson<StoredSession>(raw, this.key);
  }

  async save(session: StoredSession): Promise<void> {
    const remainingSec = Math.max(
      60,
      Math.min(
        Math.ceil(SPA_REFRESH_TOKEN_MAX_LIFETIME_MS / 1000),
        Math.ceil((session.refreshTokenMaxExpiresAt - Date.now()) / 1000)
      )
    );
    const encrypted = encryptJson(session, this.key);
    await this.redisCommand(["SETEX", this.sessionKey, remainingSec, encrypted]);
  }

  async clear(): Promise<void> {
    await this.redisCommand(["DEL", this.sessionKey]);
  }

  async savePending(
    state: string,
    pending: PkcePendingState,
    ttlSeconds = 300
  ): Promise<void> {
    const encrypted = encryptJson(pending, this.key);
    await this.redisCommand([
      "SETEX",
      `${this.pkcePrefix}${state}`,
      ttlSeconds,
      encrypted,
    ]);
  }

  async consumePending(state: string): Promise<PkcePendingState | null> {
    const redisKey = `${this.pkcePrefix}${state}`;
    const raw = await this.redisCommand<string | null>(["GET", redisKey]);
    if (!raw) return null;
    await this.redisCommand(["DEL", redisKey]);
    return decryptJson<PkcePendingState>(raw, this.key);
  }
}

export class MemoryPkceStateStore implements PkceStateStore {
  private readonly map = new Map<string, { value: PkcePendingState; exp: number }>();

  async savePending(
    state: string,
    pending: PkcePendingState,
    ttlSeconds = 300
  ): Promise<void> {
    this.map.set(state, { value: pending, exp: Date.now() + ttlSeconds * 1000 });
  }

  async consumePending(state: string): Promise<PkcePendingState | null> {
    const entry = this.map.get(state);
    this.map.delete(state);
    if (!entry || Date.now() > entry.exp) return null;
    return entry.value;
  }
}

export function createRemoteStoreFromEnv(
  env: NodeJS.ProcessEnv = process.env,
  fetchImpl: typeof fetch = fetch
): UpstashRedisSessionStore {
  const restUrl =
    env.UPSTASH_REDIS_REST_URL ?? env.KV_REST_API_URL ?? "";
  const restToken =
    env.UPSTASH_REDIS_REST_TOKEN ?? env.KV_REST_API_TOKEN ?? "";
  const encryptionKey = env.SESSION_ENCRYPTION_KEY ?? "";

  if (!restUrl || !restToken) {
    throw new Error(
      "Missing UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN (or KV_REST_API_URL / KV_REST_API_TOKEN) env vars."
    );
  }
  if (!encryptionKey) {
    throw new Error(
      "Missing SESSION_ENCRYPTION_KEY env var (generate with `openssl rand -hex 32`)."
    );
  }

  return new UpstashRedisSessionStore({
    restUrl,
    restToken,
    encryptionKey,
    fetchImpl,
  });
}
