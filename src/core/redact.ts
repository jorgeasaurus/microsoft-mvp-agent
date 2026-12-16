const SECRET_PATTERNS: RegExp[] = [
  // Standard JWTs (3 dot-separated base64url segments starting with eyJ)
  /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  // Entra ID opaque refresh tokens (typically 0.A...)
  /\b0\.A[A-Za-z0-9._-]{20,}/g,
  // Authorization Bearer headers
  /Bearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  // Key-value token leaks in JSON, query strings, or logs
  /((?:refresh|access|id)_token|code_verifier|authorization_code|client_secret)\s*["']?\s*[:=]\s*["']?[^\s"',}&;]+/gi,
  // OAuth fragment code in redirect URLs
  /(#|[?&])(code|id_token|access_token)=[^&\s"']+/gi,
];

const SENSITIVE_OBJECT_KEYS = new Set([
  "access_token",
  "accessToken",
  "mvpAccessToken",
  "graphAccessToken",
  "refresh_token",
  "refreshToken",
  "id_token",
  "idToken",
  "code_verifier",
  "codeVerifier",
  "authorization",
  "Authorization",
  "client_secret",
]);

export function redactSecrets(input: string): string {
  let clean = input;
  for (const pattern of SECRET_PATTERNS) {
    clean = clean.replace(pattern, "[REDACTED]");
  }
  return clean;
}

export function redactObject<T>(value: T): T {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    return redactSecrets(value) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactObject(item)) as T;
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_OBJECT_KEYS.has(k)) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = redactObject(v);
      }
    }
    return out as T;
  }
  return value;
}

export function safeErrorMessage(err: unknown): string {
  if (err instanceof Error) {
    return redactSecrets(err.message);
  }
  return redactSecrets(String(err));
}
