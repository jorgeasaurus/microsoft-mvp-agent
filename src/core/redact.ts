// High-confidence cryptographic token literals (safe to strip even from arbitrary strings)
const TOKEN_LITERAL_PATTERNS: RegExp[] = [
  // Standard JWTs (3 dot-separated base64url segments starting with eyJ)
  /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  // Entra ID opaque refresh/access tokens (0.A..., 1.A..., M.C5..., M.R3...)
  /\b(?:[01]\.A|M\.[CR][0-9])[A-Za-z0-9._+/=-]{16,}/g,
];

// Broader error/log redaction patterns (used for error messages and stderr logs,
// never applied to structured activity text payloads so prose isn't mangled).
const ERROR_SECRET_PATTERNS: RegExp[] = [
  ...TOKEN_LITERAL_PATTERNS,
  // Authorization Bearer headers
  /Bearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  // Key-value token leaks in JSON, query strings, argv, or logs (snake_case & camelCase)
  /((?:refresh|access|id|mvpAccess|graphAccess|upstash_?redis_?rest|kv_?rest_?api)_?token|code_?verifier|authorization_?code|client_?secret|(?:mcp_?)?api_?key(?:_?previous)?|previous_?api_?key|session_?encryption_?key)\s*["']?\s*[:=]\s*["']?[^\s"',}&;]+/gi,
  // OAuth fragment or query code/tokens in redirect URLs
  /(#|[?&])(code|id_token|access_token|refresh_token)=[^&\s"']+/gi,
];

const SENSITIVE_OBJECT_KEYS = new Set([
  "access_token",
  "accesstoken",
  "mvpaccesstoken",
  "graphaccesstoken",
  "refresh_token",
  "refreshtoken",
  "id_token",
  "idtoken",
  "code_verifier",
  "codeverifier",
  "authorization",
  "client_secret",
  "clientsecret",
  "api_key",
  "apikey",
  "mcp_api_key",
  "mcpapikey",
  "mcp_api_key_previous",
  "mcpapikeyprevious",
  "previous_api_key",
  "previousapikey",
  "upstash_redis_rest_token",
  "upstashredisresttoken",
  "kv_rest_api_token",
  "kvrestapitoken",
  "session_encryption_key",
  "sessionencryptionkey",
]);

function stripTokenLiterals(input: string): string {
  let clean = input;
  for (const pattern of TOKEN_LITERAL_PATTERNS) {
    clean = clean.replace(pattern, "[REDACTED]");
  }
  return clean;
}

/**
 * Aggressively redacts secrets from unstructured error messages, URLs, and logs.
 */
export function redactSecrets(input: string): string {
  let clean = input;
  for (const pattern of ERROR_SECRET_PATTERNS) {
    clean = clean.replace(pattern, "[REDACTED]");
  }
  return clean;
}

/**
 * Redacts structured JSON payloads by sensitive key name (case-insensitive) and
 * high-confidence cryptographic token literals only, preserving legitimate human
 * prose (e.g., "Bearer authentication") and normal query parameters (e.g., "?code=abc").
 */
export function redactObject<T>(value: T): T {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    return stripTokenLiterals(value) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactObject(item)) as T;
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_OBJECT_KEYS.has(k.toLowerCase())) {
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
