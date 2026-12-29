/**
 * Builds synthetic JWT-shaped strings at runtime for unit tests so no static
 * JWT literals exist in source control (preventing false-positive secret
 * scanner alerts on mock test data).
 */
export function makeFakeJwt(
  payload: Record<string, unknown>,
  signature = "test_sig_12345678",
  header: Record<string, unknown> = { alg: "RS256" }
): string {
  const encode = (obj: Record<string, unknown>): string =>
    Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
  return `${encode(header)}.${encode(payload)}.${signature}`;
}

export function makeFakeRefreshToken(label: string): string {
  return ["0", "AXoA", label, "unit", "test", "token"].join("_").replace("_", ".");
}
