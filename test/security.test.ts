import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  AuthRequiredError,
  MvpAuthManager,
  buildCdpRedirectFetchPattern,
  isMatchingRedirectUrl,
} from "../dist/core/auth.js";
import { MvpApiError } from "../dist/core/client.js";
import {
  MVP_PORTAL_ORIGIN,
  SPA_REFRESH_TOKEN_MAX_LIFETIME_MS,
} from "../dist/core/constants.js";
import { MemorySessionStore } from "../dist/core/keychain.js";
import { redactObject, redactSecrets } from "../dist/core/redact.js";
import { makeFakeJwt } from "./fake-tokens.ts";

const FAKE_JWT = makeFakeJwt(
  { sub: "user123", upn: "test@example.com" },
  "very_secret_signature_999999",
  { alg: "RS256", typ: "JWT" }
);
const FAKE_RT = "0.AXoA_super_secret_entra_refresh_token_value_1234567890";
const FAKE_VERIFIER = "super_secret_pkce_code_verifier_value";

describe("Secret Redaction & Zero-Leak Guarantees", () => {
  it("strips JWTs, Entra refresh tokens (0.A, 1.A, M.C5), camelCase/snake_case keys, Bearer headers, and OAuth fragments in error strings", () => {
    const altRt1 = "1.AXoA_alternate_entra_refresh_token_value_1234567890";
    const altRt2 = "M.C501_BAY.0.U.-Cg_live_consumer_refresh_token_9876543210";
    const dirty = [
      `Authorization: Bearer ${FAKE_JWT}`,
      `refresh_token="${FAKE_RT}"`,
      `{"refreshToken":"${altRt1}","mvpAccessToken":"${altRt2}"}`,
      `code_verifier=${FAKE_VERIFIER}`,
      `https://mvp.microsoft.com/#code=0.AXoA_secret_auth_code_9999999&state=xyz`,
    ].join(" | ");

    const clean = redactSecrets(dirty);
    assert.ok(!clean.includes(FAKE_JWT));
    assert.ok(!clean.includes(FAKE_RT));
    assert.ok(!clean.includes(altRt1));
    assert.ok(!clean.includes(altRt2));
    assert.ok(!clean.includes(FAKE_VERIFIER));
    assert.ok(!clean.includes("secret_auth_code"));
  });

  it("redacts MCP_API_KEY_PREVIOUS, previousApiKey, UPSTASH_REDIS_REST_TOKEN, and KV_REST_API_TOKEN in strings and objects", () => {
    const prevKey = ["prev", "key", "test", "value", "987654"].join("-");
    const upstashTok = ["upstash", "rest", "token", "test", "123456"].join("-");
    const kvTok = ["kv", "rest", "api", "token", "test", "654321"].join("-");

    const dirty = [
      `MCP_API_KEY_PREVIOUS=${prevKey}`,
      `previousApiKey="${prevKey}"`,
      `UPSTASH_REDIS_REST_TOKEN=${upstashTok}`,
      `KV_REST_API_TOKEN="${kvTok}"`,
    ].join(" ");
    const cleanStr = redactSecrets(dirty);
    assert.ok(!cleanStr.includes(prevKey));
    assert.ok(!cleanStr.includes(upstashTok));
    assert.ok(!cleanStr.includes(kvTok));

    const cleanObj = redactObject({
      mcp_api_key_previous: prevKey,
      previousApiKey: prevKey,
      upstash_redis_rest_token: upstashTok,
      kv_rest_api_token: kvTok,
      safeField: "visible",
    });
    assert.equal(cleanObj.mcp_api_key_previous, "[REDACTED]");
    assert.equal(cleanObj.previousApiKey, "[REDACTED]");
    assert.equal(cleanObj.upstash_redis_rest_token, "[REDACTED]");
    assert.equal(cleanObj.kv_rest_api_token, "[REDACTED]");
    assert.equal(cleanObj.safeField, "visible");
  });

  it("enforces exact origin matching and trailing-slash Fetch pattern for CDP redirect capture", () => {
    assert.equal(
      buildCdpRedirectFetchPattern(MVP_PORTAL_ORIGIN),
      "https://mvp.microsoft.com/*"
    );
    assert.equal(
      buildCdpRedirectFetchPattern(`${MVP_PORTAL_ORIGIN}/`),
      "https://mvp.microsoft.com/*"
    );

    assert.equal(
      isMatchingRedirectUrl(
        "https://mvp.microsoft.com/#code=abc123&state=xyz",
        MVP_PORTAL_ORIGIN
      ),
      true
    );
    assert.equal(
      isMatchingRedirectUrl(
        "https://mvp.microsoft.com/#state=xyz&code=abc123",
        MVP_PORTAL_ORIGIN
      ),
      true
    );
    assert.equal(
      isMatchingRedirectUrl(
        "https://mvp.microsoft.com/#error=access_denied",
        MVP_PORTAL_ORIGIN
      ),
      true
    );

    // Lookalike host prefix, wrong scheme, wrong port, or missing fragment params must be rejected
    assert.equal(
      isMatchingRedirectUrl(
        "https://mvp.microsoft.com.attacker.test/#code=abc123&state=xyz",
        MVP_PORTAL_ORIGIN
      ),
      false
    );
    assert.equal(
      isMatchingRedirectUrl(
        "http://mvp.microsoft.com/#code=abc123&state=xyz",
        MVP_PORTAL_ORIGIN
      ),
      false
    );
    assert.equal(
      isMatchingRedirectUrl(
        "https://mvp.microsoft.com:8443/#code=abc123&state=xyz",
        MVP_PORTAL_ORIGIN
      ),
      false
    );
    assert.equal(
      isMatchingRedirectUrl("https://mvp.microsoft.com/profile", MVP_PORTAL_ORIGIN),
      false
    );
  });

  it("preserves legitimate activity prose and normal URL query parameters in redactObject (M5)", () => {
    const activity = {
      title: "OAuth2 & Bearer authentication deep dive",
      description:
        "I explain Bearer authentication and how access_token: lifetimes work in Entra ID.",
      url: "https://example.com/article?id=1&code=abc",
      nested: {
        refreshToken: FAKE_RT,
        safeField: "ok",
      },
    };
    const clean = redactObject(activity);
    assert.equal(clean.description, activity.description);
    assert.equal(clean.url, activity.url);
    assert.equal(clean.nested.refreshToken, "[REDACTED]");
    assert.equal(clean.nested.safeField, "ok");
  });

  it("deeply redacts sensitive keys in nested objects", () => {
    const obj = {
      upn: "user@example.com",
      nested: {
        access_token: FAKE_JWT,
        refreshToken: FAKE_RT,
        mvpAccessToken: FAKE_JWT,
        safeField: "ok",
      },
    };
    const clean = redactObject(obj);
    assert.equal(clean.upn, "user@example.com");
    assert.equal(clean.nested.safeField, "ok");
    assert.equal(clean.nested.access_token, "[REDACTED]");
    assert.equal(clean.nested.refreshToken, "[REDACTED]");
    assert.equal(clean.nested.mvpAccessToken, "[REDACTED]");
  });

  it("never exposes tokens in getStatus(), AuthRequiredError, or MvpApiError", async () => {
    const now = Date.now();
    const store = new MemorySessionStore({
      upn: "mvp@example.com",
      userProfileId: 123,
      userProfileIdentifier: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      tenant: "MVP",
      refreshToken: FAKE_RT,
      mvpAccessToken: FAKE_JWT,
      mvpAccessTokenExpiresAt: now + 3600_000,
      refreshTokenIssuedAt: now,
      refreshTokenMaxExpiresAt: now + SPA_REFRESH_TOKEN_MAX_LIFETIME_MS,
    });

    const auth = new MvpAuthManager({ store });
    const statusJson = JSON.stringify(await auth.getStatus());
    assert.ok(!statusJson.includes(FAKE_JWT));
    assert.ok(!statusJson.includes(FAKE_RT));

    const authErr = new AuthRequiredError(
      "REFRESH_FAILED",
      `Token failed: Bearer ${FAKE_JWT} refresh_token=${FAKE_RT}`
    );
    assert.ok(!authErr.message.includes(FAKE_JWT));
    assert.ok(!authErr.message.includes(FAKE_RT));

    const apiErr = new MvpApiError(
      401,
      "Activities/1",
      `Failed with Authorization: Bearer ${FAKE_JWT}`
    );
    assert.ok(!apiErr.message.includes(FAKE_JWT));
  });
});
