import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AuthRequiredError, MvpAuthManager } from "../dist/core/auth.js";
import { MvpApiError } from "../dist/core/client.js";
import { SPA_REFRESH_TOKEN_MAX_LIFETIME_MS } from "../dist/core/constants.js";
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
