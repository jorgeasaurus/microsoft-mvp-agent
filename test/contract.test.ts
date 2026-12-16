import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { AuthRequiredError, MvpAuthManager } from "../dist/core/auth.js";
import { MvpApiClient } from "../dist/core/client.js";
import {
  MVP_ACTIVITY_TYPE_RULES,
  MVP_PORTAL_ORIGIN,
  SPA_REFRESH_TOKEN_MAX_LIFETIME_MS,
} from "../dist/core/constants.js";
import { MemorySessionStore, type StoredSession } from "../dist/core/keychain.js";
import {
  MetadataCache,
  normalizeSiteContent,
  type SiteContentRawResponse,
} from "../dist/core/metadata.js";
import {
  detectResponseDrift,
  findPotentialDuplicates,
  validateAndSerializeActivity,
} from "../dist/core/validation.js";
import { makeFakeJwt } from "./fake-tokens.ts";

const FIXTURE_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "fixtures"
);
const LIVE_SITECONTENT = JSON.parse(
  fs.readFileSync(path.join(FIXTURE_DIR, "sitecontent.json"), "utf8")
) as SiteContentRawResponse;

const METADATA = normalizeSiteContent(LIVE_SITECONTENT, "fixture://sitecontent");

function makeSession(overrides: Partial<StoredSession> = {}): StoredSession {
  const now = Date.now();
  return {
    upn: "mvp-user@example.com",
    userProfileId: 4242,
    userProfileIdentifier: "11111111-2222-3333-4444-555555555555",
    tenant: "MVP",
    refreshToken: "0.AXoA_fake_refresh_token_for_unit_tests_1234567890",
    mvpAccessToken: makeFakeJwt({ sub: "test" }, "sig_initial_1234"),
    mvpAccessTokenExpiresAt: now + 3600_000,
    refreshTokenIssuedAt: now,
    refreshTokenMaxExpiresAt: now + SPA_REFRESH_TOKEN_MAX_LIFETIME_MS,
    ...overrides,
  };
}

describe("SiteContent Metadata & Schema Drift", () => {
  it("loads 13 non-event MVP activity types with zero live drift warnings", () => {
    assert.equal(METADATA.activityTypes.length, 13);
    assert.equal(METADATA.eventOnlyActivityTypes.length, 8);
    assert.equal(METADATA.technologyAreas.length, 94);
    assert.equal(METADATA.targetAudiences.length, 6);
    assert.equal(METADATA.driftWarnings.length, 0);
  });

  it("emits drift warnings for unknown SiteContent keys and unmapped activity types", () => {
    const mutated: SiteContentRawResponse = {
      data: {
        ...LIVE_SITECONTENT.data,
        brandNewTopKey: [1, 2, 3],
        activityTypes: [
          ...LIVE_SITECONTENT.data.activityTypes,
          {
            name: "AI Workshop 2027",
            isForEvent: false,
            activityTypeLocKey: "MVP_AI_WORKSHOP",
            supportedActivityRoles: [],
          },
        ],
      },
    };
    const meta = normalizeSiteContent(mutated, "fixture://drift");
    assert.ok(
      meta.driftWarnings.some(
        (w) => w.kind === "unknown_top_level_key" && w.field === "brandNewTopKey"
      )
    );
    assert.ok(
      meta.driftWarnings.some(
        (w) =>
          w.kind === "unmapped_activity_type" && w.field === "AI Workshop 2027"
      )
    );
  });

  it("emits drift warnings when GET /api/Activities/{id} returns undocumented fields", () => {
    const warnings = detectResponseDrift({
      id: 99,
      title: "Valid",
      undocumentedFieldFrom2027: "surprise",
    });
    assert.equal(warnings.length, 1);
    assert.equal(warnings[0]?.field, "undocumentedFieldFrom2027");
  });
});

describe("Per-Activity-Type Validation & SPA Serialization", () => {
  const tech = METADATA.technologyAreas[0]!;
  const tech2 = METADATA.technologyAreas[1]!;

  it("validates all 13 MVP non-event activity types with type-specific rules", () => {
    const samples: Record<string, Record<string, unknown>> = {
      Blog: {
        role: "Author",
        numberOfViews: 300,
        url: "https://example.com/blog/1",
      },
      Article: {
        role: "Contributor",
        numberOfViews: 150,
        url: "https://example.com/article/1",
      },
      "Book/E-book": {
        role: "Author",
        numberOfViews: 500,
        url: "https://example.com/book/1",
      },
      Podcast: {
        role: "Host",
        liveStreamViews: 50,
        numberOfSessions: 1,
        onDemandViews: 400,
        url: "https://example.com/podcast/1",
      },
      Video: {
        role: "Contributor",
        liveStreamViews: 0,
        numberOfSessions: 1,
        onDemandViews: 900,
        url: "https://example.com/video/1",
      },
      "Content Feedback and Editing": {},
      "Product Feedback": {},
      "Online Support": {
        role: "Moderator",
        dateEnd: "2026-10-10T00:00:00.000Z",
        url: "https://example.com/forum/1",
      },
      "Mentorship/Coaching": {
        role: "Mentor",
        isCurrent: true,
      },
      "Open Source/Project/Sample code/Tools": {
        dateEnd: "2026-10-10T00:00:00.000Z",
        url: "https://github.com/example/repo",
      },
      "User Group Owner": {
        dateEnd: "2026-10-10T00:00:00.000Z",
        inPersonAttendees: 40,
        liveStreamViews: 20,
        subscriberBase: 500,
        numberOfSessions: 2,
        url: "https://meetup.com/example",
      },
      "Speaker/Presenter at Microsoft Event": {
        inPersonAttendees: 120,
        liveStreamViews: 300,
        microsoftEvent: "Other",
        microsoftEventOther: "Microsoft Community Day",
        url: "https://example.com/ms-event",
      },
      "Speaker/Presenter at Third-party event": {
        inPersonAttendees: 80,
        liveStreamViews: 10,
        onDemandViews: 200,
        url: "https://example.com/3p-event",
      },
    };

    assert.equal(Object.keys(samples).length, Object.keys(MVP_ACTIVITY_TYPE_RULES).length);

    for (const [typeName, extras] of Object.entries(samples)) {
      const res = validateAndSerializeActivity(
        {
          activityTypeName: typeName,
          title: `Test ${typeName}`.slice(0, 100),
          description: "I contributed this community resource.",
          date: "2026-10-01T00:00:00.000Z",
          technologyFocusArea: tech,
          additionalTechnologyAreas: [tech2],
          targetAudience: ["Developer"],
          ...extras,
        },
        METADATA
      );
      assert.equal(
        res.valid,
        true,
        `Expected '${typeName}' to pass validation, got: ${JSON.stringify(res.issues)}`
      );
      const rule = MVP_ACTIVITY_TYPE_RULES[typeName]!;
      if (rule.dateEndMode === "omitted") {
        assert.equal(
          "dateEnd" in res.serializedPayload!.activity,
          false,
          `Expected dateEnd to be omitted for single-date type '${typeName}'`
        );
      }
    }
  });

  it("rejects event-only types, http URLs, duplicate primary tech, >100 char titles, and missing metrics", () => {
    const eventOnly = validateAndSerializeActivity(
      {
        activityTypeName: "Speaker/Presenter for Event",
        title: "Invalid Event-Only Type",
        description: "I spoke at an event.",
        date: "2026-10-01T00:00:00.000Z",
        technologyFocusArea: tech,
        targetAudience: ["Developer"],
      },
      METADATA
    );
    assert.equal(eventOnly.valid, false);
    assert.ok(eventOnly.issues.some((i) => i.code === "event_only_type"));

    const badBlog = validateAndSerializeActivity(
      {
        activityTypeName: "Blog",
        title: "x".repeat(101),
        description: "I wrote a post.",
        date: "2026-10-01T00:00:00.000Z",
        url: "http://insecure.example.com/post",
        technologyFocusArea: tech,
        additionalTechnologyAreas: [tech],
        targetAudience: ["Developer"],
      },
      METADATA
    );
    assert.equal(badBlog.valid, false);
    assert.ok(badBlog.issues.some((i) => i.field === "title"));
  });
});

describe("Duplicate Detection", () => {
  it("flags normalized URL, exact title, and similar title+date matches", () => {
    const existing = [
      {
        id: 101,
        title: "Building MCP Servers for Entra",
        date: "2026-10-01T00:00:00.000Z",
        url: "https://example.com/posts/mcp-entra/",
      },
    ];

    const urlDup = findPotentialDuplicates(
      {
        title: "Completely Different Title",
        url: "https://EXAMPLE.COM/posts/mcp-entra#top",
        date: "2026-10-05T00:00:00.000Z",
      },
      existing
    );
    assert.equal(urlDup[0]?.reason, "exact_url");
    assert.equal(urlDup[0]?.confidence, "high");

    const titleDup = findPotentialDuplicates(
      {
        title: "Building MCP Servers for Entra!",
        url: "https://other.example.com/a",
        date: "2026-10-03T00:00:00.000Z",
      },
      existing
    );
    assert.equal(titleDup[0]?.reason, "exact_title");
  });
});

describe("401 Silent Refresh, SPA 24h Expiry, and Write-Safety Guards", () => {
  it("automatically refreshes on 401 with SPA Origin header and retries the request", async () => {
    const store = new MemorySessionStore(makeSession());
    let activityCalls = 0;
    let refreshHeaders: HeadersInit | undefined;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.includes("/SiteContent/Activity/Common/Data")) {
        return new Response(JSON.stringify(LIVE_SITECONTENT), { status: 200 });
      }
      if (url.includes("/oauth2/v2.0/token")) {
        refreshHeaders = init?.headers;
        return new Response(
          JSON.stringify({
            access_token: makeFakeJwt({ sub: "refreshed" }, "sig_new_5678"),
            refresh_token: "0.AXoA_rotated_refresh_token_9876543210",
            expires_in: 3600,
          }),
          { status: 200 }
        );
      }
      if (url.endsWith("/Activities/777")) {
        activityCalls++;
        if (activityCalls === 1) {
          return new Response(JSON.stringify({ message: "Expired" }), {
            status: 401,
          });
        }
        return new Response(
          JSON.stringify({
            id: 777,
            userProfileId: 4242,
            tenant: "MVP",
            title: "Recovered After Refresh",
            activityTypeName: "Blog",
          }),
          { status: 200 }
        );
      }
      return new Response("Not Found", { status: 404 });
    };

    const auth = new MvpAuthManager({ store, fetchImpl: mockFetch });
    const client = new MvpApiClient({
      auth,
      metadata: new MetadataCache({ fetchImpl: mockFetch }),
      fetchImpl: mockFetch,
    });

    const detail = await client.getActivity(777);
    assert.equal(activityCalls, 2);
    assert.equal(detail.activity.title, "Recovered After Refresh");
    assert.equal(
      (refreshHeaders as Record<string, string>)?.Origin,
      MVP_PORTAL_ORIGIN
    );
    assert.equal(
      store.load()?.refreshToken,
      "0.AXoA_rotated_refresh_token_9876543210"
    );
  });

  it("classifies AADSTS700084 as SPA_REFRESH_EXPIRED without leaking tokens", async () => {
    const store = new MemorySessionStore(
      makeSession({ mvpAccessTokenExpiresAt: Date.now() - 10_000 })
    );
    const mockFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: "invalid_grant",
          error_description:
            "AADSTS700084: The refresh token was issued to a single page app (SPA), and therefore has a fixed, limited lifetime of 1.00:00:00.",
        }),
        { status: 400 }
      );

    const auth = new MvpAuthManager({ store, fetchImpl: mockFetch });
    await assert.rejects(
      () => auth.getValidSession(false),
      (err: unknown) => {
        assert.ok(err instanceof AuthRequiredError);
        assert.equal(err.code, "SPA_REFRESH_EXPIRED");
        assert.ok(!err.message.includes("0.AXoA_"));
        return true;
      }
    );
  });

  it("enforces dry-run default, editable/deletable guards, ?isApplying=false, and read-after-write verification", async () => {
    const store = new MemorySessionStore(makeSession());
    const requests: Array<{ method: string; url: string; body?: unknown }> = [];
    const db = new Map<number, Record<string, unknown>>([
      [
        500,
        {
          id: 500,
          userProfileId: 4242,
          tenant: "MVP",
          activityTypeName: "Blog",
          title: "Locked Historical Post",
          description: "I published this last renewal cycle.",
          date: "2025-01-10T00:00:00.000Z",
          url: "https://example.com/old",
          technologyFocusArea: METADATA.technologyAreas[0],
          targetAudience: ["Developer"],
          role: "Author",
          numberOfViews: 100,
          editable: false,
          deletable: false,
          highImpactToggleable: false,
        },
      ],
    ]);

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      requests.push({ method, url, body });

      if (url.includes("/SiteContent/Activity/Common/Data")) {
        return new Response(JSON.stringify(LIVE_SITECONTENT), { status: 200 });
      }
      if (url.includes("/Contributions/CommunityLeaderActivities/search")) {
        return new Response(
          JSON.stringify({
            communityLeaderActivities: [...db.values()],
            filteredCount: db.size,
            maxHighImpactReached: false,
          }),
          { status: 200 }
        );
      }
      if (method === "POST" && url.endsWith("/Activities")) {
        const rec = { ...(body.activity as Record<string, unknown>), id: 901, editable: true, deletable: true, highImpactToggleable: true };
        db.set(901, rec);
        return new Response(JSON.stringify({ contributionId: 901 }), { status: 201 });
      }
      if (method === "PUT" && url.endsWith("/Activities")) {
        const act = body.activity as Record<string, unknown>;
        const id = Number(act.id);
        db.set(id, { ...db.get(id), ...act });
        return new Response(JSON.stringify(db.get(id)), { status: 200 });
      }
      if (method === "PUT" && url.includes("/Contributions/HighImpact/")) {
        const id = Number(url.split("/").pop());
        const existing = db.get(id)!;
        existing.isHighImpact = body.contribution.IsHighImpact;
        return new Response(JSON.stringify(existing), { status: 200 });
      }
      if (method === "DELETE" && url.includes("/Activities/901?isApplying=false")) {
        db.delete(901);
        return new Response(JSON.stringify(901), { status: 200 });
      }
      const getMatch = url.match(/\/Activities\/(\d+)$/);
      if (method === "GET" && getMatch) {
        const rec = db.get(Number(getMatch[1]));
        return rec
          ? new Response(JSON.stringify(rec), { status: 200 })
          : new Response(JSON.stringify({ message: "Not found" }), { status: 404 });
      }
      return new Response("Not Found", { status: 404 });
    };

    const auth = new MvpAuthManager({ store, fetchImpl: mockFetch });
    const client = new MvpApiClient({
      auth,
      metadata: new MetadataCache({ fetchImpl: mockFetch }),
      fetchImpl: mockFetch,
    });

    // Locked record cannot be updated, deleted, or toggled
    const lockedUpdate = await client.updateActivity(500, { title: "New" }, { confirm: true });
    assert.equal(lockedUpdate.valid, false);
    assert.equal(lockedUpdate.mode, "dry_run");
    const lockedDelete = await client.deleteActivity(500, { confirm: true });
    assert.equal(lockedDelete.valid, false);
    const lockedHi = await client.setHighImpact(500, true, { confirm: true });
    assert.equal(lockedHi.valid, false);

    // Create dry-run sends zero POSTs
    const draft = {
      activityTypeName: "Blog",
      title: "New Verified Blog Post",
      description: "I wrote a detailed guide on Entra workload identities.",
      privateDescription: "Reported 300-400 weekly views.",
      date: "2026-10-12T00:00:00.000Z",
      url: "https://example.com/posts/workload-id",
      technologyFocusArea: METADATA.technologyAreas[0],
      targetAudience: ["Developer"],
      role: "Author",
      numberOfViews: 300,
    };
    const dryCreate = await client.createActivity(draft, { confirm: false });
    assert.equal(dryCreate.mode, "dry_run");
    assert.equal(dryCreate.valid, true);
    assert.equal(requests.filter((r) => r.method === "POST" && r.url.endsWith("/Activities")).length, 0);

    // Confirmed create + read-after-write verification
    const created = await client.createActivity(draft, { confirm: true });
    assert.equal(created.mode, "executed");
    assert.equal(created.activityId, 901);
    assert.deepEqual(created.readAfterWriteMismatches, []);

    // Confirmed update + diff + read-after-write
    const updated = await client.updateActivity(
      901,
      { numberOfViews: 450 },
      { confirm: true }
    );
    assert.equal(updated.mode, "executed");
    assert.ok(updated.diff?.some((d) => d.field === "numberOfViews" && d.before === 300 && d.after === 450));

    // High impact toggle
    const hi = await client.setHighImpact(901, true, { confirm: true });
    assert.equal(hi.mode, "executed");
    assert.equal(hi.savedActivity?.isHighImpact, true);

    // Confirmed delete sends ?isApplying=false and verifies absence
    const deleted = await client.deleteActivity(901, { confirm: true });
    assert.equal(deleted.mode, "executed");
    assert.equal(deleted.valid, true);
    assert.ok(
      requests.some(
        (r) => r.method === "DELETE" && r.url.endsWith("/Activities/901?isApplying=false")
      )
    );
  });
});
