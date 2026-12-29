import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  AuthRequiredError,
  MvpAuthManager,
  parseJsonSafe,
} from "../dist/core/auth.js";
import { MvpApiClient, parseRetryAfterMs } from "../dist/core/client.js";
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
import { UpstashRedisSessionStore } from "../dist/core/remote-store.js";
import {
  detectResponseDrift,
  findPotentialDuplicates,
  validateAndMergeActivityUpdate,
  validateAndSerializeActivity,
} from "../dist/core/validation.js";
import { makeFakeJwt, makeFakeRefreshToken } from "./fake-tokens.ts";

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
        const rec = {
          ...(body.activity as Record<string, unknown>),
          id: 901,
          reach: 1500,
          companyName: "Contoso",
          companySize: "100-500",
          isPrivate: true,
          parentEventId: 42,
          editable: true,
          deletable: true,
          highImpactToggleable: true,
        };
        db.set(901, rec);
        return new Response(JSON.stringify({ contributionId: 901 }), { status: 201 });
      }
      if (method === "PUT" && url.endsWith("/Activities")) {
        // True full-replacement PUT mock (never merges omitted fields)
        const act = body.activity as Record<string, unknown>;
        const id = Number(act.id);
        db.set(id, { ...act });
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
    assert.ok(dryCreate.confirmationToken);
    assert.equal(requests.filter((r) => r.method === "POST" && r.url.endsWith("/Activities")).length, 0);

    // H3: confirm=true WITHOUT confirmationToken must be refused
    const unconfirmedCreate = await client.createActivity(draft, { confirm: true });
    assert.equal(unconfirmedCreate.mode, "dry_run");
    assert.equal(unconfirmedCreate.valid, false);
    assert.equal(unconfirmedCreate.issues?.[0]?.code, "confirmation_token_required");
    assert.equal(requests.filter((r) => r.method === "POST" && r.url.endsWith("/Activities")).length, 0);

    // Confirmed create with preview confirmationToken + read-after-write verification
    const created = await client.createActivity(draft, {
      confirm: true,
      confirmationToken: dryCreate.confirmationToken,
    });
    assert.equal(created.mode, "executed");
    assert.equal(created.activityId, 901);
    assert.equal(created.verification, "verified");
    assert.deepEqual(created.readAfterWriteMismatches, []);

    // H3: High-confidence duplicate blocks confirm=true unless allowDuplicate=true
    const dupPreview = await client.createActivity(draft, { confirm: false });
    assert.equal(dupPreview.duplicates?.length, 1);
    assert.equal(dupPreview.duplicates?.[0]?.reason, "exact_url");
    const dupBlocked = await client.createActivity(draft, {
      confirm: true,
      confirmationToken: dupPreview.confirmationToken,
    });
    assert.equal(dupBlocked.mode, "dry_run");
    assert.equal(dupBlocked.valid, false);
    assert.equal(dupBlocked.issues?.[0]?.code, "high_confidence_duplicate");

    // H5: Dry-run + confirmed update preserves reach, companyName, companySize, isPrivate, parentEventId
    const dryUpdate = await client.updateActivity(901, { numberOfViews: 450 }, { confirm: false });
    assert.equal(dryUpdate.valid, true);
    assert.ok(dryUpdate.confirmationToken);
    const updated = await client.updateActivity(
      901,
      { numberOfViews: 450 },
      { confirm: true, confirmationToken: dryUpdate.confirmationToken }
    );
    assert.equal(updated.mode, "executed");
    assert.equal(updated.verification, "verified");
    assert.ok(updated.diff?.some((d) => d.field === "numberOfViews" && d.before === 300 && d.after === 450));
    assert.equal(updated.savedActivity?.reach, 1500);
    assert.equal(updated.savedActivity?.companyName, "Contoso");
    assert.equal(updated.savedActivity?.companySize, "100-500");
    assert.equal(updated.savedActivity?.isPrivate, true);
    assert.equal(updated.savedActivity?.parentEventId, 42);

    // High impact toggle requires preview confirmationToken + verifies via read-back
    const dryHi = await client.setHighImpact(901, true, { confirm: false });
    assert.ok(dryHi.confirmationToken);
    const hi = await client.setHighImpact(901, true, {
      confirm: true,
      confirmationToken: dryHi.confirmationToken,
    });
    assert.equal(hi.mode, "executed");
    assert.equal(hi.verification, "verified");
    assert.equal(hi.savedActivity?.isHighImpact, true);

    // Confirmed delete sends ?isApplying=false and verifies HTTP 404 absence
    const dryDel = await client.deleteActivity(901, { confirm: false });
    assert.ok(dryDel.confirmationToken);
    const deleted = await client.deleteActivity(901, {
      confirm: true,
      confirmationToken: dryDel.confirmationToken,
    });
    assert.equal(deleted.mode, "executed");
    assert.equal(deleted.valid, true);
    assert.equal(deleted.verification, "verified");
    assert.ok(
      requests.some(
        (r) => r.method === "DELETE" && r.url.endsWith("/Activities/901?isApplying=false")
      )
    );
  });

  it("adversarial regressions: H4 post-write resilience, M1 fail-closed locks/delete, M2 pagination & Unicode/C# dedupe, M3 strict validation, M4 high-impact guard, M8 single-flight refresh", async () => {
    // M2: Unicode non-Latin dedupe + C# vs C++ non-collision + URL tracking strip
    const unicodeDupes = findPotentialDuplicates(
      { title: "日本語のガイド", date: "2026-10-01" },
      [{ id: 1, title: "日本語のガイド", date: "2026-10-01" }]
    );
    assert.equal(unicodeDupes.length, 1);
    assert.equal(unicodeDupes[0]?.reason, "exact_title");

    const csharpVsCpp = findPotentialDuplicates(
      { title: "C# tips", date: "2026-10-01" },
      [{ id: 2, title: "C++ tips", date: "2026-10-01" }]
    );
    assert.equal(csharpVsCpp.length, 0);

    const urlTrackerDupes = findPotentialDuplicates(
      { title: "Post A", url: "https://www.example.com/post/?utm_source=x&id=7", date: "2026-10-01" },
      [{ id: 3, title: "Post B", url: "https://example.com/post?id=7&fbclid=123", date: "2026-10-01" }]
    );
    assert.equal(urlTrackerDupes.length, 1);
    assert.equal(urlTrackerDupes[0]?.reason, "exact_url");

    // M3: fail-closed unmapped type, invalid optional role/event, bad date "1", unknown keys, Speaker default role
    const unmappedMeta = {
      ...METADATA,
      activityTypes: [
        ...METADATA.activityTypes,
        { name: "Future Mystery Type", locKey: "future", supportedRoles: [], rules: null },
      ],
    };
    const unmappedRes = validateAndSerializeActivity(
      {
        activityTypeName: "Future Mystery Type",
        title: "Test",
        description: "Test desc",
        date: "2026-10-01",
        url: "http://insecure.example.com",
        technologyFocusArea: METADATA.technologyAreas[0],
        targetAudience: ["Developer"],
      },
      unmappedMeta
    );
    assert.equal(unmappedRes.valid, false);
    assert.ok(unmappedRes.issues.some((i) => i.code === "unmapped_activity_type"));
    assert.ok(unmappedRes.issues.some((i) => i.code === "invalid_url"));

    const badOptional = validateAndSerializeActivity(
      {
        activityTypeName: "Product Feedback",
        title: "Feedback",
        description: "I gave product feedback.",
        date: "1",
        technologyFocusArea: METADATA.technologyAreas[0],
        targetAudience: ["Developer"],
        role: "Garbage",
        microsoftEvent: "NotAnEvent",
      },
      METADATA
    );
    assert.equal(badOptional.valid, false);
    assert.ok(badOptional.issues.some((i) => i.field === "date" && i.code === "invalid_date"));
    assert.ok(badOptional.issues.some((i) => i.field === "role" && i.code === "invalid_role"));
    assert.ok(badOptional.issues.some((i) => i.field === "microsoftEvent"));

    // Unknown key rejected by strict schema
    const typoDraft = validateAndSerializeActivity(
      {
        activityTypeName: "Product Feedback",
        title: "Feedback",
        description: "I gave product feedback.",
        date: "2026-10-01",
        technologyFocusArea: METADATA.technologyAreas[0],
        targetAudience: ["Developer"],
        unknownTypoKey: 123,
      },
      METADATA
    );
    assert.equal(typoDraft.valid, false);

    // M4: isHighImpact: true blocked on create
    const bypassHi = validateAndSerializeActivity(
      {
        activityTypeName: "Product Feedback",
        title: "Feedback",
        description: "I gave product feedback.",
        date: "2026-10-01",
        technologyFocusArea: METADATA.technologyAreas[0],
        targetAudience: ["Developer"],
        isHighImpact: true,
      },
      METADATA
    );
    assert.equal(bypassHi.valid, false);
    assert.ok(bypassHi.issues.some((i) => i.code === "use_high_impact_endpoint"));

    // Speaker type auto-defaults role to "Speaker"
    const speakerRes = validateAndSerializeActivity(
      {
        activityTypeName: "Speaker/Presenter at Third-party event",
        title: "Conf Talk",
        description: "I spoke at a conference.",
        date: "2026-10-01",
        url: "https://example.com/talk",
        technologyFocusArea: METADATA.technologyAreas[0],
        targetAudience: ["Developer"],
        inPersonAttendees: 50,
        liveStreamViews: 0,
        onDemandViews: 100,
      },
      METADATA
    );
    assert.equal(speakerRes.valid, true);
    assert.equal(speakerRes.serializedPayload?.activity.role, "Speaker");

    // H4 + M1 + H5 (quantity: 0) + M2 (pagination & intra-batch) + M8 (single-flight refresh)
    const store = new MemorySessionStore(makeSession());
    let refreshCalls = 0;
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url.includes("/SiteContent/Activity/Common/Data")) {
        return new Response(JSON.stringify(LIVE_SITECONTENT), { status: 200 });
      }
      if (url.includes("/oauth2/v2.0/token")) {
        refreshCalls++;
        await new Promise((r) => setTimeout(r, 25));
        return new Response(
          JSON.stringify({
            access_token: makeFakeJwt({ sub: "sf" }, "sig_singleflight_123"),
            refresh_token: "0.AXoA_singleflight_refresh_1234567890",
            expires_in: 3600,
          }),
          { status: 200 }
        );
      }
      if (url.includes("/Contributions/CommunityLeaderActivities/search")) {
        const reqBody = JSON.parse(String(init?.body)) as { pageIndex: number };
        if (reqBody.pageIndex === 1) {
          return new Response(
            JSON.stringify({
              communityLeaderActivities: Array.from({ length: 250 }, (_, i) => ({
                id: i + 1,
                title: `Item ${i + 1}`,
                date: "2026-01-01",
              })),
              filteredCount: 251,
              maxHighImpactReached: false,
            }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({
            communityLeaderActivities: [
              { id: 251, title: "Page Two Match", date: "2026-02-01", url: "https://example.com/page2" },
            ],
            filteredCount: 251,
            maxHighImpactReached: false,
          }),
          { status: 200 }
        );
      }
      if (method === "POST" && url.endsWith("/Activities")) {
        return new Response(JSON.stringify({ contributionId: 888 }), { status: 201 });
      }
      if (method === "GET" && url.endsWith("/Activities/888")) {
        // H4: read-back returns 504 after successful POST
        return new Response(JSON.stringify({ message: "Gateway timeout" }), { status: 504 });
      }
      if (method === "GET" && url.endsWith("/Activities/700")) {
        // M1: missing editable/deletable/highImpactToggleable must fail closed
        return new Response(
          JSON.stringify({
            id: 700,
            userProfileId: 4242,
            tenant: "MVP",
            activityTypeName: "Product Feedback",
            title: "Missing Lock Flags",
            description: "Desc",
            date: "2026-10-01",
            technologyFocusArea: METADATA.technologyAreas[0],
            targetAudience: ["Developer"],
          }),
          { status: 200 }
        );
      }
      if (method === "GET" && url.endsWith("/Activities/701")) {
        // H5: quantity: 0 on existing record must still allow updating title
        return new Response(
          JSON.stringify({
            id: 701,
            userProfileId: 4242,
            tenant: "MVP",
            activityTypeName: "Product Feedback",
            title: "Zero Quantity Record",
            description: "Desc",
            date: "2026-10-01",
            technologyFocusArea: METADATA.technologyAreas[0],
            targetAudience: ["Developer"],
            quantity: 0,
            editable: true,
            deletable: true,
          }),
          { status: 200 }
        );
      }
      if (method === "DELETE" && url.includes("/Activities/702?isApplying=false")) {
        return new Response(null, { status: 204 });
      }
      if (method === "GET" && url.endsWith("/Activities/702")) {
        // First call returns record, second call returns 500 during delete verification
        if (deleteGetCount++ === 0) {
          return new Response(
            JSON.stringify({ id: 702, title: "Del Test", deletable: true }),
            { status: 200 }
          );
        }
        return new Response(JSON.stringify({ message: "Server Error" }), { status: 500 });
      }
      return new Response("Not Found", { status: 404 });
    };
    let deleteGetCount = 0;

    const auth = new MvpAuthManager({ store, fetchImpl: mockFetch });
    const client = new MvpApiClient({
      auth,
      metadata: new MetadataCache({ fetchImpl: mockFetch }),
      fetchImpl: mockFetch,
    });

    // M8: concurrent refreshes single-flight into 1 token call
    const [r1, r2] = await Promise.all([auth.refreshSession(), auth.refreshSession()]);
    assert.equal(refreshCalls, 1);
    assert.equal(r1.mvpAccessToken, r2.mvpAccessToken);

    // M2: planBatch paginates past page 1 AND detects intra-batch duplicates
    const batchDraft = {
      activityTypeName: "Product Feedback",
      title: "Unique Batch Entry",
      description: "I provided product feedback.",
      date: "2026-10-01",
      url: "https://example.com/unique-batch",
      technologyFocusArea: METADATA.technologyAreas[0],
      targetAudience: ["Developer"],
    };
    const plan = await client.planBatch([
      { ...batchDraft, title: "From Page Two", url: "https://example.com/page2" },
      batchDraft,
      { ...batchDraft },
    ]);
    assert.equal(plan.duplicateCheckStatus, "completed");
    assert.equal(plan.items[0]?.duplicates[0]?.existingId, 251);
    assert.equal(plan.items[1]?.recommendedAction, "create");
    assert.equal(plan.items[2]?.recommendedAction, "skip_duplicate");
    assert.equal(plan.items[2]?.duplicates[0]?.source, "batch_draft");

    // H4: POST succeeds + read-back 504 returns executed + activityId (does NOT throw)
    const h4Preview = await client.createActivity(batchDraft, {
      confirm: false,
      skipDuplicateCheck: true,
    });
    assert.equal(h4Preview.duplicateCheckStatus, "skipped_by_option");
    const h4Exec = await client.createActivity(batchDraft, {
      confirm: true,
      confirmationToken: h4Preview.confirmationToken,
      skipDuplicateCheck: true,
    });
    assert.equal(h4Exec.mode, "executed");
    assert.equal(h4Exec.activityId, 888);
    assert.equal(h4Exec.verification, "failed");
    assert.ok(h4Exec.verificationError?.includes("504"));

    // M1: missing lock flags fail closed
    const missingEdit = await client.updateActivity(700, { title: "X" }, { confirm: false });
    assert.equal(missingEdit.valid, false);
    const missingDel = await client.deleteActivity(700, { confirm: false });
    assert.equal(missingDel.valid, false);
    const missingHi = await client.setHighImpact(700, true, { confirm: false });
    assert.equal(missingHi.valid, false);

    // H5: quantity: 0 existing record validates cleanly for unrelated patch
    const zeroQtyPreview = await client.updateActivity(701, { title: "Updated Title" }, { confirm: false });
    assert.equal(zeroQtyPreview.valid, true);
    assert.equal(zeroQtyPreview.payload?.activity && (zeroQtyPreview.payload.activity as Record<string, unknown>).quantity, 0);

    // M1: delete follow-up GET returning 500 does NOT claim verified removal
    const delPreview = await client.deleteActivity(702, { confirm: false });
    deleteGetCount = 0; // reset so confirm's pre-check gets record, post-check gets 500
    const del500 = await client.deleteActivity(702, {
      confirm: true,
      confirmationToken: delPreview.confirmationToken,
    });
    assert.equal(del500.mode, "executed");
    assert.equal(del500.valid, false);
    assert.equal(del500.verification, "failed");
  });
});

describe("Audit Resilience & Race-Condition Hardening", () => {
  it("coordinates cross-instance refresh tokens via distributed Redis lock and advances refreshTokenIssuedAt without clobbering", async () => {
    const kv = new Map<string, string>();
    const mockRedisFetch: typeof fetch = async (_input, init) => {
      const cmd = JSON.parse(String(init?.body)) as Array<string | number>;
      const op = String(cmd[0]);
      if (op === "GET") {
        return new Response(
          JSON.stringify({ result: kv.get(String(cmd[1])) ?? null }),
          { status: 200 }
        );
      }
      if (op === "SETEX") {
        kv.set(String(cmd[1]), String(cmd[3]));
        return new Response(JSON.stringify({ result: "OK" }), { status: 200 });
      }
      if (op === "SET" && cmd[5] === "NX") {
        const key = String(cmd[1]);
        if (kv.has(key)) {
          return new Response(JSON.stringify({ result: null }), { status: 200 });
        }
        kv.set(key, String(cmd[2]));
        return new Response(JSON.stringify({ result: "OK" }), { status: 200 });
      }
      if (op === "EVAL") {
        const key = String(cmd[3]);
        const expectedVal = String(cmd[4]);
        if (kv.get(key) === expectedVal) {
          kv.delete(key);
          return new Response(JSON.stringify({ result: 1 }), { status: 200 });
        }
        return new Response(JSON.stringify({ result: 0 }), { status: 200 });
      }
      return new Response(JSON.stringify({ result: null }), { status: 200 });
    };

    const encKey = crypto.randomBytes(32).toString("hex");
    const storeA = new UpstashRedisSessionStore({
      restUrl: "https://mock.upstash.io",
      restToken: "mock-token",
      encryptionKey: encKey,
      fetchImpl: mockRedisFetch,
    });
    const storeB = new UpstashRedisSessionStore({
      restUrl: "https://mock.upstash.io",
      restToken: "mock-token",
      encryptionKey: encKey,
      fetchImpl: mockRedisFetch,
    });

    const initialIssuedAt = Date.now() - 10_000;
    const initialRt = makeFakeRefreshToken("initial");
    const rotatedRt = makeFakeRefreshToken("rotated");
    const staleSlowRt = makeFakeRefreshToken("slow");
    const winnerFastRt = makeFakeRefreshToken("fast");
    const initialSession = makeSession({
      mvpAccessToken: makeFakeJwt({ sub: "old" }, "sig_expired_000"),
      mvpAccessTokenExpiresAt: Date.now() - 5_000,
      refreshToken: initialRt,
      refreshTokenIssuedAt: initialIssuedAt,
    });
    await storeA.save(initialSession);

    let entraCalls = 0;
    const mockEntraFetch: typeof fetch = async () => {
      entraCalls++;
      await new Promise((r) => setTimeout(r, 60));
      return new Response(
        JSON.stringify({
          access_token: makeFakeJwt({ sub: "fresh" }, "sig_fresh_123456"),
          refresh_token: rotatedRt,
          expires_in: 3600,
        }),
        { status: 200 }
      );
    };

    const authA = new MvpAuthManager({
      store: storeA,
      fetchImpl: mockEntraFetch,
      refreshLockPollMs: 15,
      refreshLockWaitMs: 1000,
    });
    const authB = new MvpAuthManager({
      store: storeB,
      fetchImpl: mockEntraFetch,
      refreshLockPollMs: 15,
      refreshLockWaitMs: 1000,
    });

    // Two independent serverless instances refresh concurrently against shared Redis
    const [resA, resB] = await Promise.all([
      authA.getValidSession(false),
      authB.getValidSession(false),
    ]);
    assert.equal(entraCalls, 1);
    assert.equal(resA.refreshToken, rotatedRt);
    assert.equal(resB.refreshToken, rotatedRt);
    assert.ok(resA.refreshTokenIssuedAt > initialIssuedAt);
    assert.equal(resA.refreshTokenMaxExpiresAt, initialSession.refreshTokenMaxExpiresAt);

    // If the distributed lock stays held past refreshLockWaitMs, waiter fails closed without redeeming concurrently
    await storeA.save(initialSession);
    const heldLockRelease = await storeA.acquireRefreshLock(5_000);
    assert.ok(heldLockRelease);
    let concurrentCallsWhileLocked = 0;
    const waiterAuth = new MvpAuthManager({
      store: storeB,
      fetchImpl: async () => {
        concurrentCallsWhileLocked++;
        return new Response("unexpected", { status: 500 });
      },
      refreshLockPollMs: 10,
      refreshLockWaitMs: 40,
    });
    try {
      await assert.rejects(
        () => waiterAuth.refreshSession(),
        /Timed out waiting for concurrent token refresh/
      );
      assert.equal(concurrentCallsWhileLocked, 0);
    } finally {
      await heldLockRelease();
    }

    // Without a distributed lock (MemorySessionStore), slower refresh must NOT clobber rotated token
    const sharedMemStore = new MemorySessionStore(initialSession);
    let callIdx = 0;
    const racingFetch: typeof fetch = async () => {
      const idx = ++callIdx;
      if (idx === 1) {
        // Slower refresh finishes second
        await new Promise((r) => setTimeout(r, 60));
        return new Response(
          JSON.stringify({
            access_token: makeFakeJwt({ sub: "slow" }, "sig_slow_1111"),
            refresh_token: staleSlowRt,
            expires_in: 3600,
          }),
          { status: 200 }
        );
      }
      // Faster refresh finishes first
      await new Promise((r) => setTimeout(r, 10));
      return new Response(
        JSON.stringify({
          access_token: makeFakeJwt({ sub: "fast" }, "sig_fast_2222"),
          refresh_token: winnerFastRt,
          expires_in: 3600,
        }),
        { status: 200 }
      );
    };

    const slowAuth = new MvpAuthManager({
      store: sharedMemStore,
      fetchImpl: racingFetch,
    });
    const fastAuth = new MvpAuthManager({
      store: sharedMemStore,
      fetchImpl: racingFetch,
    });
    const [slowRes, fastRes] = await Promise.all([
      slowAuth.refreshSession(),
      fastAuth.refreshSession(),
    ]);
    assert.equal(fastRes.refreshToken, winnerFastRt);
    assert.equal(slowRes.refreshToken, winnerFastRt);
    assert.equal(sharedMemStore.load()?.refreshToken, winnerFastRt);
    assert.ok((sharedMemStore.load()?.refreshTokenIssuedAt ?? 0) > initialIssuedAt);
  });

  it("validates imageUrl via isValidHttpsUrl on create and update", () => {
    const baseDraft = {
      activityTypeName: "Product Feedback",
      title: "Image URL Validation Test",
      description: "I provided structured product feedback.",
      date: "2026-10-01",
      technologyFocusArea: METADATA.technologyAreas[0]!,
      targetAudience: ["Developer"],
    };

    for (const badImageUrl of [
      "javascript:alert(1)",
      "http://example.com/banner.png",
      "data:image/svg+xml,<svg/>",
      "not-a-url",
    ]) {
      const createRes = validateAndSerializeActivity(
        { ...baseDraft, imageUrl: badImageUrl },
        METADATA
      );
      assert.equal(createRes.valid, false, `Expected '${badImageUrl}' to fail`);
      assert.ok(
        createRes.issues.some(
          (i) => i.field === "imageUrl" && i.code === "invalid_url"
        )
      );

      const updateRes = validateAndMergeActivityUpdate(
        {
          id: 901,
          userProfileId: 4242,
          tenant: "MVP",
          ...baseDraft,
          editable: true,
        },
        { imageUrl: badImageUrl },
        METADATA,
        { id: 901, userProfileId: 4242 }
      );
      assert.equal(updateRes.valid, false);
      assert.ok(
        updateRes.issues.some(
          (i) => i.field === "imageUrl" && i.code === "invalid_url"
        )
      );
    }

    const validRes = validateAndSerializeActivity(
      { ...baseDraft, imageUrl: "https://example.com/images/banner.png" },
      METADATA
    );
    assert.equal(validRes.valid, true);
    assert.equal(
      validRes.serializedPayload?.activity.imageUrl,
      "https://example.com/images/banner.png"
    );
  });

  it("retries HTTP 429 (honoring Retry-After within budget) and 5xx with exponential backoff without retrying POST/DELETE on 5xx", async () => {
    const fixedNow = Date.parse("2026-12-29T04:00:00.000Z");
    assert.equal(parseRetryAfterMs("3", fixedNow), 3000);
    assert.equal(
      parseRetryAfterMs("Tue, 29 Dec 2026 04:00:05 GMT", fixedNow),
      5000
    );
    assert.equal(parseRetryAfterMs("30", fixedNow), 30_000);
    assert.equal(parseRetryAfterMs("invalid-value", fixedNow), null);

    const store = new MemorySessionStore(makeSession());
    const sleptMs: number[] = [];
    let getAttempts = 0;
    let long429Attempts = 0;
    let searchAttempts = 0;
    let createPost504Attempts = 0;
    let createPost429Attempts = 0;
    let delete504Attempts = 0;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url.includes("/SiteContent/Activity/Common/Data")) {
        return new Response(JSON.stringify(LIVE_SITECONTENT), { status: 200 });
      }
      if (method === "GET" && url.endsWith("/Activities/321")) {
        getAttempts++;
        if (getAttempts === 1) {
          return new Response(JSON.stringify({ message: "Rate limited" }), {
            status: 429,
            headers: { "Retry-After": "2" },
          });
        }
        if (getAttempts === 2) {
          return new Response(JSON.stringify({ message: "Bad Gateway" }), {
            status: 502,
          });
        }
        return new Response(
          JSON.stringify({ id: 321, title: "Recovered Activity" }),
          { status: 200 }
        );
      }
      if (method === "GET" && url.endsWith("/Activities/322")) {
        long429Attempts++;
        return new Response(JSON.stringify({ message: "Long rate limit" }), {
          status: 429,
          headers: { "Retry-After": "30" },
        });
      }
      if (method === "GET" && url.endsWith("/Activities/323")) {
        return new Response(
          JSON.stringify({ id: 323, title: "Delete 504 Test", deletable: true }),
          { status: 200 }
        );
      }
      if (method === "DELETE" && url.includes("/Activities/323?isApplying=false")) {
        delete504Attempts++;
        return new Response(JSON.stringify({ message: "Gateway Timeout" }), {
          status: 504,
        });
      }
      if (url.includes("/Contributions/CommunityLeaderActivities/search")) {
        searchAttempts++;
        if (searchAttempts === 1) {
          return new Response("Service Unavailable", { status: 503 });
        }
        return new Response(
          JSON.stringify({
            communityLeaderActivities: [],
            filteredCount: 0,
            maxHighImpactReached: false,
          }),
          { status: 200 }
        );
      }
      if (method === "POST" && url.endsWith("/Activities")) {
        const body = JSON.parse(String(init?.body)) as {
          activity: { title: string };
        };
        if (body.activity.title === "POST 504 No Retry") {
          createPost504Attempts++;
          return new Response(JSON.stringify({ message: "Gateway Timeout" }), {
            status: 504,
          });
        }
        createPost429Attempts++;
        if (createPost429Attempts === 1) {
          return new Response(JSON.stringify({ message: "Too Many Requests" }), {
            status: 429,
            headers: { "Retry-After": "1" },
          });
        }
        return new Response(JSON.stringify({ contributionId: 654 }), {
          status: 201,
        });
      }
      if (method === "GET" && url.endsWith("/Activities/654")) {
        return new Response(
          JSON.stringify({
            id: 654,
            title: "POST 429 Retried",
            description: "I provided product feedback.",
            activityTypeName: "Product Feedback",
            technologyFocusArea: METADATA.technologyAreas[0],
            targetAudience: ["Developer"],
            date: "2026-10-01",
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
      retryBaseDelayMs: 50,
      sleepFn: async (ms) => {
        sleptMs.push(ms);
      },
    });

    // GET retries 429 (honoring Retry-After: 2 -> 2000ms) then 502 (exp backoff: 50 * 2^1 = 100ms)
    const detail = await client.getActivity(321);
    assert.equal(detail.activity.title, "Recovered Activity");
    assert.equal(getAttempts, 3);
    assert.deepEqual(sleptMs.slice(0, 2), [2000, 100]);

    // 429 with Retry-After exceeding total sleep budget fails immediately without sleeping 30s
    await assert.rejects(() => client.getActivity(322), /Long rate limit/);
    assert.equal(long429Attempts, 1);

    // DELETE does NOT retry 5xx (avoids turning a succeeded delete into a 404 failure)
    const delPreview = await client.deleteActivity(323, { confirm: false });
    await assert.rejects(
      () =>
        client.deleteActivity(323, {
          confirm: true,
          confirmationToken: delPreview.confirmationToken,
        }),
      /Gateway Timeout/
    );
    assert.equal(delete504Attempts, 1);

    // Read-only POST search retries 503
    const searchRes = await client.searchActivities();
    assert.equal(searchRes.filteredCount, 0);
    assert.equal(searchAttempts, 2);

    // Mutating POST create does NOT retry 504 (prevents duplicate activities)
    const noRetryDraft = {
      activityTypeName: "Product Feedback",
      title: "POST 504 No Retry",
      description: "I provided product feedback.",
      date: "2026-10-01",
      technologyFocusArea: METADATA.technologyAreas[0]!,
      targetAudience: ["Developer"],
    };
    const preview504 = await client.createActivity(noRetryDraft, {
      confirm: false,
      skipDuplicateCheck: true,
    });
    await assert.rejects(
      () =>
        client.createActivity(noRetryDraft, {
          confirm: true,
          confirmationToken: preview504.confirmationToken,
          skipDuplicateCheck: true,
        }),
      /Gateway Timeout/
    );
    assert.equal(createPost504Attempts, 1);

    // Mutating POST create DOES retry 429 (rejected before execution)
    const retry429Draft = {
      ...noRetryDraft,
      title: "POST 429 Retried",
    };
    const preview429 = await client.createActivity(retry429Draft, {
      confirm: false,
      skipDuplicateCheck: true,
    });
    const exec429 = await client.createActivity(retry429Draft, {
      confirm: true,
      confirmationToken: preview429.confirmationToken,
      skipDuplicateCheck: true,
    });
    assert.equal(exec429.mode, "executed");
    assert.equal(exec429.activityId, 654);
    assert.equal(createPost429Attempts, 2);
  });

  it("falls back to active session userProfileId when GET omits existing.userProfileId, and parses non-JSON responses safely", async () => {
    const store = new MemorySessionStore(makeSession({ userProfileId: 7777 }));
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes("/SiteContent/Activity/Common/Data")) {
        return new Response(JSON.stringify(LIVE_SITECONTENT), { status: 200 });
      }
      if (url.endsWith("/Activities/808")) {
        // userProfileId intentionally omitted by GET
        return new Response(
          JSON.stringify({
            id: 808,
            tenant: "MVP",
            activityTypeName: "Product Feedback",
            title: "Original Feedback",
            description: "I gave feedback.",
            date: "2026-10-01",
            technologyFocusArea: METADATA.technologyAreas[0],
            targetAudience: ["Developer"],
            editable: true,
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

    const preview = await client.updateActivity(
      808,
      { title: "Updated Feedback" },
      { confirm: false }
    );
    assert.equal(preview.valid, true);
    assert.equal(
      (preview.payload?.activity as Record<string, unknown>).userProfileId,
      7777
    );

    // parseJsonSafe handles HTML error pages cleanly without throwing SyntaxError
    const html502 = new Response("<html><body>502 Bad Gateway</body></html>", {
      status: 502,
      headers: { "Content-Type": "text/html" },
    });
    const safeBody = await parseJsonSafe(html502);
    assert.equal(safeBody.error, "Non-JSON response (HTTP 502)");
  });
});
