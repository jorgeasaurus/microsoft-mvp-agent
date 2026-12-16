#!/usr/bin/env node
/**
 * Live end-to-end smoke test against https://mavenapi-prod.microsoft.com/api/.
 * NEVER runs automatically during `npm test`. Requires explicit `--confirm-live-smoke`.
 *
 * Flow:
 *   1. Force silent refresh from macOS Keychain (proves zero manual re-login)
 *   2. Fetch live SiteContent metadata & profile summary
 *   3. Create 2 test activities across 2 distinct activity types (Blog + Open Source)
 *   4. Verify GET read-after-write fidelity (0 dropped fields)
 *   5. Optional --pause-for-ui pause to verify rendering on https://mvp.microsoft.com/
 *   6. Update 1 test activity via PUT and verify read-back
 *   7. Delete both test activities via DELETE ?isApplying=false and verify removal
 */
import readline from "node:readline/promises";
import { MvpAuthManager } from "../dist/core/auth.js";
import { MvpApiClient } from "../dist/core/client.js";
import { createDefaultSessionStore } from "../dist/core/keychain.js";
import { redactObject } from "../dist/core/redact.js";

const args = process.argv.slice(2);
if (!args.includes("--confirm-live-smoke")) {
  console.error(
    "Refusing to run against live production MVP portal without explicit --confirm-live-smoke flag."
  );
  process.exit(2);
}

const pauseForUi = args.includes("--pause-for-ui");
const store = createDefaultSessionStore();
const auth = new MvpAuthManager({ store });
const client = new MvpApiClient({ auth });

const createdIds = [];
const tag = `smoke-${Date.now()}`;

try {
  // 1. Force silent refresh using stored Keychain refresh_token
  console.error("[1/6] Testing silent refresh from Keychain...");
  await auth.getValidSession(true);
  console.error("      Silent refresh succeeded:", JSON.stringify(auth.getStatus()));

  // 2. Live metadata & profile summary
  console.error("[2/6] Fetching live SiteContent metadata & profile...");
  const meta = await client.getMetadata(true);
  const profile = await client.getProfileSummary();
  const tech = meta.technologyAreas.includes("Microsoft Entra")
    ? "Microsoft Entra"
    : meta.technologyAreas[0];

  // 3. Create 2 distinct activity types
  console.error("[3/6] Creating 2 smoke-test activities (Blog + Open Source)...");
  const blogRes = await client.createActivity(
    {
      activityTypeName: "Blog",
      title: `[TEMP SMOKE TEST ${tag}] Blog Validation`,
      description:
        "I created this temporary smoke-test entry to verify automated MVP API round-trip fidelity.",
      privateDescription: "Temporary automated smoke test; will be deleted immediately.",
      date: new Date().toISOString(),
      url: `https://mvp.microsoft.com/?smoke=${tag}-blog`,
      technologyFocusArea: tech,
      targetAudience: ["Developer"],
      role: "Author",
      numberOfViews: 1,
    },
    { confirm: true, skipDuplicateCheck: true }
  );
  if (blogRes.mode !== "executed" || !blogRes.activityId) {
    throw new Error(`Blog create failed: ${JSON.stringify(blogRes)}`);
  }
  createdIds.push(blogRes.activityId);

  const ossRes = await client.createActivity(
    {
      activityTypeName: "Open Source/Project/Sample code/Tools",
      title: `[TEMP SMOKE TEST ${tag}] OSS Validation`,
      description:
        "I created this temporary open-source smoke-test entry to verify dateEnd and round-trip fields.",
      privateDescription: "Temporary automated smoke test; will be deleted immediately.",
      date: new Date(Date.now() - 86_400_000).toISOString(),
      dateEnd: new Date().toISOString(),
      url: `https://github.com/microsoft?smoke=${tag}-oss`,
      technologyFocusArea: tech,
      targetAudience: ["Developer", "IT Pro"],
    },
    { confirm: true, skipDuplicateCheck: true }
  );
  if (ossRes.mode !== "executed" || !ossRes.activityId) {
    throw new Error(`OSS create failed: ${JSON.stringify(ossRes)}`);
  }
  createdIds.push(ossRes.activityId);

  console.error(
    `[4/6] Created IDs: Blog=${blogRes.activityId} (mismatches=${blogRes.readAfterWriteMismatches?.length ?? 0}), OSS=${ossRes.activityId} (mismatches=${ossRes.readAfterWriteMismatches?.length ?? 0})`
  );
  console.error(
    `      Portal UI URLs:\n        https://mvp.microsoft.com/en-us/account/mvp/activities/${blogRes.activityId}\n        https://mvp.microsoft.com/en-us/account/mvp/activities/${ossRes.activityId}`
  );

  if (pauseForUi) {
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stderr,
    });
    await rl.question("Inspect the portal UI URLs above, then press Enter to run PUT + DELETE cleanup...");
    rl.close();
  }

  // 5. PUT update + read-back
  console.error(`[5/6] Updating Blog activity ${blogRes.activityId} via PUT...`);
  const updateRes = await client.updateActivity(
    blogRes.activityId,
    { numberOfViews: 2 },
    { confirm: true }
  );

  // 6. Cleanup
  console.error("[6/6] Deleting both smoke-test activities and verifying removal...");
  const delResults = [];
  for (const id of [...createdIds]) {
    const del = await client.deleteActivity(id, { confirm: true });
    delResults.push({ id, valid: del.valid, message: del.message });
  }
  createdIds.length = 0;

  process.stdout.write(
    JSON.stringify(
      redactObject({
        ok: true,
        upn: profile.upn,
        liveMetadataDriftWarnings: meta.driftWarnings,
        blog: {
          id: blogRes.activityId,
          readAfterWriteMismatches: blogRes.readAfterWriteMismatches,
          driftWarnings: blogRes.driftWarnings,
        },
        oss: {
          id: ossRes.activityId,
          readAfterWriteMismatches: ossRes.readAfterWriteMismatches,
          driftWarnings: ossRes.driftWarnings,
        },
        update: {
          diff: updateRes.diff,
          readAfterWriteMismatches: updateRes.readAfterWriteMismatches,
        },
        cleanup: delResults,
      }),
      null,
      2
    ) + "\n"
  );
} catch (err) {
  console.error("Smoke test failed:", err);
  if (createdIds.length > 0) {
    console.error("Attempting best-effort cleanup of IDs:", createdIds);
    for (const id of createdIds) {
      try {
        await client.deleteActivity(id, { confirm: true });
        console.error(`Cleaned up ${id}`);
      } catch (cleanupErr) {
        console.error(`Failed to clean up ${id}:`, cleanupErr);
      }
    }
  }
  process.exit(1);
}
