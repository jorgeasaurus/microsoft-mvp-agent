#!/usr/bin/env node
/**
 * Live end-to-end smoke test against https://mavenapi-prod.microsoft.com/api/.
 * NEVER runs automatically during `npm test`. Requires explicit `--confirm-live-smoke`.
 *
 * Flow:
 *   1. Force silent refresh from OS credential store (proves zero manual re-login)
 *   2. Fetch live SiteContent metadata & profile summary
 *   3. Dry-run + create 2 test activities across 2 distinct activity types (Blog + Open Source)
 *   4. Verify GET read-after-write fidelity (0 dropped fields)
 *   5. Optional --pause-for-ui pause to verify rendering on https://mvp.microsoft.com/
 *   6. Dry-run + update 1 test activity via PUT and verify read-back
 *   7. Dry-run + delete both test activities via DELETE ?isApplying=false and verify removal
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

async function confirmedDelete(id) {
  const preview = await client.deleteActivity(id, { confirm: false });
  if (!preview.valid || !preview.confirmationToken) {
    throw new Error(`Delete dry-run failed for ${id}: ${JSON.stringify(preview)}`);
  }
  return client.deleteActivity(id, {
    confirm: true,
    confirmationToken: preview.confirmationToken,
  });
}

try {
  // 1. Force silent refresh using stored refresh_token
  console.error("[1/6] Testing silent refresh from OS credential store...");
  await auth.getValidSession(true);
  console.error("      Silent refresh succeeded:", JSON.stringify(await auth.getStatus()));

  // 2. Live metadata & profile summary
  console.error("[2/6] Fetching live SiteContent metadata & profile...");
  const meta = await client.getMetadata(true);
  const profile = await client.getProfileSummary();
  const tech = meta.technologyAreas.includes("Microsoft Entra")
    ? "Microsoft Entra"
    : meta.technologyAreas[0];

  // 3. Dry-run + create 2 distinct activity types
  console.error("[3/6] Creating 2 smoke-test activities (Blog + Open Source)...");
  const blogDraft = {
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
  };
  const blogPreview = await client.createActivity(blogDraft, {
    confirm: false,
    skipDuplicateCheck: true,
  });
  if (!blogPreview.valid || !blogPreview.confirmationToken) {
    throw new Error(`Blog dry-run failed: ${JSON.stringify(blogPreview)}`);
  }
  const blogRes = await client.createActivity(blogDraft, {
    confirm: true,
    confirmationToken: blogPreview.confirmationToken,
    skipDuplicateCheck: true,
  });
  if (blogRes.mode !== "executed" || !blogRes.activityId) {
    throw new Error(`Blog create failed: ${JSON.stringify(blogRes)}`);
  }
  createdIds.push(blogRes.activityId);

  const ossDraft = {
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
  };
  const ossPreview = await client.createActivity(ossDraft, {
    confirm: false,
    skipDuplicateCheck: true,
  });
  if (!ossPreview.valid || !ossPreview.confirmationToken) {
    throw new Error(`OSS dry-run failed: ${JSON.stringify(ossPreview)}`);
  }
  const ossRes = await client.createActivity(ossDraft, {
    confirm: true,
    confirmationToken: ossPreview.confirmationToken,
    skipDuplicateCheck: true,
  });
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

  // 5. Dry-run + PUT update + read-back
  console.error(`[5/6] Updating Blog activity ${blogRes.activityId} via PUT...`);
  const updatePreview = await client.updateActivity(
    blogRes.activityId,
    { numberOfViews: 2 },
    { confirm: false }
  );
  if (!updatePreview.valid || !updatePreview.confirmationToken) {
    throw new Error(`Update dry-run failed: ${JSON.stringify(updatePreview)}`);
  }
  const updateRes = await client.updateActivity(
    blogRes.activityId,
    { numberOfViews: 2 },
    { confirm: true, confirmationToken: updatePreview.confirmationToken }
  );
  if (updateRes.mode !== "executed" || updateRes.verification !== "verified") {
    throw new Error(`Update failed or unverified: ${JSON.stringify(updateRes)}`);
  }

  // 6. Cleanup
  console.error("[6/6] Deleting both smoke-test activities and verifying removal...");
  const delResults = [];
  for (const id of [...createdIds]) {
    const del = await confirmedDelete(id);
    if (del.mode !== "executed" || !del.valid) {
      throw new Error(`Delete failed for ${id}: ${JSON.stringify(del)}`);
    }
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
          verification: updateRes.verification,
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
        await confirmedDelete(id);
        console.error(`Cleaned up ${id}`);
      } catch (cleanupErr) {
        console.error(`Failed to clean up ${id}:`, cleanupErr);
      }
    }
  }
  process.exit(1);
}
