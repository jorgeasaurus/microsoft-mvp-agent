#!/usr/bin/env node
/**
 * Build-time single-source-of-truth generator.
 * Derives public/site-data.json, public/llms.txt, and public/SKILL.md directly
 * from compiled dist/ contracts and skills/microsoft-mvp/SKILL.md so docs and
 * interactive examples can never drift from src/.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { EXIT_CODES, MVP_ACTIVITY_TYPE_RULES } from "../dist/core/constants.js";
import { MemorySessionStore } from "../dist/core/keychain.js";
import { normalizeSiteContent } from "../dist/core/metadata.js";
import { createMvpMcpServer } from "../dist/mcp/server.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PUBLIC_DIR = path.join(ROOT, "public");
fs.mkdirSync(PUBLIC_DIR, { recursive: true });

// Ensure executable bit on POSIX platforms without breaking Windows builds
if (process.platform !== "win32") {
  for (const rel of ["dist/cli/index.js", "dist/mcp/server.js"]) {
    const p = path.join(ROOT, rel);
    if (fs.existsSync(p)) fs.chmodSync(p, 0o755);
  }
}

// 1. Copy canonical SKILL.md and linked references/activity-rules.md
const skillSrcPath = path.join(ROOT, "skills/microsoft-mvp/SKILL.md");
const skillContent = fs.readFileSync(skillSrcPath, "utf8");
fs.writeFileSync(path.join(PUBLIC_DIR, "SKILL.md"), skillContent);

const activityRulesSrcPath = path.join(
  ROOT,
  "skills/microsoft-mvp/references/activity-rules.md"
);
const publicReferencesDir = path.join(PUBLIC_DIR, "references");
fs.mkdirSync(publicReferencesDir, { recursive: true });
fs.writeFileSync(
  path.join(publicReferencesDir, "activity-rules.md"),
  fs.readFileSync(activityRulesSrcPath, "utf8")
);

// 2. Extract exact MCP tools & annotations from compiled createMvpMcpServer()
async function extractMcpTools() {
  const server = createMvpMcpServer({
    store: new MemorySessionStore(),
    allowDelete: true,
  });
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });
  await server.connect(transport);
  try {
    const res = await transport.handleRequest(
      new Request("http://localhost/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/list",
          params: {},
        }),
      })
    );
    const body = await res.json();
    return body.result.tools.map((t) => ({
      name: t.name,
      title: t.title ?? t.name,
      description: t.description ?? "",
      readOnlyHint: Boolean(t.annotations?.readOnlyHint),
      destructiveHint: Boolean(t.annotations?.destructiveHint),
      idempotentHint: Boolean(t.annotations?.idempotentHint),
      disabledOnVercelByDefault: t.name === "mvp_delete_activity",
    }));
  } finally {
    await transport.close().catch(() => {});
    await server.close().catch(() => {});
  }
}

const mcpTools = await extractMcpTools();

// 3. Normalize live SiteContent fixture with SPA activity rules
const rawSiteContent = JSON.parse(
  fs.readFileSync(path.join(ROOT, "test/fixtures/sitecontent.json"), "utf8")
);
const meta = normalizeSiteContent(rawSiteContent, "bundled://sitecontent");

const siteData = {
  schemaVersion: "1.0.0",
  source: "bundled",
  snapshotSource: "test/fixtures/sitecontent.json",
  exitCodes: EXIT_CODES,
  mcpTools,
  activityTypes: meta.activityTypes.map((t) => ({
    name: t.name,
    locKey: t.locKey,
    supportedRoles: t.supportedRoles,
    rules: MVP_ACTIVITY_TYPE_RULES[t.name] ?? t.rules,
  })),
  eventOnlyActivityTypes: meta.eventOnlyActivityTypes,
  technologyAreas: meta.technologyAreas,
  targetAudiences: meta.targetAudiences,
  microsoftEvents: meta.microsoftEvents,
  driftWarnings: meta.driftWarnings,
};

fs.writeFileSync(
  path.join(PUBLIC_DIR, "site-data.json"),
  JSON.stringify(siteData, null, 2) + "\n"
);

// 4. Generate public/llms.txt directly from extracted contracts
const readOnlyTools = mcpTools.filter((t) => t.readOnlyHint);
const mutatingTools = mcpTools.filter((t) => !t.readOnlyHint);

const llmsTxt = `# microsoft-mvp-agent

> Type-safe CLI (\`mvp\`), stdio & Streamable HTTP MCP server (\`mvp-mcp\` / \`/mcp\`), and Agent Skill (\`SKILL.md\`) for the Microsoft MVP portal (\`https://mvp.microsoft.com/\` / \`https://mavenapi-prod.microsoft.com/api/\`).

## Source & Endpoints

- Source repository: \`https://github.com/jorgeasaurus/microsoft-mvp-agent\`
- \`GET /\` — Quick-start landing page for humans and agents (macOS, Windows, Linux, Remote MCP).
- \`GET /docs\` — Technical reference, architecture, working examples, MCP tool manifest, and interactive 13-type SPA validator playground.
- \`GET /llms.txt\` — Machine-readable agent index (this file, generated from \`src/\`).
- \`GET /SKILL.md\` — Canonical agent workflow, editorial defaults, and confirmation gates.
- \`GET /site-data.json\` — Bundled live SiteContent taxonomy snapshot + MCP tool manifest.
- \`GET /api/metadata\` — Public cached live proxy for \`GET /api/SiteContent/Activity/Common/Data?tenant=MVP\`.
- \`POST /mcp\` (rewrite to \`/api/mcp\`) — Stateless Streamable HTTP MCP server. Requires \`Authorization: Bearer <MCP_API_KEY>\`.
- \`POST /api/auth/push\` — Stores locally authenticated sessions encrypted with AES-256-GCM in Upstash Redis (<=24h TTL). Requires \`Authorization: Bearer <MCP_API_KEY>\`.
- \`GET /login\` & \`POST /api/auth/login\` — Protected browser fallback login when away from your computer.

## MCP Tools (${mcpTools.length} total — generated from src/mcp/server.ts)

### Read-Only (\`readOnlyHint: true\`)
${readOnlyTools.map((t) => `- \`${t.name}\` — ${t.description}`).join("\n")}

### Mutating (all default to \`confirm: false\` dry-run preview)
${mutatingTools
  .map(
    (t) =>
      `- \`${t.name}\`${t.destructiveHint ? " (`destructiveHint: true`" + (t.disabledOnVercelByDefault ? ", disabled remotely unless `ALLOW_REMOTE_DELETE=true`" : "") + ")" : ""} — ${t.description}`
  )
  .join("\n")}

## Supported Non-Event MVP Activity Types (${siteData.activityTypes.length})

${siteData.activityTypes
  .map((t) => {
    const r = t.rules;
    const metrics = r?.requiredMetrics?.length ? r.requiredMetrics.join(", ") : "none";
    const roles = t.supportedRoles.length ? t.supportedRoles.join("/") : "none";
    return `- \`${t.name}\` | dateEnd: ${r?.dateEndMode ?? "unknown"} | url: ${r?.urlRequired ? "required (https://)" : "optional"} | roles: ${roles} | requiredMetrics: ${metrics}`;
  })
  .join("\n")}

## CLI Exit-Code Contract (\`mvp\`)

- \`${EXIT_CODES.OK}\` — OK
- \`${EXIT_CODES.VALIDATION_ERROR}\` — Validation or input error (inspect \`issues[]\`)
- \`${EXIT_CODES.AUTH_REQUIRED}\` — Auth missing or 24h Entra SPA refresh expired (\`AADSTS700084\`); human must run \`mvp auth login\` (or \`mvp auth login --push\`)
- \`${EXIT_CODES.API_OR_RUNTIME_ERROR}\` — Portal API or runtime error (redacted)

## Mandatory Agent Workflow

1. Check \`mvp_auth_status\` / \`mvp auth status\`. Never ask the user to paste raw access/refresh tokens into chat.
2. Load live taxonomies via \`mvp_get_metadata\` / \`mvp metadata\`. Never guess activity types, roles, technology areas, or target audiences.
3. Deduplicate candidate contributions against \`mvp_search_activities\` / \`mvp search\`.
4. Follow editorial defaults in \`/SKILL.md\` (first-person \`description\`, omit tenant-testing remarks unless requested, record user-reported reach periods in \`privateDescription\`).
5. Run \`mvp_plan_activities\` / \`mvp plan\` and HARD STOP to present the dry-run summary/diff for explicit human approval before passing \`confirm: true\` / \`--confirm\`.
6. Verify \`readAfterWriteMismatches: []\` and zero unexpected \`driftWarnings\` after confirmed writes.
`;

fs.writeFileSync(path.join(PUBLIC_DIR, "llms.txt"), llmsTxt);
console.log(
  `Synced public/site-data.json (${mcpTools.length} tools, ${siteData.activityTypes.length} activity types), public/llms.txt, and public/SKILL.md`
);
