#!/usr/bin/env node
import fs from "node:fs";
import { pathToFileURL } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { AuthRequiredError, MvpAuthManager } from "../core/auth.js";
import { MvpApiClient } from "../core/client.js";
import {
  createDefaultSessionStore,
  type SessionStore,
} from "../core/keychain.js";
import { redactObject, safeErrorMessage } from "../core/redact.js";
import { ActivityDraftSchema, ActivityPatchSchema } from "../core/validation.js";

function toToolResult(payload: unknown, isError = false) {
  return {
    isError,
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(redactObject(payload), null, 2),
      },
    ],
  };
}

function toErrorResult(err: unknown) {
  if (err instanceof AuthRequiredError) {
    return toToolResult(
      {
        error: err.code,
        message: safeErrorMessage(err),
        reauthCommand: "mvp auth login",
      },
      true
    );
  }
  return toToolResult(
    { error: "ERROR", message: safeErrorMessage(err) },
    true
  );
}

export function createMvpMcpServer(options?: {
  store?: SessionStore;
  fetchImpl?: typeof fetch;
  allowDelete?: boolean;
  confirmationSecret?: string | Buffer;
}): McpServer {
  const store = options?.store ?? createDefaultSessionStore();
  const auth = new MvpAuthManager({ store, fetchImpl: options?.fetchImpl });
  const client = new MvpApiClient({
    auth,
    fetchImpl: options?.fetchImpl,
    confirmationSecret: options?.confirmationSecret,
  });
  const allowDelete = options?.allowDelete ?? true;

  const server = new McpServer({
    name: "microsoft-mvp-agent",
    version: "0.1.0",
  });

  server.registerTool(
    "mvp_auth_status",
    {
      title: "MVP Auth Status",
      description:
        "Check Microsoft MVP credential session state without exposing tokens. Reports whether silent refresh is available or `mvp auth login` is needed (SPA refresh tokens expire after 24h).",
      inputSchema: {},
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async () => {
      try {
        return toToolResult(await auth.getStatus());
      } catch (err) {
        return toErrorResult(err);
      }
    }
  );

  server.registerTool(
    "mvp_get_metadata",
    {
      title: "Get Live MVP Metadata",
      description:
        "Fetch live non-event MVP activity types, supported roles, technology focus areas, target audiences, Microsoft events, per-type SPA validation rules, and schema drift warnings from SiteContent/Activity/Common/Data.",
      inputSchema: {
        activityTypeName: z
          .string()
          .optional()
          .describe("Optional filter for one activity type"),
        forceRefresh: z.boolean().optional().default(false),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ activityTypeName, forceRefresh }) => {
      try {
        const meta = await client.getMetadata(forceRefresh);
        if (activityTypeName) {
          return toToolResult({
            fetchedAt: meta.fetchedAt,
            activityType:
              meta.activityTypes.find((t) => t.name === activityTypeName) ??
              null,
            targetAudiences: meta.targetAudiences,
            microsoftEvents: meta.microsoftEvents,
            driftWarnings: meta.driftWarnings,
          });
        }
        return toToolResult(meta);
      } catch (err) {
        return toErrorResult(err);
      }
    }
  );

  server.registerTool(
    "mvp_get_profile",
    {
      title: "Get MVP Profile Summary",
      description:
        "Fetch the authenticated user's MVP UserStatus and profile summary.",
      inputSchema: {},
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async () => {
      try {
        return toToolResult(await client.getProfileSummary());
      } catch (err) {
        return toErrorResult(err);
      }
    }
  );

  server.registerTool(
    "mvp_search_activities",
    {
      title: "Search MVP Activities",
      description:
        "Search existing Microsoft MVP activities with optional text, date range, type, technology area, target audience, and High Impact filters.",
      inputSchema: {
        searchKey: z.string().optional(),
        type: z.array(z.string()).optional(),
        technologyFocusArea: z.array(z.string()).optional(),
        targetAudience: z.array(z.string()).optional(),
        startDate: z.string().optional(),
        endDate: z.string().optional(),
        isHighImpact: z.boolean().optional(),
        pageIndex: z.number().int().min(1).optional().default(1),
        pageSize: z.number().int().min(1).max(1000).optional().default(100),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) => {
      try {
        return toToolResult(await client.searchActivities(args));
      } catch (err) {
        return toErrorResult(err);
      }
    }
  );

  server.registerTool(
    "mvp_get_activity",
    {
      title: "Get MVP Activity Detail",
      description:
        "Fetch a single MVP activity by ID along with editable/deletable flags and any schema drift warnings.",
      inputSchema: {
        id: z.number().int().positive(),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ id }) => {
      try {
        return toToolResult(await client.getActivity(id));
      } catch (err) {
        return toErrorResult(err);
      }
    }
  );

  server.registerTool(
    "mvp_plan_activities",
    {
      title: "Plan & Validate Activity Batch (Dry Run)",
      description:
        "Validate one or more candidate MVP activities against live SiteContent taxonomies + SPA rules and check existing portal entries + intra-batch items for duplicates without mutating the portal.",
      inputSchema: {
        drafts: z.array(ActivityDraftSchema).min(1),
        skipDuplicateCheck: z.boolean().optional().default(false),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ drafts, skipDuplicateCheck }) => {
      try {
        const plan = await client.planBatch(drafts, { skipDuplicateCheck });
        return toToolResult(plan, plan.invalidCount > 0);
      } catch (err) {
        return toErrorResult(err);
      }
    }
  );

  server.registerTool(
    "mvp_create_activity",
    {
      title: "Create MVP Activity (Dry-Run Default)",
      description:
        "Validate, check duplicates, and preview (confirm=false -> returns confirmationToken) or submit (confirm=true with confirmationToken) a new MVP activity with read-after-write verification. High-confidence duplicates are blocked unless allowDuplicate=true.",
      inputSchema: {
        draft: ActivityDraftSchema,
        confirm: z
          .boolean()
          .optional()
          .default(false)
          .describe(
            "Must be true only after explicit user approval of the dry-run preview"
          ),
        confirmationToken: z
          .string()
          .optional()
          .describe(
            "Short-lived HMAC token returned by the prior confirm=false dry-run preview"
          ),
        allowDuplicate: z
          .boolean()
          .optional()
          .default(false)
          .describe(
            "Explicitly override high-confidence duplicate block after user review"
          ),
        skipDuplicateCheck: z.boolean().optional().default(false),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async ({
      draft,
      confirm,
      confirmationToken,
      allowDuplicate,
      skipDuplicateCheck,
    }) => {
      try {
        const result = await client.createActivity(draft, {
          confirm,
          confirmationToken,
          allowDuplicate,
          skipDuplicateCheck,
        });
        return toToolResult(result, !result.valid);
      } catch (err) {
        return toErrorResult(err);
      }
    }
  );

  server.registerTool(
    "mvp_update_activity",
    {
      title: "Update MVP Activity (Dry-Run Default)",
      description:
        "Enforce editable===true, preserve untouched server fields, compute a full field diff preview (confirm=false -> returns confirmationToken), or apply the PUT update (confirm=true with confirmationToken) with read-after-write verification.",
      inputSchema: {
        id: z.number().int().positive(),
        patch: ActivityPatchSchema,
        confirm: z.boolean().optional().default(false),
        confirmationToken: z
          .string()
          .optional()
          .describe(
            "Short-lived HMAC token returned by the prior confirm=false dry-run preview"
          ),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ id, patch, confirm, confirmationToken }) => {
      try {
        const result = await client.updateActivity(id, patch, {
          confirm,
          confirmationToken,
        });
        return toToolResult(result, !result.valid);
      } catch (err) {
        return toErrorResult(err);
      }
    }
  );

  if (allowDelete) {
    server.registerTool(
      "mvp_delete_activity",
      {
        title: "Delete MVP Activity (Dry-Run Default)",
        description:
          "Enforce deletable===true and preview (confirm=false -> returns confirmationToken) or permanently delete (confirm=true with confirmationToken) an MVP activity using ?isApplying=false with HTTP 404 post-delete verification.",
        inputSchema: {
          id: z.number().int().positive(),
          confirm: z.boolean().optional().default(false),
          confirmationToken: z
            .string()
            .optional()
            .describe(
              "Short-lived HMAC token returned by the prior confirm=false dry-run preview"
            ),
        },
        annotations: {
          readOnlyHint: false,
          destructiveHint: true,
          idempotentHint: false,
          openWorldHint: true,
        },
      },
      async ({ id, confirm, confirmationToken }) => {
        try {
          const result = await client.deleteActivity(id, {
            confirm,
            confirmationToken,
          });
          return toToolResult(result, !result.valid);
        } catch (err) {
          return toErrorResult(err);
        }
      }
    );
  }

  server.registerTool(
    "mvp_set_high_impact",
    {
      title: "Toggle High Impact Flag (Dry-Run Default)",
      description:
        "Preview (confirm=false -> returns confirmationToken) or toggle (confirm=true with confirmationToken) the isHighImpact flag after checking highImpactToggleable===true and High Impact quota, with read-back verification.",
      inputSchema: {
        id: z.number().int().positive(),
        isHighImpact: z.boolean(),
        confirm: z.boolean().optional().default(false),
        confirmationToken: z
          .string()
          .optional()
          .describe(
            "Short-lived HMAC token returned by the prior confirm=false dry-run preview"
          ),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ id, isHighImpact, confirm, confirmationToken }) => {
      try {
        const result = await client.setHighImpact(id, isHighImpact, {
          confirm,
          confirmationToken,
        });
        return toToolResult(result, !result.valid);
      } catch (err) {
        return toErrorResult(err);
      }
    }
  );

  return server;
}

function isDirectExecution(): boolean {
  if (!process.argv[1]) return false;
  try {
    const resolved = fs.realpathSync(process.argv[1]);
    return pathToFileURL(resolved).href === import.meta.url;
  } catch {
    return pathToFileURL(process.argv[1]).href === import.meta.url;
  }
}

if (isDirectExecution()) {
  const server = createMvpMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
