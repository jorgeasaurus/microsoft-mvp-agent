#!/usr/bin/env node
import fs from "node:fs";
import {
  AuthRequiredError,
  MvpAuthManager,
  buildPkceAuthRequest,
  captureAuthCodeManually,
  captureAuthCodeViaBrowserCdp,
} from "../core/auth.js";
import { MvpApiClient, MvpApiError } from "../core/client.js";
import { EXIT_CODES } from "../core/constants.js";
import { createDefaultSessionStore } from "../core/keychain.js";
import { redactObject, safeErrorMessage } from "../core/redact.js";
import { validateAndSerializeActivity } from "../core/validation.js";

function emitJson(payload: unknown, exitCode: number = EXIT_CODES.OK): never {
  process.stdout.write(JSON.stringify(redactObject(payload), null, 2) + "\n");
  process.exit(exitCode);
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx < 0 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function getAllFlagValues(args: string[], flag: string): string[] {
  const values: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === flag && i + 1 < args.length) {
      values.push(args[i + 1]!);
      i++;
    }
  }
  return values;
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function readJsonInput(args: string[]): unknown {
  const filePath = getFlagValue(args, "--file");
  const raw = filePath
    ? fs.readFileSync(filePath, "utf8")
    : fs.readFileSync(0, "utf8");
  return JSON.parse(raw);
}

function parsePositiveInt(raw: string | undefined, label: string): number {
  if (!raw || !/^[1-9]\d*$/.test(raw)) {
    emitJson(
      { error: "INVALID_ARGUMENT", message: `Expected positive integer for ${label}` },
      EXIT_CODES.VALIDATION_ERROR
    );
  }
  return Number(raw);
}

const USAGE = {
  name: "mvp",
  exitCodes: EXIT_CODES,
  commands: [
    "mvp auth status",
    "mvp auth login [--manual] [--push] [--remote <url>] [--api-key <key>]",
    "mvp auth push [--remote <url>] [--api-key <key>]",
    "mvp auth logout",
    "mvp profile",
    "mvp metadata [--type <ActivityTypeName>] [--refresh]",
    "mvp search [--query <text>] [--type <name>] [--tech <area>] [--audience <name>] [--from <iso>] [--to <iso>] [--high-impact] [--limit <n>] [--page <n>]",
    "mvp get <activityId>",
    "mvp validate [--file <draft.json> | stdin]",
    "mvp plan --file <drafts.json> [--skip-duplicate-check]",
    "mvp create [--file <draft.json> | stdin] [--confirm] [--skip-duplicate-check]",
    "mvp update <activityId> [--file <patch.json> | stdin] [--confirm]",
    "mvp delete <activityId> [--confirm]",
    "mvp high-impact list",
    "mvp high-impact set <activityId> <true|false> [--confirm]",
  ],
};

async function main(): Promise<void> {
  const [, , cmd, ...args] = process.argv;

  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    emitJson(USAGE, EXIT_CODES.OK);
  }

  const store = createDefaultSessionStore();
  const auth = new MvpAuthManager({ store });
  const client = new MvpApiClient({ auth });

  if (cmd === "auth") {
    const sub = args[0];

    const pushSessionToRemote = async (): Promise<unknown> => {
      const remoteBase = (
        getFlagValue(args, "--remote") ??
        process.env.MVP_REMOTE_URL ??
        ""
      ).replace(/\/$/, "");
      const apiKey =
        getFlagValue(args, "--api-key") ??
        process.env.MVP_REMOTE_API_KEY ??
        process.env.MCP_API_KEY ??
        "";

      if (!remoteBase || !remoteBase.startsWith("https://")) {
        emitJson(
          {
            error: "INVALID_REMOTE_URL",
            message:
              "Provide an https:// remote URL via --remote or MVP_REMOTE_URL.",
          },
          EXIT_CODES.VALIDATION_ERROR
        );
      }
      if (!apiKey) {
        emitJson(
          {
            error: "MISSING_API_KEY",
            message:
              "Provide your remote bearer key via MVP_REMOTE_API_KEY (recommended) or --api-key.",
          },
          EXIT_CODES.VALIDATION_ERROR
        );
      }

      const session = await auth.getValidSession(false);
      const res = await fetch(`${remoteBase}/api/auth/push`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify(session),
      });
      const body = (await res.json()) as Record<string, unknown>;
      if (!res.ok) {
        throw new Error(
          `Remote auth push failed (HTTP ${res.status}): ${String(body.message ?? body.error ?? "unknown")}`
        );
      }
      return body;
    };

    if (sub === "status") {
      const status = await auth.getStatus();
      emitJson(
        status,
        status.reauthRequired ? EXIT_CODES.AUTH_REQUIRED : EXIT_CODES.OK
      );
    }

    if (sub === "logout") {
      await auth.logout();
      emitJson({ loggedOut: true });
    }

    if (sub === "push") {
      const pushed = await pushSessionToRemote();
      emitJson(pushed);
    }

    if (sub === "login") {
      const manual = hasFlag(args, "--manual");
      const shouldPush = hasFlag(args, "--push");
      const pkce = buildPkceAuthRequest();
      let code: string;
      if (manual) {
        code = await captureAuthCodeManually(pkce);
      } else {
        try {
          process.stderr.write(
            "Opening local browser for Microsoft MVP sign-in (automatic redirect capture)...\n"
          );
          code = await captureAuthCodeViaBrowserCdp(pkce);
        } catch (cdpErr) {
          process.stderr.write(
            `Automatic browser capture unavailable (${safeErrorMessage(cdpErr)}). Falling back to manual URL paste...\n`
          );
          code = await captureAuthCodeManually(pkce);
        }
      }
      await auth.exchangeAuthorizationCode(code, pkce);
      const remotePush = shouldPush ? await pushSessionToRemote() : undefined;
      emitJson({
        loggedIn: true,
        status: await auth.getStatus(),
        ...(remotePush ? { remotePush } : {}),
      });
    }

    emitJson(
      {
        error: "USAGE",
        subcommands: [
          "status",
          "login [--manual] [--push]",
          "push [--remote <url>]",
          "logout",
        ],
      },
      EXIT_CODES.VALIDATION_ERROR
    );
  }

  if (cmd === "metadata") {
    const filterType = getFlagValue(args, "--type");
    const forceRefresh = hasFlag(args, "--refresh");
    const meta = await client.getMetadata(forceRefresh);
    if (filterType) {
      const found = meta.activityTypes.find((t) => t.name === filterType);
      if (!found) {
        emitJson(
          {
            error: "UNKNOWN_ACTIVITY_TYPE",
            requested: filterType,
            validTypes: meta.activityTypes.map((t) => t.name),
          },
          EXIT_CODES.VALIDATION_ERROR
        );
      }
      emitJson({
        fetchedAt: meta.fetchedAt,
        activityType: found,
        targetAudiences: meta.targetAudiences,
        microsoftEvents: meta.microsoftEvents,
        driftWarnings: meta.driftWarnings,
      });
    }
    emitJson(meta);
  }

  if (cmd === "profile") {
    const profile = await client.getProfileSummary();
    emitJson(profile);
  }

  if (cmd === "search") {
    const limitRaw = getFlagValue(args, "--limit");
    const pageRaw = getFlagValue(args, "--page");
    const result = await client.searchActivities({
      searchKey: getFlagValue(args, "--query"),
      type: getAllFlagValues(args, "--type"),
      technologyFocusArea: getAllFlagValues(args, "--tech"),
      targetAudience: getAllFlagValues(args, "--audience"),
      startDate: getFlagValue(args, "--from"),
      endDate: getFlagValue(args, "--to"),
      isHighImpact: hasFlag(args, "--high-impact") ? true : undefined,
      pageSize: limitRaw ? Number(limitRaw) : 100,
      pageIndex: pageRaw ? Number(pageRaw) : 1,
    });
    emitJson(result);
  }

  if (cmd === "get") {
    const id = parsePositiveInt(args[0], "activityId");
    const detail = await client.getActivity(id);
    emitJson(detail);
  }

  if (cmd === "validate") {
    const draft = readJsonInput(args);
    const meta = await client.getMetadata();
    const res = validateAndSerializeActivity(draft, meta);
    emitJson(res, res.valid ? EXIT_CODES.OK : EXIT_CODES.VALIDATION_ERROR);
  }

  if (cmd === "plan") {
    const raw = readJsonInput(args);
    const drafts = Array.isArray(raw) ? raw : [raw];
    const plan = await client.planBatch(drafts, {
      skipDuplicateCheck: hasFlag(args, "--skip-duplicate-check"),
    });
    emitJson(
      plan,
      plan.invalidCount > 0 ? EXIT_CODES.VALIDATION_ERROR : EXIT_CODES.OK
    );
  }

  if (cmd === "create") {
    const draft = readJsonInput(args);
    const result = await client.createActivity(draft, {
      confirm: hasFlag(args, "--confirm"),
      skipDuplicateCheck: hasFlag(args, "--skip-duplicate-check"),
    });
    emitJson(
      result,
      result.valid ? EXIT_CODES.OK : EXIT_CODES.VALIDATION_ERROR
    );
  }

  if (cmd === "update") {
    const id = parsePositiveInt(args[0], "activityId");
    const patch = readJsonInput(args.slice(1)) as Record<string, unknown>;
    const result = await client.updateActivity(id, patch, {
      confirm: hasFlag(args, "--confirm"),
    });
    emitJson(
      result,
      result.valid ? EXIT_CODES.OK : EXIT_CODES.VALIDATION_ERROR
    );
  }

  if (cmd === "delete") {
    const id = parsePositiveInt(args[0], "activityId");
    const result = await client.deleteActivity(id, {
      confirm: hasFlag(args, "--confirm"),
    });
    emitJson(
      result,
      result.valid ? EXIT_CODES.OK : EXIT_CODES.VALIDATION_ERROR
    );
  }

  if (cmd === "high-impact") {
    const sub = args[0];
    if (sub === "list") {
      const items = await client.listHighImpact();
      emitJson({ count: items.length, contributions: items });
    }
    if (sub === "set") {
      const id = parsePositiveInt(args[1], "activityId");
      const valRaw = args[2];
      if (valRaw !== "true" && valRaw !== "false") {
        emitJson(
          { error: "INVALID_ARGUMENT", message: "Expected true or false" },
          EXIT_CODES.VALIDATION_ERROR
        );
      }
      const result = await client.setHighImpact(id, valRaw === "true", {
        confirm: hasFlag(args, "--confirm"),
      });
      emitJson(
        result,
        result.valid ? EXIT_CODES.OK : EXIT_CODES.VALIDATION_ERROR
      );
    }
    emitJson(
      { error: "USAGE", subcommands: ["list", "set <id> <true|false> [--confirm]"] },
      EXIT_CODES.VALIDATION_ERROR
    );
  }

  emitJson(
    { error: "UNKNOWN_COMMAND", command: cmd, usage: USAGE.commands },
    EXIT_CODES.VALIDATION_ERROR
  );
}

main().catch((err) => {
  if (err instanceof AuthRequiredError) {
    emitJson(
      {
        error: err.code,
        message: safeErrorMessage(err),
        reauthCommand: "mvp auth login",
      },
      EXIT_CODES.AUTH_REQUIRED
    );
  }
  if (err instanceof MvpApiError) {
    emitJson(
      {
        error: "MVP_API_ERROR",
        status: err.status,
        endpoint: err.endpoint,
        message: safeErrorMessage(err),
      },
      EXIT_CODES.API_OR_RUNTIME_ERROR
    );
  }
  emitJson(
    { error: "RUNTIME_ERROR", message: safeErrorMessage(err) },
    EXIT_CODES.API_OR_RUNTIME_ERROR
  );
});
