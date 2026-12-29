#!/usr/bin/env node
import fs from "node:fs";
import {
  AuthRequiredError,
  MvpAuthManager,
  buildPkceAuthRequest,
  captureAuthCodeManually,
  captureAuthCodeViaBrowserCdp,
  parseJsonSafe,
} from "../core/auth.js";
import { MvpApiClient, MvpApiError } from "../core/client.js";
import { EXIT_CODES } from "../core/constants.js";
import { createDefaultSessionStore } from "../core/keychain.js";
import { redactObject, safeErrorMessage } from "../core/redact.js";
import { validateAndSerializeActivity } from "../core/validation.js";

class CliExit extends Error {
  readonly code: number;
  constructor(code: number) {
    super(`CLI_EXIT_${code}`);
    this.code = code;
  }
}

async function emitJson(
  payload: unknown,
  exitCode: number = EXIT_CODES.OK
): Promise<never> {
  const text = JSON.stringify(redactObject(payload), null, 2) + "\n";
  await new Promise<void>((resolve, reject) => {
    process.stdout.write(text, "utf8", (err) => {
      if (err) reject(err);
      else resolve();
    });
  });
  throw new CliExit(exitCode);
}

interface FlagSpec {
  valueFlags?: string[];
  boolFlags?: string[];
}

async function validateFlags(args: string[], spec: FlagSpec): Promise<void> {
  const valueFlags = new Set(spec.valueFlags ?? []);
  const boolFlags = new Set(spec.boolFlags ?? []);

  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (!token.startsWith("--")) continue;

    const eqIdx = token.indexOf("=");
    const flagName = eqIdx >= 0 ? token.slice(0, eqIdx) : token;
    const inlineVal = eqIdx >= 0 ? token.slice(eqIdx + 1) : undefined;

    if (valueFlags.has(flagName)) {
      if (inlineVal === undefined) {
        if (i + 1 >= args.length || args[i + 1]!.startsWith("--")) {
          await emitJson(
            {
              error: "INVALID_ARGUMENT",
              message: `Flag ${flagName} requires a value.`,
            },
            EXIT_CODES.VALIDATION_ERROR
          );
        }
        i++;
      }
      continue;
    }

    if (boolFlags.has(flagName)) {
      if (inlineVal !== undefined) {
        if (inlineVal !== "true" && inlineVal !== "false") {
          await emitJson(
            {
              error: "INVALID_ARGUMENT",
              message: `Boolean flag ${flagName} expects 'true' or 'false' (got '${inlineVal}').`,
            },
            EXIT_CODES.VALIDATION_ERROR
          );
        }
      } else if (
        i + 1 < args.length &&
        (args[i + 1] === "true" || args[i + 1] === "false")
      ) {
        i++;
      }
      continue;
    }

    await emitJson(
      {
        error: "UNKNOWN_FLAG",
        flag: flagName,
        message: `Unknown flag '${flagName}'.`,
      },
      EXIT_CODES.VALIDATION_ERROR
    );
  }
}

function getFlagValue(args: string[], flag: string): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (token === flag && i + 1 < args.length) {
      return args[i + 1];
    }
    if (token.startsWith(`${flag}=`)) {
      return token.slice(flag.length + 1);
    }
  }
  return undefined;
}

function getAllFlagValues(args: string[], flag: string): string[] {
  const values: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (token === flag && i + 1 < args.length) {
      values.push(args[i + 1]!);
      i++;
    } else if (token.startsWith(`${flag}=`)) {
      values.push(token.slice(flag.length + 1));
    }
  }
  return values;
}

function hasBoolFlag(args: string[], flag: string): boolean {
  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (token === flag) {
      const next = args[i + 1];
      if (next === "false") return false;
      return true;
    }
    if (token === `${flag}=true`) return true;
    if (token === `${flag}=false`) return false;
  }
  return false;
}

function readJsonInput(args: string[]): unknown {
  const filePath = getFlagValue(args, "--file");
  const raw = filePath
    ? fs.readFileSync(filePath, "utf8")
    : fs.readFileSync(0, "utf8");
  return JSON.parse(raw);
}

async function parsePositiveInt(
  raw: string | undefined,
  label: string
): Promise<number> {
  if (!raw || !/^[1-9]\d*$/.test(raw)) {
    await emitJson(
      {
        error: "INVALID_ARGUMENT",
        message: `Expected positive integer for ${label}`,
      },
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
    "mvp auth login [--manual] [--push] [--remote <url>]",
    "mvp auth push [--remote <url>]",
    "mvp auth logout [--remote <url>]",
    "mvp profile",
    "mvp metadata [--type <ActivityTypeName>] [--refresh]",
    "mvp search [--query <text>] [--type <name>] [--tech <area>] [--audience <name>] [--from <iso>] [--to <iso>] [--high-impact] [--limit <n>] [--page <n>]",
    "mvp get <activityId>",
    "mvp validate [--file <draft.json> | stdin]",
    "mvp plan --file <drafts.json> [--skip-duplicate-check]",
    "mvp create [--file <draft.json> | stdin] [--confirm --confirm-token <token>] [--allow-duplicate] [--skip-duplicate-check]",
    "mvp update <activityId> [--file <patch.json> | stdin] [--confirm --confirm-token <token>]",
    "mvp delete <activityId> [--confirm --confirm-token <token>]",
    "mvp high-impact list",
    "mvp high-impact set <activityId> <true|false> [--confirm --confirm-token <token>]",
  ],
};

async function main(): Promise<void> {
  const [, , cmd, ...args] = process.argv;

  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    await emitJson(USAGE, EXIT_CODES.OK);
  }

  const store = createDefaultSessionStore();
  const auth = new MvpAuthManager({ store });
  const client = new MvpApiClient({ auth });

  if (cmd === "auth") {
    const sub = args[0];
    const subArgs = args.slice(1);

    const resolveRemoteCreds = async (): Promise<{
      remoteBase: string;
      apiKey: string;
    }> => {
      const remoteBase = (
        getFlagValue(subArgs, "--remote") ??
        process.env.MVP_REMOTE_URL ??
        ""
      ).replace(/\/$/, "");
      const cliApiKey = getFlagValue(subArgs, "--api-key");
      if (cliApiKey) {
        process.stderr.write(
          "Warning: passing --api-key on the command line exposes it in process listings. Prefer MVP_REMOTE_API_KEY env var.\n"
        );
      }
      const apiKey =
        cliApiKey ??
        process.env.MVP_REMOTE_API_KEY ??
        process.env.MCP_API_KEY ??
        "";

      if (!remoteBase || !remoteBase.startsWith("https://")) {
        await emitJson(
          {
            error: "INVALID_REMOTE_URL",
            message:
              "Provide an https:// remote URL via --remote or MVP_REMOTE_URL.",
          },
          EXIT_CODES.VALIDATION_ERROR
        );
      }
      if (!apiKey) {
        await emitJson(
          {
            error: "MISSING_API_KEY",
            message:
              "Provide your remote bearer key via MVP_REMOTE_API_KEY (recommended) or --api-key.",
          },
          EXIT_CODES.VALIDATION_ERROR
        );
      }
      return { remoteBase, apiKey };
    };

    const pushSessionToRemote = async (): Promise<unknown> => {
      const { remoteBase, apiKey } = await resolveRemoteCreds();
      const session = await auth.getValidSession(false);
      const res = await fetch(`${remoteBase}/api/auth/push`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify(session),
        redirect: "error",
        signal: AbortSignal.timeout(15_000),
      });
      const body = await parseJsonSafe(res);
      if (!res.ok) {
        throw new Error(
          `Remote auth push failed (HTTP ${res.status}): ${String(body.message ?? body.error ?? "unknown")}`
        );
      }
      if (
        typeof body.error === "string" &&
        body.error.startsWith("Non-JSON response")
      ) {
        throw new Error(
          `Remote auth push failed (HTTP ${res.status}): ${body.error}`
        );
      }
      return body;
    };

    const clearRemoteSession = async (): Promise<unknown> => {
      const { remoteBase, apiKey } = await resolveRemoteCreds();
      const res = await fetch(`${remoteBase}/api/auth/push`, {
        method: "DELETE",
        headers: {
          Authorization: `Bearer ${apiKey}`,
        },
        redirect: "error",
        signal: AbortSignal.timeout(15_000),
      });
      const body = await parseJsonSafe(res);
      if (!res.ok) {
        throw new Error(
          `Remote auth logout failed (HTTP ${res.status}): ${String(body.message ?? body.error ?? "unknown")}`
        );
      }
      if (
        typeof body.error === "string" &&
        body.error.startsWith("Non-JSON response")
      ) {
        throw new Error(
          `Remote auth logout failed (HTTP ${res.status}): ${body.error}`
        );
      }
      return body;
    };

    if (sub === "status") {
      await validateFlags(subArgs, {});
      const status = await auth.getStatus();
      await emitJson(
        status,
        status.reauthRequired ? EXIT_CODES.AUTH_REQUIRED : EXIT_CODES.OK
      );
    }

    if (sub === "logout") {
      await validateFlags(subArgs, {
        valueFlags: ["--remote", "--api-key"],
      });
      await auth.logout();
      const clearRemote = Boolean(getFlagValue(subArgs, "--remote"));
      const remoteLogout = clearRemote ? await clearRemoteSession() : undefined;
      await emitJson({
        loggedOut: true,
        ...(remoteLogout ? { remoteLogout } : {}),
      });
    }

    if (sub === "push") {
      await validateFlags(subArgs, {
        valueFlags: ["--remote", "--api-key"],
      });
      const pushed = await pushSessionToRemote();
      await emitJson(pushed);
    }

    if (sub === "login") {
      await validateFlags(subArgs, {
        valueFlags: ["--remote", "--api-key"],
        boolFlags: ["--manual", "--push"],
      });
      const manual = hasBoolFlag(subArgs, "--manual");
      const shouldPush = hasBoolFlag(subArgs, "--push");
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
      await emitJson({
        loggedIn: true,
        status: await auth.getStatus(),
        ...(remotePush ? { remotePush } : {}),
      });
    }

    await emitJson(
      {
        error: "USAGE",
        subcommands: [
          "status",
          "login [--manual] [--push]",
          "push [--remote <url>]",
          "logout [--remote <url>]",
        ],
      },
      EXIT_CODES.VALIDATION_ERROR
    );
  }

  if (cmd === "metadata") {
    await validateFlags(args, {
      valueFlags: ["--type"],
      boolFlags: ["--refresh"],
    });
    const filterType = getFlagValue(args, "--type");
    const forceRefresh = hasBoolFlag(args, "--refresh");
    const meta = await client.getMetadata(forceRefresh);
    if (filterType) {
      const found = meta.activityTypes.find((t) => t.name === filterType);
      if (!found) {
        await emitJson(
          {
            error: "UNKNOWN_ACTIVITY_TYPE",
            requested: filterType,
            validTypes: meta.activityTypes.map((t) => t.name),
          },
          EXIT_CODES.VALIDATION_ERROR
        );
      }
      await emitJson({
        fetchedAt: meta.fetchedAt,
        activityType: found,
        targetAudiences: meta.targetAudiences,
        microsoftEvents: meta.microsoftEvents,
        driftWarnings: meta.driftWarnings,
      });
    }
    await emitJson(meta);
  }

  if (cmd === "profile") {
    await validateFlags(args, {});
    const profile = await client.getProfileSummary();
    await emitJson(profile);
  }

  if (cmd === "search") {
    await validateFlags(args, {
      valueFlags: [
        "--query",
        "--type",
        "--tech",
        "--audience",
        "--from",
        "--to",
        "--limit",
        "--page",
      ],
      boolFlags: ["--high-impact"],
    });
    const limitRaw = getFlagValue(args, "--limit");
    const pageRaw = getFlagValue(args, "--page");
    const pageSize = limitRaw
      ? await parsePositiveInt(limitRaw, "--limit")
      : 100;
    const pageIndex = pageRaw
      ? await parsePositiveInt(pageRaw, "--page")
      : 1;
    const result = await client.searchActivities({
      searchKey: getFlagValue(args, "--query"),
      type: getAllFlagValues(args, "--type"),
      technologyFocusArea: getAllFlagValues(args, "--tech"),
      targetAudience: getAllFlagValues(args, "--audience"),
      startDate: getFlagValue(args, "--from"),
      endDate: getFlagValue(args, "--to"),
      isHighImpact: hasBoolFlag(args, "--high-impact") ? true : undefined,
      pageSize,
      pageIndex,
    });
    await emitJson(result);
  }

  if (cmd === "get") {
    const id = await parsePositiveInt(args[0], "activityId");
    await validateFlags(args.slice(1), {});
    const detail = await client.getActivity(id);
    await emitJson(detail);
  }

  if (cmd === "validate") {
    await validateFlags(args, { valueFlags: ["--file"] });
    const draft = readJsonInput(args);
    const meta = await client.getMetadata();
    const res = validateAndSerializeActivity(draft, meta);
    await emitJson(res, res.valid ? EXIT_CODES.OK : EXIT_CODES.VALIDATION_ERROR);
  }

  if (cmd === "plan") {
    await validateFlags(args, {
      valueFlags: ["--file"],
      boolFlags: ["--skip-duplicate-check"],
    });
    const raw = readJsonInput(args);
    const drafts = Array.isArray(raw) ? raw : [raw];
    const plan = await client.planBatch(drafts, {
      skipDuplicateCheck: hasBoolFlag(args, "--skip-duplicate-check"),
    });
    await emitJson(
      plan,
      plan.invalidCount > 0 ? EXIT_CODES.VALIDATION_ERROR : EXIT_CODES.OK
    );
  }

  if (cmd === "create") {
    await validateFlags(args, {
      valueFlags: ["--file", "--confirm-token"],
      boolFlags: ["--confirm", "--allow-duplicate", "--skip-duplicate-check"],
    });
    const draft = readJsonInput(args);
    const result = await client.createActivity(draft, {
      confirm: hasBoolFlag(args, "--confirm"),
      confirmationToken: getFlagValue(args, "--confirm-token"),
      allowDuplicate: hasBoolFlag(args, "--allow-duplicate"),
      skipDuplicateCheck: hasBoolFlag(args, "--skip-duplicate-check"),
    });
    await emitJson(
      result,
      result.valid ? EXIT_CODES.OK : EXIT_CODES.VALIDATION_ERROR
    );
  }

  if (cmd === "update") {
    const id = await parsePositiveInt(args[0], "activityId");
    const rest = args.slice(1);
    await validateFlags(rest, {
      valueFlags: ["--file", "--confirm-token"],
      boolFlags: ["--confirm"],
    });
    const patch = readJsonInput(rest) as Record<string, unknown>;
    const result = await client.updateActivity(id, patch, {
      confirm: hasBoolFlag(rest, "--confirm"),
      confirmationToken: getFlagValue(rest, "--confirm-token"),
    });
    await emitJson(
      result,
      result.valid ? EXIT_CODES.OK : EXIT_CODES.VALIDATION_ERROR
    );
  }

  if (cmd === "delete") {
    const id = await parsePositiveInt(args[0], "activityId");
    const rest = args.slice(1);
    await validateFlags(rest, {
      valueFlags: ["--confirm-token"],
      boolFlags: ["--confirm"],
    });
    const result = await client.deleteActivity(id, {
      confirm: hasBoolFlag(rest, "--confirm"),
      confirmationToken: getFlagValue(rest, "--confirm-token"),
    });
    await emitJson(
      result,
      result.valid ? EXIT_CODES.OK : EXIT_CODES.VALIDATION_ERROR
    );
  }

  if (cmd === "high-impact") {
    const sub = args[0];
    if (sub === "list") {
      await validateFlags(args.slice(1), {});
      const items = await client.listHighImpact();
      await emitJson({ count: items.length, contributions: items });
    }
    if (sub === "set") {
      const id = await parsePositiveInt(args[1], "activityId");
      const valRaw = args[2];
      if (valRaw !== "true" && valRaw !== "false") {
        await emitJson(
          { error: "INVALID_ARGUMENT", message: "Expected true or false" },
          EXIT_CODES.VALIDATION_ERROR
        );
      }
      const rest = args.slice(3);
      await validateFlags(rest, {
        valueFlags: ["--confirm-token"],
        boolFlags: ["--confirm"],
      });
      const result = await client.setHighImpact(id, valRaw === "true", {
        confirm: hasBoolFlag(rest, "--confirm"),
        confirmationToken: getFlagValue(rest, "--confirm-token"),
      });
      await emitJson(
        result,
        result.valid ? EXIT_CODES.OK : EXIT_CODES.VALIDATION_ERROR
      );
    }
    await emitJson(
      {
        error: "USAGE",
        subcommands: [
          "list",
          "set <id> <true|false> [--confirm --confirm-token <token>]",
        ],
      },
      EXIT_CODES.VALIDATION_ERROR
    );
  }

  await emitJson(
    { error: "UNKNOWN_COMMAND", command: cmd, usage: USAGE.commands },
    EXIT_CODES.VALIDATION_ERROR
  );
}

main()
  .catch(async (err) => {
    if (err instanceof CliExit) {
      process.exitCode = err.code;
      return;
    }
    try {
      if (err instanceof AuthRequiredError) {
        await emitJson(
          {
            error: err.code,
            message: safeErrorMessage(err),
            reauthCommand: "mvp auth login",
          },
          EXIT_CODES.AUTH_REQUIRED
        );
      }
      if (err instanceof MvpApiError) {
        await emitJson(
          {
            error: "MVP_API_ERROR",
            status: err.status,
            endpoint: err.endpoint,
            message: safeErrorMessage(err),
          },
          EXIT_CODES.API_OR_RUNTIME_ERROR
        );
      }
      await emitJson(
        { error: "RUNTIME_ERROR", message: safeErrorMessage(err) },
        EXIT_CODES.API_OR_RUNTIME_ERROR
      );
    } catch (exitErr) {
      if (exitErr instanceof CliExit) {
        process.exitCode = exitErr.code;
        return;
      }
      process.exitCode = EXIT_CODES.API_OR_RUNTIME_ERROR;
    }
  });
