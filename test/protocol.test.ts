import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { EXIT_CODES } from "../dist/core/constants.js";

const ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  ".."
);
const CLI_PATH = path.join(ROOT, "dist/cli/index.js");
const MCP_PATH = path.join(ROOT, "dist/mcp/server.js");

// Fully isolated from OS Keychain and live credentials
const ISOLATED_ENV = {
  ...process.env,
  MVP_SESSION_STORE: "memory",
};

function runCliExpectFailure(args: string[], input?: string): {
  status: number;
  stdout: string;
} {
  try {
    const stdout = execFileSync("node", [CLI_PATH, ...args], {
      encoding: "utf8",
      input,
      env: ISOLATED_ENV,
      maxBuffer: 4 * 1024 * 1024,
    });
    return { status: 0, stdout };
  } catch (err: unknown) {
    const e = err as { status?: number; stdout?: Buffer | string };
    return { status: e.status ?? 0, stdout: String(e.stdout ?? "") };
  }
}

describe("CLI Exit-Code, Flag Parsing & >64KiB Pipe Contract", () => {
  it("returns exit code 3 when unauthenticated on `auth status` without touching real OS Keychain", () => {
    const { status, stdout } = runCliExpectFailure(["auth", "status"]);
    assert.equal(status, EXIT_CODES.AUTH_REQUIRED);
    const parsed = JSON.parse(stdout) as { reauthRequired: boolean };
    assert.equal(parsed.reauthRequired, true);
  });

  it("rejects unknown flags, non-integer --limit, and invalid boolean flags with exit code 2", () => {
    const badFlag = runCliExpectFailure(["auth", "status", "--bogus-flag"]);
    assert.equal(badFlag.status, EXIT_CODES.VALIDATION_ERROR);
    assert.equal(JSON.parse(badFlag.stdout).error, "UNKNOWN_FLAG");

    const badLimit = runCliExpectFailure(["search", "--limit", "abc"]);
    assert.equal(badLimit.status, EXIT_CODES.VALIDATION_ERROR);
    assert.equal(JSON.parse(badLimit.stdout).error, "INVALID_ARGUMENT");

    const badBool = runCliExpectFailure(["create", "--confirm=maybe"]);
    assert.equal(badBool.status, EXIT_CODES.VALIDATION_ERROR);
    assert.equal(JSON.parse(badBool.stdout).error, "INVALID_ARGUMENT");
  });

  it("H2: flushes >100 KiB JSON stdout cleanly over a pipe without 64 KiB truncation", () => {
    const bigCommand = "x".repeat(120_000);
    const { status, stdout } = runCliExpectFailure([bigCommand]);
    assert.equal(status, EXIT_CODES.VALIDATION_ERROR);
    assert.ok(stdout.length > 120_000, `Expected >120KB stdout, got ${stdout.length}`);
    const parsed = JSON.parse(stdout) as { error: string; command: string };
    assert.equal(parsed.error, "UNKNOWN_COMMAND");
    assert.equal(parsed.command.length, 120_000);
  });
});

describe("MCP Server JSON-RPC & Tool Annotation Conformance", () => {
  it("exposes all 10 tools with accurate readOnlyHint/destructiveHint annotations, confirmationToken schema, and clean stderr", async () => {
    const proc = spawn("node", [MCP_PATH], {
      stdio: ["pipe", "pipe", "pipe"],
      env: ISOLATED_ENV,
    });

    let buf = "";
    let stderr = "";
    const pending = new Map<number, (msg: Record<string, unknown>) => void>();

    proc.stderr.on("data", (d) => (stderr += d.toString()));
    proc.stdout.on("data", (d) => {
      buf += d.toString();
      const lines = buf.split("\n");
      buf = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.trim()) continue;
        const msg = JSON.parse(line) as { id?: number } & Record<string, unknown>;
        if (msg.id !== undefined && pending.has(msg.id)) {
          pending.get(msg.id)!(msg);
          pending.delete(msg.id);
        }
      }
    });

    const send = (obj: { id: number } & Record<string, unknown>) =>
      new Promise<Record<string, unknown>>((resolve) => {
        pending.set(obj.id, resolve);
        proc.stdin.write(JSON.stringify(obj) + "\n");
      });

    try {
      await send({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "protocol-test", version: "0.1.0" },
        },
      });
      proc.stdin.write(
        JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) +
          "\n"
      );

      const listResp = (await send({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/list",
        params: {},
      })) as {
        result: {
          tools: Array<{
            name: string;
            inputSchema?: { properties?: Record<string, unknown> };
            annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean };
          }>;
        };
      };

      const tools = listResp.result.tools;
      assert.equal(tools.length, 10);

      const byName = new Map(tools.map((t) => [t.name, t]));
      assert.equal(byName.get("mvp_auth_status")?.annotations?.readOnlyHint, true);
      assert.equal(byName.get("mvp_get_metadata")?.annotations?.readOnlyHint, true);
      assert.equal(byName.get("mvp_plan_activities")?.annotations?.readOnlyHint, true);
      assert.equal(byName.get("mvp_create_activity")?.annotations?.readOnlyHint, false);
      assert.equal(byName.get("mvp_delete_activity")?.annotations?.destructiveHint, true);
      assert.ok(byName.get("mvp_create_activity")?.inputSchema?.properties?.confirmationToken);
      assert.ok(byName.get("mvp_create_activity")?.inputSchema?.properties?.allowDuplicate);
      assert.ok(byName.get("mvp_update_activity")?.inputSchema?.properties?.confirmationToken);
      assert.ok(byName.get("mvp_delete_activity")?.inputSchema?.properties?.confirmationToken);
      assert.ok(byName.get("mvp_set_high_impact")?.inputSchema?.properties?.confirmationToken);

      const authCall = (await send({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "mvp_auth_status", arguments: {} },
      })) as { result: { content: Array<{ text: string }> } };
      const authStatus = JSON.parse(authCall.result.content[0]!.text) as {
        reauthRequired: boolean;
      };
      assert.equal(authStatus.reauthRequired, true);
      assert.equal(stderr, "");
    } finally {
      proc.kill();
    }
  });
});
