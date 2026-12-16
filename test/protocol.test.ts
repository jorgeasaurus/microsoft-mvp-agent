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

const ISOLATED_ENV = {
  ...process.env,
  MVP_KEYCHAIN_SERVICE: "microsoft-mvp-agent-test-nonexistent",
  MVP_KEYCHAIN_ACCOUNT: "test-account",
};

describe("CLI Exit-Code & JSON Contract", () => {
  it("returns exit code 3 when unauthenticated on `auth status`", () => {
    let status = 0;
    let stdout = "";
    try {
      stdout = execFileSync("node", [CLI_PATH, "auth", "status"], {
        encoding: "utf8",
        env: ISOLATED_ENV,
      });
    } catch (err: unknown) {
      const e = err as { status?: number; stdout?: Buffer | string };
      status = e.status ?? 0;
      stdout = String(e.stdout ?? "");
    }
    assert.equal(status, EXIT_CODES.AUTH_REQUIRED);
    const parsed = JSON.parse(stdout) as { reauthRequired: boolean };
    assert.equal(parsed.reauthRequired, true);
  });

  it("returns exit code 2 on unknown activity type and invalid draft JSON", () => {
    let status = 0;
    try {
      execFileSync("node", [CLI_PATH, "metadata", "--type", "DoesNotExist"], {
        encoding: "utf8",
        env: ISOLATED_ENV,
      });
    } catch (err: unknown) {
      status = (err as { status?: number }).status ?? 0;
    }
    assert.equal(status, EXIT_CODES.VALIDATION_ERROR);

    let valStatus = 0;
    let valStdout = "";
    try {
      execFileSync("node", [CLI_PATH, "validate"], {
        input: JSON.stringify({
          activityTypeName: "Blog",
          title: "Bad",
          description: "Bad",
          date: "2026-10-01",
          url: "http://no-https.example.com",
          technologyFocusArea: "Nope",
          targetAudience: ["Developer"],
        }),
        encoding: "utf8",
        env: ISOLATED_ENV,
      });
    } catch (err: unknown) {
      const e = err as { status?: number; stdout?: Buffer | string };
      valStatus = e.status ?? 0;
      valStdout = String(e.stdout ?? "");
    }
    assert.equal(valStatus, EXIT_CODES.VALIDATION_ERROR);
    const parsed = JSON.parse(valStdout) as { valid: boolean; issues: unknown[] };
    assert.equal(parsed.valid, false);
    assert.ok(parsed.issues.length >= 3);
  });

  it("returns exit code 0 and live Blog rules from `metadata --type Blog`", () => {
    const out = execFileSync("node", [CLI_PATH, "metadata", "--type", "Blog"], {
      encoding: "utf8",
      env: ISOLATED_ENV,
    });
    const parsed = JSON.parse(out) as {
      activityType: { name: string; supportedRoles: string[] };
      driftWarnings: unknown[];
    };
    assert.equal(parsed.activityType.name, "Blog");
    assert.ok(parsed.activityType.supportedRoles.includes("Author"));
    assert.deepEqual(parsed.driftWarnings, []);
  });
});

describe("MCP Server JSON-RPC & Tool Annotation Conformance", () => {
  it("exposes all 10 tools with accurate readOnlyHint/destructiveHint annotations and clean stderr", async () => {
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
