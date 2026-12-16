import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  findLocalChromiumBinary,
  getAuthBrowserProfileDir,
} from "../dist/core/auth.js";
import { SPA_REFRESH_TOKEN_MAX_LIFETIME_MS } from "../dist/core/constants.js";
import {
  LinuxSecretToolSessionStore,
  MacOsKeychainStore,
  WindowsDpapiSessionStore,
  createDefaultSessionStore,
  type StoredSession,
} from "../dist/core/keychain.js";
import { makeFakeJwt } from "./fake-tokens.ts";

const ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  ".."
);

describe("Cross-Platform (Windows, macOS, Linux) Support", () => {
  it("selects the appropriate OS credential store per platform", () => {
    assert.ok(createDefaultSessionStore("darwin") instanceof MacOsKeychainStore);
    assert.ok(
      createDefaultSessionStore("win32") instanceof WindowsDpapiSessionStore
    );
    assert.ok(
      createDefaultSessionStore("linux") instanceof LinuxSecretToolSessionStore
    );
  });

  it("WindowsDpapiSessionStore passes secrets strictly via stdin and round-trips CurrentUser DPAPI", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mvp-dpapi-test-"));
    const dpapiFile = path.join(tmpDir, "session.dpapi");
    const calls: Array<{ args: string[]; input?: string }> = [];

    const mockExecPs = (args: string[], input?: string): string => {
      calls.push({ args, input });
      const cmd = args.join(" ");
      if (cmd.includes("ProtectedData]::Protect")) {
        // Ensure plaintext secret is NEVER in CLI args
        assert.ok(!cmd.includes("0.AXoA_win_secret"));
        assert.ok(cmd.includes("DataProtectionScope]::CurrentUser"));
        return Buffer.from(`DPAPI:${input ?? ""}`, "utf8").toString("base64");
      }
      if (cmd.includes("ProtectedData]::Unprotect")) {
        const decoded = Buffer.from(input ?? "", "base64").toString("utf8");
        assert.ok(decoded.startsWith("DPAPI:"));
        return decoded.slice("DPAPI:".length);
      }
      throw new Error(`Unexpected PowerShell command: ${cmd}`);
    };

    try {
      const store = new WindowsDpapiSessionStore({
        filePath: dpapiFile,
        execPs: mockExecPs,
      });

      assert.equal(store.load(), null);

      const now = Date.now();
      const session: StoredSession = {
        upn: "win-mvp@example.com",
        userProfileId: 777,
        userProfileIdentifier: "11111111-2222-3333-4444-555555555555",
        tenant: "MVP",
        refreshToken: "0.AXoA_win_secret_refresh_token_1234567890",
        mvpAccessToken: makeFakeJwt({ sub: "win" }, "sig_win"),
        mvpAccessTokenExpiresAt: now + 3600_000,
        refreshTokenIssuedAt: now,
        refreshTokenMaxExpiresAt: now + SPA_REFRESH_TOKEN_MAX_LIFETIME_MS,
      };

      store.save(session);
      assert.ok(fs.existsSync(dpapiFile));
      const diskContents = fs.readFileSync(dpapiFile, "utf8");
      assert.ok(!diskContents.includes(session.refreshToken));

      const loaded = store.load();
      assert.deepEqual(loaded, session);
      assert.equal(calls.length, 2);

      store.clear();
      assert.equal(fs.existsSync(dpapiFile), false);
      assert.equal(store.load(), null);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("discovers Windows Edge/Chrome paths and uses LOCALAPPDATA for browser auth profile", () => {
    const winEnv = {
      LOCALAPPDATA: "C:\\Users\\Jorge\\AppData\\Local",
      "PROGRAMFILES(X86)": "C:\\Program Files (x86)",
      PROGRAMFILES: "C:\\Program Files",
    };

    const edgePath = path.join(
      winEnv["PROGRAMFILES(X86)"],
      "Microsoft",
      "Edge",
      "Application",
      "msedge.exe"
    );
    const found = findLocalChromiumBinary(
      "win32",
      winEnv,
      (candidate) => candidate === edgePath
    );
    assert.equal(found, edgePath);

    const profileDir = getAuthBrowserProfileDir("win32", winEnv);
    assert.ok(profileDir.includes("AppData"));
    assert.ok(profileDir.endsWith("auth-browser-profile"));
  });

  it("keeps package.json build script cross-platform (no POSIX chmod)", () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(ROOT, "package.json"), "utf8")
    ) as { scripts: { build: string } };
    assert.ok(!pkg.scripts.build.includes("chmod"));
  });
});
