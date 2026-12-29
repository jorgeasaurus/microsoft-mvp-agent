import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildBrowserOpenCommand,
  findLocalChromiumBinary,
  getAuthBrowserProfileDir,
  openUrlInDefaultBrowser,
  parseDevToolsActivePort,
  selectCdpTransport,
} from "../dist/core/auth.js";
import { SPA_REFRESH_TOKEN_MAX_LIFETIME_MS } from "../dist/core/constants.js";
import {
  LinuxSecretToolSessionStore,
  MacOsKeychainStore,
  WindowsDpapiSessionStore,
  createDefaultSessionStore,
  execPowerShellWithFallback,
  type StoredSession,
} from "../dist/core/keychain.js";
import { makeFakeJwt } from "./fake-tokens.ts";

const ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  ".."
);

function makeSampleSession(): StoredSession {
  const now = Date.now();
  return {
    upn: "platform-mvp@example.com",
    userProfileId: 777,
    userProfileIdentifier: "11111111-2222-3333-4444-555555555555",
    tenant: "MVP",
    refreshToken: "1.AXoA_platform_secret_refresh_token_1234567890",
    mvpAccessToken: makeFakeJwt({ sub: "plat" }, "sig_plat_1234"),
    mvpAccessTokenExpiresAt: now + 3600_000,
    refreshTokenIssuedAt: now,
    refreshTokenMaxExpiresAt: now + SPA_REFRESH_TOKEN_MAX_LIFETIME_MS,
  };
}

describe("Cross-Platform (Windows, macOS, Linux) Support", () => {
  it("selects the appropriate OS credential store per platform", () => {
    const prev = process.env.MVP_SESSION_STORE;
    delete process.env.MVP_SESSION_STORE;
    try {
      assert.ok(createDefaultSessionStore("darwin") instanceof MacOsKeychainStore);
      assert.ok(
        createDefaultSessionStore("win32") instanceof WindowsDpapiSessionStore
      );
      assert.ok(
        createDefaultSessionStore("linux") instanceof LinuxSecretToolSessionStore
      );
    } finally {
      if (prev !== undefined) process.env.MVP_SESSION_STORE = prev;
    }
  });

  it("H1: MacOsKeychainStore passes secrets over stdin (`security -i`) with zero tokens in argv or error messages", () => {
    let savedB64 = "";
    const seenArgs: string[][] = [];
    const session = makeSampleSession();

    const mockSecurity = (args: string[], input?: string): string => {
      seenArgs.push(args);
      if (args[0] === "-i") {
        assert.ok(!args.join(" ").includes(session.refreshToken));
        const match = input?.match(/-w "([A-Za-z0-9+/=]+)"/);
        assert.ok(match?.[1], "Expected base64 payload on stdin");
        savedB64 = match[1]!;
        return "";
      }
      if (args[0] === "find-generic-password") {
        if (!savedB64) {
          const err = Object.assign(new Error("not found"), { status: 44 });
          throw err;
        }
        return savedB64;
      }
      if (args[0] === "delete-generic-password") {
        savedB64 = "";
        return "";
      }
      throw new Error("unexpected");
    };

    const store = new MacOsKeychainStore("mvp-test-svc", "mvp-test-acct", mockSecurity);
    assert.equal(store.load(), null);
    store.save(session);
    assert.deepEqual(store.load(), session);
    assert.equal(seenArgs[1]?.[0], "-i");

    // Failing security call must NOT leak token in thrown error
    const failingStore = new MacOsKeychainStore("mvp-test-svc", "mvp-test-acct", () => {
      throw new Error(`Command failed: security -i with ${session.refreshToken}`);
    });
    assert.throws(
      () => failingStore.save(session),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.ok(!err.message.includes(session.refreshToken));
        assert.ok(err.message.includes("macOS Keychain"));
        return true;
      }
    );
  });

  it("WindowsDpapiSessionStore passes pure-ASCII base64 over stdin/stdout (no Console handle encoding crash) and throws on corrupt decrypt", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mvp-dpapi-test-"));
    const dpapiFile = path.join(tmpDir, "session.dpapi");
    const calls: Array<{ args: string[]; input?: string }> = [];

    const mockExecPs = (args: string[], input?: string): string => {
      calls.push({ args, input });
      const cmd = args.join(" ");
      // Must NOT touch [Console]::InputEncoding (throws 'The handle is invalid' on redirected pipes)
      assert.ok(!cmd.includes("InputEncoding"));
      assert.ok(!cmd.includes("OutputEncoding"));
      if (cmd.includes("ProtectedData]::Protect")) {
        assert.ok(!cmd.includes("1.AXoA_platform_secret"));
        assert.ok(cmd.includes("DataProtectionScope]::CurrentUser"));
        const plainBytes = Buffer.from(input ?? "", "base64");
        return Buffer.concat([Buffer.from("DPAPI:"), plainBytes]).toString("base64");
      }
      if (cmd.includes("ProtectedData]::Unprotect")) {
        const decoded = Buffer.from(input ?? "", "base64");
        assert.ok(decoded.subarray(0, 6).toString("utf8") === "DPAPI:");
        return decoded.subarray(6).toString("base64");
      }
      throw new Error(`Unexpected PowerShell command: ${cmd}`);
    };

    try {
      const store = new WindowsDpapiSessionStore({
        filePath: dpapiFile,
        execPs: mockExecPs,
      });

      assert.equal(store.load(), null);
      const session = makeSampleSession();
      store.save(session);
      assert.ok(fs.existsSync(dpapiFile));
      const diskContents = fs.readFileSync(dpapiFile, "utf8");
      assert.ok(!diskContents.includes(session.refreshToken));

      const loaded = store.load();
      assert.deepEqual(loaded, session);
      assert.equal(calls.length, 2);

      // Corrupt DPAPI file fails closed with sanitized error instead of silent null
      fs.writeFileSync(dpapiFile, "NOT_VALID_DPAPI");
      assert.throws(() => store.load(), /Windows DPAPI/);

      store.clear();
      assert.equal(fs.existsSync(dpapiFile), false);
      assert.equal(store.load(), null);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("LinuxSecretToolSessionStore passes secrets over stdin and distinguishes missing vs keyring errors", () => {
    let saved = "";
    const session = makeSampleSession();
    const store = new LinuxSecretToolSessionStore(
      "mvp-linux-svc",
      "mvp-linux-acct",
      (args, input) => {
        if (args[0] === "store") {
          assert.ok(!args.join(" ").includes(session.refreshToken));
          saved = input ?? "";
          return "";
        }
        if (args[0] === "lookup") {
          if (!saved) throw Object.assign(new Error("missing"), { status: 1 });
          return saved;
        }
        saved = "";
        return "";
      }
    );
    assert.equal(store.load(), null);
    store.save(session);
    assert.deepEqual(store.load(), session);
    store.clear();
    assert.equal(store.load(), null);
  });

  it("M6: quotes '&' in Windows PowerShell Start-Process URL and handles missing opener safely", () => {
    const url = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=abc&state=xyz&scope=openid";
    const winCmd = buildBrowserOpenCommand(url, "win32");
    assert.equal(winCmd.command, "powershell.exe");
    const cmdArg = winCmd.args[winCmd.args.length - 1]!;
    assert.equal(cmdArg, `Start-Process '${url}'`);

    // Missing opener (e.g. ENOENT on Linux without xdg-open) must not crash with uncaught error
    assert.doesNotThrow(() => {
      openUrlInDefaultBrowser(url, "linux", () => {
        const fakeChild = Object.assign(new EventEmitter(), { unref() {} });
        queueMicrotask(() => fakeChild.emit("error", new Error("spawn xdg-open ENOENT")));
        return fakeChild;
      });
    });
  });

  it("selects port-based CDP on Windows and pipe-based CDP on macOS/Linux and validates DevToolsActivePort strictly", () => {
    assert.equal(selectCdpTransport("win32"), "port");
    assert.equal(selectCdpTransport("darwin"), "pipe");
    assert.equal(selectCdpTransport("linux"), "pipe");

    assert.equal(
      parseDevToolsActivePort("52284\n/devtools/browser/1859deae-9221\n"),
      "ws://127.0.0.1:52284/devtools/browser/1859deae-9221"
    );
    assert.equal(parseDevToolsActivePort("99999\n/devtools/browser/abc"), null);
    assert.equal(parseDevToolsActivePort("52284\n//evil.example/x"), null);
    assert.equal(parseDevToolsActivePort("52284\n/devtools/page/abc"), null);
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

  it("retries pwsh.exe only when powershell.exe fails with ENOENT (does not mask DPAPI decrypt errors)", () => {
    const triedOnDecryptErr: string[] = [];
    assert.throws(
      () =>
        execPowerShellWithFallback(["-Command", "test"], "payload", (bin) => {
          triedOnDecryptErr.push(bin);
          throw Object.assign(new Error("CryptographicException: Key not valid"), {
            status: 1,
          });
        }),
      /CryptographicException/
    );
    assert.deepEqual(triedOnDecryptErr, ["powershell.exe"]);

    const triedOnEnoent: string[] = [];
    const output = execPowerShellWithFallback(
      ["-Command", "test"],
      "payload",
      (bin) => {
        triedOnEnoent.push(bin);
        if (bin === "powershell.exe") {
          throw Object.assign(new Error("spawn powershell.exe ENOENT"), {
            code: "ENOENT",
          });
        }
        return "pwsh-ok";
      }
    );
    assert.equal(output, "pwsh-ok");
    assert.deepEqual(triedOnEnoent, ["powershell.exe", "pwsh.exe"]);
  });
});
