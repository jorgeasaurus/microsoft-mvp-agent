#!/usr/bin/env node
/**
 * Real Chromium external verification for public/index.html + /api/metadata.
 * Checks FPS, main-thread drawMs, CLS, console errors, reduced-motion 0-tick,
 * hidden-tab 0-tick, WCAG contrast ratios, keyboard tab nav, playground
 * interactivity, live /api/metadata sync, and 0px horizontal overflow at
 * 1440x900 (desktop) and 390x844 (mobile).
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { handleMetadataRequest } from "../dist/vercel/handlers.js";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const PUBLIC_DIR = path.join(ROOT, "public");
const CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".png": "image/png",
};

function freePort() {
  return new Promise((res, rej) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const addr = s.address();
      s.close(() => res(addr.port));
    });
    s.on("error", rej);
  });
}

const httpPort = await freePort();
const cdpPort = await freePort();

const server = http.createServer(async (req, res) => {
  const urlPath = (req.url || "/").split("?")[0];
  if (urlPath === "/api/metadata") {
    const r = await handleMetadataRequest(
      new Request(`http://127.0.0.1:${httpPort}/api/metadata`, { method: "GET" })
    );
    res.writeHead(r.status, {
      "Content-Type": r.headers.get("content-type") || "application/json",
    });
    res.end(await r.text());
    return;
  }
  const rel =
    urlPath === "/"
      ? "index.html"
      : urlPath === "/docs"
        ? "docs.html"
        : urlPath.replace(/^\/+/, "");
  const filePath = path.join(PUBLIC_DIR, rel);
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    res.writeHead(404);
    res.end("Not Found");
    return;
  }
  const ext = path.extname(filePath);
  res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
  res.end(fs.readFileSync(filePath));
});

await new Promise((r) => server.listen(httpPort, "127.0.0.1", r));

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mvp-verify-lp-"));
const chrome = spawn(
  CHROME,
  [
    "--headless=new",
    "--no-first-run",
    "--disable-background-timer-throttling",
    `--remote-debugging-port=${cdpPort}`,
    `--user-data-dir=${tmpDir}`,
    "--window-size=1440,900",
    "about:blank",
  ],
  { stdio: "ignore" }
);

async function waitCdp() {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${cdpPort}/json/list`);
      const list = await r.json();
      const page = list.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
      if (page) return page.webSocketDebuggerUrl;
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error("Chrome CDP did not start");
}

const ws = new WebSocket(await waitCdp());
await new Promise((r) => ws.addEventListener("open", r));
let idSeq = 1;
const waiters = new Map();
const consoleErrors = [];
ws.addEventListener("message", (ev) => {
  const m = JSON.parse(String(ev.data));
  if (m.id && waiters.has(m.id)) {
    waiters.get(m.id)(m);
    waiters.delete(m.id);
  } else if (m.method === "Runtime.exceptionThrown") {
    consoleErrors.push(m.params?.exceptionDetails?.text || "Runtime exception");
  } else if (m.method === "Runtime.consoleAPICalled" && m.params?.type === "error") {
    consoleErrors.push(JSON.stringify(m.params.args));
  }
});
const cdp = (method, params = {}) =>
  new Promise((resolve) => {
    const id = idSeq++;
    waiters.set(id, resolve);
    ws.send(JSON.stringify({ id, method, params }));
  });
const evalJs = async (expression, awaitPromise = true) => {
  const r = await cdp("Runtime.evaluate", {
    expression,
    returnByValue: true,
    awaitPromise,
  });
  if (r.result?.exceptionDetails) {
    throw new Error(`Eval error: ${JSON.stringify(r.result.exceptionDetails)}`);
  }
  return r.result?.result?.value;
};

await cdp("Page.enable");
await cdp("Runtime.enable");
await cdp("Emulation.setDeviceMetricsOverride", {
  width: 1440,
  height: 900,
  deviceScaleFactor: 2,
  mobile: false,
});

await cdp("Page.navigate", { url: `http://127.0.0.1:${httpPort}/` });
await new Promise((r) => setTimeout(r, 500));

// Install CLS observer
await evalJs(`
  window.__cls = 0;
  try {
    new PerformanceObserver((list) => {
      for (const e of list.getEntries()) if (!e.hadRecentInput) window.__cls += e.value;
    }).observe({ type: "layout-shift", buffered: true });
  } catch {}
`);

// Continuous pointer + scroll sweep
for (let i = 0; i < 45; i++) {
  await cdp("Input.dispatchMouseEvent", {
    type: "mouseMoved",
    x: 160 + i * 24,
    y: 160 + Math.sin(i * 0.25) * 140,
  });
  await evalJs(`window.scrollTo(0, ${i * 18})`);
  await new Promise((r) => setTimeout(r, 18));
}

const perf = await evalJs(`(() => {
  const t = window.__bgTelemetry;
  const d = t.drawMs.slice().sort((a,b) => a - b);
  const f = t.frameDeltas.slice().sort((a,b) => a - b);
  const avgDraw = d.length ? d.reduce((s,v)=>s+v,0) / d.length : 0;
  const p95Draw = d.length ? d[Math.floor(d.length * 0.95)] : 0;
  const avgDelta = f.length ? f.reduce((s,v)=>s+v,0) / f.length : 16.67;
  return {
    frames: t.rafTicks,
    fps: Number((1000 / avgDelta).toFixed(1)),
    avgDrawMs: Number(avgDraw.toFixed(3)),
    p95DrawMs: Number(p95Draw.toFixed(3)),
    cls: Number((window.__cls || 0).toFixed(4)),
    desktopOverflowPx: Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth),
    homeHasGithubLink: Boolean(document.querySelector('a[href="https://github.com/jorgeasaurus/microsoft-mvp-agent"]')),
    homeHasDocsLink: Boolean(document.querySelector('a[href="/docs"]')),
    homeIsSimple: !document.getElementById("playground"),
    homeNoLoginTrap: !document.querySelector('a[href="/login"]'),
  };
})()`);

// Verify interactive 2-click setup picker on /
const homePicker = await evalJs(`(() => {
  const macBtn = document.querySelector('[data-picker="os"] [data-value="mac"]');
  const winBtn = document.querySelector('[data-picker="os"] [data-value="win"]');
  const codexBtn = document.querySelector('[data-picker="client"] [data-value="codex"]');
  const grokBtn = document.querySelector('[data-picker="client"] [data-value="grok"]');
  const agentBtn = document.querySelector('[data-picker="client"] [data-value="agent"]');
  const claudeBtn = document.querySelector('[data-picker="client"] [data-value="claude"]');

  macBtn.click();
  claudeBtn.click();
  const macClaudeSafe = document.getElementById("step-2-code").textContent.includes("mkdir -p ~/.claude/skills");

  grokBtn.click();
  const macGrokSafe = document.getElementById("step-2-code").textContent.includes("mkdir -p ~/.grok/skills")
    && document.getElementById("step-2-code").textContent.includes("grok mcp add microsoft-mvp -- node")
    && !document.getElementById("step-2-code").textContent.includes("claude mcp add");

  winBtn.click();
  grokBtn.click();
  const winGrokSafe = document.getElementById("step-2-code").textContent.includes("\\\\.grok\\\\skills")
    && document.getElementById("step-2-code").textContent.includes("grok mcp add microsoft-mvp -- node");

  codexBtn.click();
  const winCodexSafe = document.getElementById("step-2-code").textContent.includes("mkdir $d -Force")
    && document.getElementById("step-2-code").textContent.includes("codex mcp add")
    && !document.getElementById("step-2-code").textContent.includes("claude mcp add");

  agentBtn.click();
  const agentModeWorks = document.documentElement.getAttribute("data-mode") === "agent"
    && document.getElementById("step-2-card").style.display === "none"
    && document.getElementById("step-1-code").textContent.includes("/llms.txt");

  claudeBtn.click();
  const homeMinTouchHeight = Math.min(
    ...Array.from(document.querySelectorAll(".picker-btn, .hero-actions .btn, .step-card .copy-btn"))
      .map((el) => el.getBoundingClientRect().height)
      .filter((h) => h > 0)
  );
  return { macClaudeSafe, macGrokSafe, winGrokSafe, winCodexSafe, agentModeWorks, homeMinTouchHeight: Math.round(homeMinTouchHeight) };
})()`);

// Mobile 390x844 check on / (overflow + topbar clipping regression check)
await cdp("Emulation.setDeviceMetricsOverride", {
  width: 390,
  height: 844,
  deviceScaleFactor: 2,
  mobile: true,
});
await new Promise((r) => setTimeout(r, 200));
const homeMobile = await evalJs(`(() => {
  const overflowPx = Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth);
  const clippedControls = Array.from(document.querySelectorAll(".topbar a, .topbar button"))
    .filter((el) => getComputedStyle(el).display !== "none" && el.getBoundingClientRect().width > 0)
    .filter((el) => el.getBoundingClientRect().right > window.innerWidth + 1)
    .map((el) => ({ label: el.getAttribute("aria-label") || el.textContent.trim(), right: Math.round(el.getBoundingClientRect().right) }));
  return { overflowPx, clippedControls };
})()`);

// Restore desktop before navigating to /docs
await cdp("Emulation.setDeviceMetricsOverride", {
  width: 1440,
  height: 900,
  deviceScaleFactor: 2,
  mobile: false,
});

// Verify /docs#self-hosting deep-link activates Self-Host on Vercel tab
await cdp("Page.navigate", { url: `http://127.0.0.1:${httpPort}/docs#self-hosting` });
await new Promise((r) => setTimeout(r, 500));

const docsPerf = await evalJs(`(() => {
  // Capture deep-link activation and viewport state BEFORE clicking any tabs
  const selfHostingHashActivated = document.getElementById("ex-vercel").classList.contains("active");
  const selfHostRect = document.getElementById("self-hosting").getBoundingClientRect();
  const selfHostingInViewport =
    selfHostRect.height > 0 && selfHostRect.top >= 0 && selfHostRect.top < window.innerHeight;
  // Verify manual tab switch is NOT reverted by __reanchorHash()
  document.querySelector('[data-target="ex-plan"]').click();
  const reanchorAfterTabSwitch = window.__reanchorHash();
  const tabPreserved = document.getElementById("ex-plan").classList.contains("active") && !reanchorAfterTabSwitch;
  // Restore #ex-vercel tab
  document.querySelector('[data-target="ex-vercel"]').click();
  return {
    docsDesktopOverflowPx: Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth),
    hydratedToolsCount: document.querySelectorAll("#mcp-tools-tbody tr").length,
    hydratedTypesCount: document.querySelectorAll("#pg-type option").length,
    selfHostingHashActivated,
    selfHostingInViewport,
    tabPreservedAfterReanchor: tabPreserved
  };
})()`);
Object.assign(perf, docsPerf);

// Reduced-motion 0-tick check
await cdp("Emulation.setEmulatedMedia", {
  features: [{ name: "prefers-reduced-motion", value: "reduce" }],
});
await new Promise((r) => setTimeout(r, 80));
const rmBefore = await evalJs("window.__bgTelemetry.rafTicks");
await new Promise((r) => setTimeout(r, 320));
const rmAfter = await evalJs("window.__bgTelemetry.rafTicks");

// Hidden-tab 0-tick check
await cdp("Emulation.setEmulatedMedia", {
  features: [{ name: "prefers-reduced-motion", value: "no-preference" }],
});
await evalJs("window.__bgTelemetry.forcedHidden = true; window.__syncBgRun();");
await new Promise((r) => setTimeout(r, 80));
const hidBefore = await evalJs("window.__bgTelemetry.rafTicks");
await new Promise((r) => setTimeout(r, 320));
const hidAfter = await evalJs("window.__bgTelemetry.rafTicks");

// Interactive checks: Mode switch, Playground scenarios, Live /api/metadata sync, Keyboard tab nav
const interactions = await evalJs(`(async () => {
  // 1. Switch to Agent mode
  document.querySelector('[data-set-mode="agent"]').click();
  const agentModeActive = document.documentElement.getAttribute("data-mode") === "agent"
    && window.location.search.includes("mode=agent");

  // 2. Playground: Blog omits dateEnd, Open Source includes dateEnd
  const sel = document.getElementById("pg-type");
  sel.value = "Blog"; sel.dispatchEvent(new Event("change"));
  const blogOut = JSON.parse(document.getElementById("pg-output").textContent);
  const blogOmitsDateEnd = blogOut.valid === true && !("dateEnd" in blogOut.serializedPayload.activity);

  sel.value = "Open Source/Project/Sample code/Tools"; sel.dispatchEvent(new Event("change"));
  const ossOut = JSON.parse(document.getElementById("pg-output").textContent);
  const ossHasDateEnd = ossOut.valid === true && Boolean(ossOut.serializedPayload.activity.dateEnd);

  // 3. Toggle httpUrl scenario -> exit code 2
  document.querySelector('[data-scenario="httpUrl"]').click();
  const httpOut = JSON.parse(document.getElementById("pg-output").textContent);
  const httpBlocked = httpOut.valid === false && httpOut.exitCode === 2 && httpOut.issues.some(i => i.code === "invalid_url");

  // 4. Toggle eventOnly scenario -> event_only_type
  document.querySelector('[data-scenario="eventOnly"]').click();
  const evtOut = JSON.parse(document.getElementById("pg-output").textContent);
  const evtBlocked = evtOut.valid === false && evtOut.issues.some(i => i.code === "event_only_type");

  // 5. Reset to valid & click live /api/metadata sync button
  document.querySelector('[data-scenario="valid"]').click();
  document.getElementById("pg-sync-btn").click();
  await new Promise((r) => setTimeout(r, 900));
  const syncLabel = document.getElementById("pg-sync-btn").textContent;

  // 6. Keyboard ArrowRight on examples tabs
  const firstTab = document.querySelector('[data-tabs="examples"] [role="tab"]');
  firstTab.focus();
  firstTab.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
  const secondTabSelected = document.querySelectorAll('[data-tabs="examples"] [role="tab"]')[1].getAttribute("aria-selected") === "true";

  // 7. WCAG 2.2.2 Pause/Play field toggle button check
  const toggleBtn = document.getElementById("field-toggle");
  const initialToggleLabel = toggleBtn.getAttribute("aria-label");
  toggleBtn.click();
  const pausedToggleLabel = toggleBtn.getAttribute("aria-label");
  toggleBtn.click();
  const resumedToggleLabel = toggleBtn.getAttribute("aria-label");

  // 8. Touch target check (ui-ux-pro-max >= 44px height on visible buttons/tabs/selects)
  const visiblePrimaryBtn = Array.from(document.querySelectorAll(".btn-primary")).find(
    (el) => el.getBoundingClientRect().height > 0
  );
  const minTouchHeight = Math.min(
    document.getElementById("field-toggle").getBoundingClientRect().height,
    visiblePrimaryBtn ? visiblePrimaryBtn.getBoundingClientRect().height : 0,
    document.querySelector('[role="tab"]').getBoundingClientRect().height,
    document.getElementById("pg-type").getBoundingClientRect().height
  );

  // 9. WCAG contrast checks
  function parseRgb(str) {
    const m = str.match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)/);
    return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : [0,0,0];
  }
  function lum([r,g,b]) {
    const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  }
  function ratio(fg, bg) {
    const l1 = lum(fg), l2 = lum(bg);
    return Number(((Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05)).toFixed(2));
  }
  const pageDark = [6, 10, 19];
  const sheetDark = [13, 21, 38];
  const codeDark = [8, 14, 28];
  const h1Ratio = ratio(parseRgb(getComputedStyle(document.querySelector("h1")).color), pageDark);
  const leadRatio = ratio(parseRgb(getComputedStyle(document.querySelector(".hero-lead")).color), pageDark);
  const codeRatio = ratio(parseRgb(getComputedStyle(document.querySelector("pre")).color), codeDark);
  const mutedRatio = ratio(parseRgb(getComputedStyle(document.querySelector(".footer-bar")).color), sheetDark);
  const btnEl = document.querySelector(".btn-primary");
  const btnRatio = ratio(parseRgb(getComputedStyle(btnEl).color), parseRgb(getComputedStyle(btnEl).backgroundColor));
  const sheetTextRatio = ratio(parseRgb(getComputedStyle(document.querySelector(".sub-block p")).color), sheetDark);

  return {
    renderer: window.__bgTelemetry.renderer,
    agentModeActive,
    blogOmitsDateEnd,
    ossHasDateEnd,
    httpBlocked,
    evtBlocked,
    syncLabel,
    secondTabSelected,
    toggleCheck: initialToggleLabel.startsWith("Pause") && pausedToggleLabel.startsWith("Play") && resumedToggleLabel.startsWith("Pause"),
    minTouchHeight: Math.round(minTouchHeight),
    contrastRatios: { h1Ratio, leadRatio, codeRatio, mutedRatio, btnRatio, sheetTextRatio }
  };
})()`);

// Mobile 390x844 overflow + topbar clipping check on /docs
await cdp("Emulation.setDeviceMetricsOverride", {
  width: 390,
  height: 844,
  deviceScaleFactor: 2,
  mobile: true,
});
await new Promise((r) => setTimeout(r, 200));
const docsMobile = await evalJs(`(() => {
  const overflowPx = Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth);
  const clippedControls = Array.from(document.querySelectorAll(".topbar a, .topbar button"))
    .filter((el) => getComputedStyle(el).display !== "none" && el.getBoundingClientRect().width > 0)
    .filter((el) => el.getBoundingClientRect().right > window.innerWidth + 1)
    .map((el) => ({ label: el.getAttribute("aria-label") || el.textContent.trim(), right: Math.round(el.getBoundingClientRect().right) }));
  return { overflowPx, clippedControls };
})()`);
const mobileOverflowPx = Math.max(homeMobile.overflowPx, docsMobile.overflowPx);

const report = {
  perf,
  homePicker,
  homeMobile,
  docsMobile,
  reducedMotionTicks: rmAfter - rmBefore,
  hiddenTabTicks: hidAfter - hidBefore,
  mobileOverflowPx,
  consoleErrors,
  interactions,
};

console.log(JSON.stringify(report, null, 2));

ws.close();
chrome.kill("SIGTERM");
server.close();
await new Promise((r) => setTimeout(r, 250));
try {
  fs.rmSync(tmpDir, { recursive: true, force: true });
} catch {}

// Hard assertions
assert.ok(report.perf.fps >= 55, `FPS too low: ${report.perf.fps}`);
assert.ok(report.perf.avgDrawMs < 4, `avgDrawMs >= 4: ${report.perf.avgDrawMs}`);
assert.ok(report.perf.p95DrawMs < 4, `p95DrawMs >= 4: ${report.perf.p95DrawMs}`);
assert.equal(report.perf.cls, 0, "Expected 0 CLS");
assert.equal(report.consoleErrors.length, 0, `Console errors: ${report.consoleErrors}`);
assert.equal(report.reducedMotionTicks, 0, "Expected 0 rAF ticks on reduced motion");
assert.equal(report.hiddenTabTicks, 0, "Expected 0 rAF ticks on hidden tab");
assert.equal(report.perf.desktopOverflowPx, 0, "Home desktop horizontal overflow detected");
assert.equal(report.perf.docsDesktopOverflowPx, 0, "Docs desktop horizontal overflow detected");
assert.equal(report.perf.homeHasGithubLink, true, "Home missing GitHub link");
assert.equal(report.perf.homeHasDocsLink, true, "Home missing /docs link");
assert.equal(report.perf.homeIsSimple, true, "Home should keep playground in /docs");
assert.equal(report.perf.homeNoLoginTrap, true, "Home should not link directly to /login");
assert.equal(report.perf.selfHostingHashActivated, true, "/docs#self-hosting should activate #ex-vercel");
assert.equal(report.perf.selfHostingInViewport, true, "/docs#self-hosting should remain scrolled into viewport after site-data.json hydrates");
assert.equal(report.perf.tabPreservedAfterReanchor, true, "__reanchorHash() must not override manually selected tab");
assert.equal(report.homePicker.macClaudeSafe, true, "macOS Claude Step 2 must run mkdir -p");
assert.equal(report.homePicker.macGrokSafe, true, "macOS Grok Step 2 must isolate Grok and create ~/.grok/skills");
assert.equal(report.homePicker.winGrokSafe, true, "Windows Grok Step 2 must wire .grok\\skills and grok mcp add");
assert.equal(report.homePicker.winCodexSafe, true, "Windows Codex Step 2 must isolate Codex and create dirs");
assert.equal(report.homePicker.agentModeWorks, true, "Let Agent Install mode failed");
assert.ok(report.homePicker.homeMinTouchHeight >= 44, `Home touch target < 44px: ${report.homePicker.homeMinTouchHeight}`);
assert.equal(report.homeMobile.clippedControls.length, 0, `Home mobile topbar clipped: ${JSON.stringify(report.homeMobile.clippedControls)}`);
assert.equal(report.docsMobile.clippedControls.length, 0, `Docs mobile topbar clipped: ${JSON.stringify(report.docsMobile.clippedControls)}`);
assert.equal(report.mobileOverflowPx, 0, "Mobile horizontal overflow detected");
assert.equal(report.perf.hydratedToolsCount, 10, "Expected 10 hydrated MCP tools");
assert.equal(report.perf.hydratedTypesCount, 13, "Expected 13 hydrated activity types");
assert.equal(report.interactions.agentModeActive, true);
assert.equal(report.interactions.blogOmitsDateEnd, true);
assert.equal(report.interactions.ossHasDateEnd, true);
assert.equal(report.interactions.httpBlocked, true);
assert.equal(report.interactions.evtBlocked, true);
assert.equal(report.interactions.secondTabSelected, true);
assert.equal(report.interactions.toggleCheck, true, "Pause/Play field toggle failed");
assert.ok(report.interactions.minTouchHeight >= 44, `Touch target < 44px: ${report.interactions.minTouchHeight}`);
assert.ok(
  report.interactions.syncLabel.includes("Synced live"),
  `Expected live /api/metadata sync to succeed, got: ${report.interactions.syncLabel}`
);
for (const [k, v] of Object.entries(report.interactions.contrastRatios)) {
  assert.ok(v >= 4.5, `WCAG AA contrast fail on ${k}: ${v}:1`);
}
console.error("ALL CHROMIUM EXTERNAL VERIFICATION CHECKS PASSED.");
