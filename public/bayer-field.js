// =========================================================================
// Shared Bayer 4x4 Ordered-Dither Drifting Cloud Field + UI Controls
// =========================================================================
(function initBlogBayerField() {
  const host = document.getElementById("listing-field");
  const canvas = document.getElementById("bg-canvas");
  const toggleBtn = document.getElementById("field-toggle");
  const toggleIcon = document.getElementById("field-toggle-icon");
  if (!host || !canvas || !toggleBtn || !toggleIcon) return;

  const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
  const motionKey = "mvp-listing-field-motion";

  const telemetry = {
    renderer: "none",
    rafTicks: 0,
    drawMs: [],
    frameDeltas: [],
    lastFrame: 0,
    forcedHidden: false,
  };
  window.__bgTelemetry = telemetry;

  function readStoredMotion() {
    try {
      const v = localStorage.getItem(motionKey);
      return v === "playing" || v === "paused" ? v : undefined;
    } catch {
      return undefined;
    }
  }
  function writeStoredMotion(v) {
    try {
      if (v) localStorage.setItem(motionKey, v);
      else localStorage.removeItem(motionKey);
    } catch {}
  }

  let userMotion = readStoredMotion();
  if (userMotion && (userMotion === "paused") === mq.matches) {
    userMotion = undefined;
    writeStoredMotion(undefined);
  }

  function isPlaying() {
    if (document.hidden || telemetry.forcedHidden) return false;
    return userMotion ? userMotion === "playing" : !mq.matches;
  }

  function updateToggleButton() {
    const playing = userMotion ? userMotion === "playing" : !mq.matches;
    const label = playing
      ? "Pause background animation"
      : "Play background animation";
    toggleBtn.setAttribute("aria-label", label);
    toggleBtn.setAttribute("title", label);
    toggleIcon.innerHTML = playing
      ? '<rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/>'
      : '<polygon points="7 5 19 12 7 19 7 5"/>';
  }

  let heldWidth = 0;
  let heldHeight = 0;
  function holdHeight() {
    const coarse = window.matchMedia("(pointer: coarse)").matches;
    const tallest = coarse
      ? window.innerWidth > window.innerHeight
        ? Math.min(screen.width, screen.height)
        : Math.max(screen.width, screen.height)
      : 0;
    const next = Math.max(
      window.innerHeight,
      tallest,
      window.innerWidth === heldWidth ? heldHeight : 0
    );
    if (window.innerWidth === heldWidth && next === heldHeight) return false;
    heldWidth = window.innerWidth;
    heldHeight = next;
    host.style.height = heldHeight + "px";
    return true;
  }

  function getCloudScale() {
    const bandHeight = Math.min(Math.max(360, 0.5625 * window.innerWidth), 520);
    return (2.0 * (host.clientHeight || window.innerHeight)) / bandHeight;
  }

  let targetColor = [56 / 255, 189 / 255, 248 / 255]; // MVP Sky Blue
  let currentColor = [56 / 255, 189 / 255, 248 / 255];
  let pointerX = -9999,
    pointerY = -9999;
  let smoothX = -9999,
    smoothY = -9999;
  let pointerActive = 0;
  let smoothActive = 0;
  let elapsedSec = 0;
  let lastTickMs = 0;
  let rafId = 0;

  const gl = canvas.getContext("webgl2", {
    alpha: false,
    antialias: false,
    powerPreference: "low-power",
  });

  let renderFrame = null;
  let resizeRenderer = null;

  if (gl) {
    telemetry.renderer = "webgl2";
    const vsSrc = `#version 300 es
      in vec2 a_pos;
      void main() { gl_Position = vec4(a_pos, 0.0, 1.0); }`;

    const fsSrc = `#version 300 es
      precision mediump float;
      uniform vec2 u_res;
      uniform float u_cell;
      uniform float u_scale;
      uniform float u_time;
      uniform vec2 u_pointer;
      uniform float u_pointerActive;
      uniform vec3 u_bg;
      uniform vec3 u_ink;
      out vec4 fragColor;

      const float BAYER[16] = float[16](
         0.0,  8.0,  2.0, 10.0,
        12.0,  4.0, 14.0,  6.0,
         3.0, 11.0,  1.0,  9.0,
        15.0,  7.0, 13.0,  5.0
      );

      float hash(vec2 p) {
        return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453123);
      }

      float vnoise(vec2 p) {
        vec2 i = floor(p);
        vec2 f = fract(p);
        vec2 u = f * f * (3.0 - 2.0 * f);
        float a = hash(i);
        float b = hash(i + vec2(1.0, 0.0));
        float c = hash(i + vec2(0.0, 1.0));
        float d = hash(i + vec2(1.0, 1.0));
        return mix(mix(a, b, u.x), mix(c, d, u.x), u.y);
      }

      float fbm(vec2 p) {
        float v = 0.0;
        float a = 0.54;
        mat2 rot = mat2(0.80, -0.60, 0.60, 0.80);
        for (int i = 0; i < 4; i++) {
          v += a * vnoise(p);
          p = rot * p * 2.02 + vec2(17.3, 9.2);
          a *= 0.5;
        }
        return v;
      }

      void main() {
        vec2 frag = vec2(gl_FragCoord.x, u_res.y - gl_FragCoord.y);
        vec2 cellIdx = floor(frag / u_cell);
        vec2 cellCenter = (cellIdx + 0.5) * u_cell;
        vec2 cellLocal = fract(frag / u_cell);

        float inCell = step(0.14, cellLocal.x) * step(cellLocal.x, 0.88)
                     * step(0.14, cellLocal.y) * step(cellLocal.y, 0.88);

        vec2 uv = cellCenter / u_res.y;
        vec2 driftVec = vec2(u_time * 0.036, -u_time * 0.021);
        float n1 = fbm(uv * u_scale + driftVec);
        float n2 = fbm(uv * (u_scale * 1.65) - driftVec * 0.72 + vec2(n1 * 0.85));
        float cloud = smoothstep(0.32, 0.80, n1 * 0.62 + n2 * 0.38);

        float distPx = length(cellCenter - u_pointer);
        float lanternRadius = max(u_res.x, u_res.y) * 0.16;
        float lantern = exp(-(distPx * distPx) / (2.0 * lanternRadius * lanternRadius)) * u_pointerActive;

        float density = clamp(cloud * 0.52 + lantern * (0.48 + cloud * 0.32), 0.0, 1.0);

        int bx = int(mod(cellIdx.x, 4.0));
        int by = int(mod(cellIdx.y, 4.0));
        float threshold = (BAYER[by * 4 + bx] + 0.5) / 16.0;

        float lit = step(threshold, density) * inCell;
        float alpha = mix(0.24, 0.76, clamp(lantern * 1.15 + cloud * 0.35, 0.0, 1.0));
        vec3 col = mix(u_bg, u_ink, lit * alpha);
        fragColor = vec4(col, 1.0);
      }`;

    function compile(type, src) {
      const s = gl.createShader(type);
      gl.shaderSource(s, src);
      gl.compileShader(s);
      return s;
    }
    const prog = gl.createProgram();
    gl.attachShader(prog, compile(gl.VERTEX_SHADER, vsSrc));
    gl.attachShader(prog, compile(gl.FRAGMENT_SHADER, fsSrc));
    gl.linkProgram(prog);
    gl.useProgram(prog);

    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(
      gl.ARRAY_BUFFER,
      new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]),
      gl.STATIC_DRAW
    );
    const posLoc = gl.getAttribLocation(prog, "a_pos");
    gl.enableVertexAttribArray(posLoc);
    gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, 0, 0);

    const uRes = gl.getUniformLocation(prog, "u_res");
    const uCell = gl.getUniformLocation(prog, "u_cell");
    const uScale = gl.getUniformLocation(prog, "u_scale");
    const uTime = gl.getUniformLocation(prog, "u_time");
    const uPointer = gl.getUniformLocation(prog, "u_pointer");
    const uPointerActive = gl.getUniformLocation(prog, "u_pointerActive");
    const uBg = gl.getUniformLocation(prog, "u_bg");
    const uInk = gl.getUniformLocation(prog, "u_ink");

    let dpr = 1;
    resizeRenderer = () => {
      dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      canvas.width = Math.max(1, Math.floor(host.clientWidth * dpr));
      canvas.height = Math.max(1, Math.floor(host.clientHeight * dpr));
      gl.viewport(0, 0, canvas.width, canvas.height);
    };

    renderFrame = () => {
      gl.uniform2f(uRes, canvas.width, canvas.height);
      gl.uniform1f(uCell, 5.0 * dpr);
      gl.uniform1f(uScale, getCloudScale());
      gl.uniform1f(uTime, elapsedSec);
      gl.uniform2f(uPointer, smoothX * dpr, smoothY * dpr);
      gl.uniform1f(uPointerActive, smoothActive);
      gl.uniform3f(uBg, 6 / 255, 10 / 255, 19 / 255);
      gl.uniform3f(uInk, currentColor[0], currentColor[1], currentColor[2]);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    };
  } else {
    telemetry.renderer = "canvas2d";
    const ctx = canvas.getContext("2d");
    const bayer = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];
    let w = 0,
      h = 0;
    resizeRenderer = () => {
      w = host.clientWidth || window.innerWidth;
      h = host.clientHeight || window.innerHeight;
      canvas.width = w;
      canvas.height = h;
    };
    renderFrame = () => {
      ctx.fillStyle = "#060a13";
      ctx.fillRect(0, 0, w, h);
      const r = Math.round(currentColor[0] * 255);
      const g = Math.round(currentColor[1] * 255);
      const b = Math.round(currentColor[2] * 255);
      ctx.fillStyle = "rgba(" + r + "," + g + "," + b + ",0.32)";
      const cell = 6;
      for (let y = 0; y < h; y += cell) {
        const by = (Math.floor(y / cell) & 3) * 4;
        for (let x = 0; x < w; x += cell) {
          const bx = Math.floor(x / cell) & 3;
          const n =
            0.5 +
            0.5 *
              Math.sin(x * 0.008 + elapsedSec * 0.4) *
              Math.cos(y * 0.008 - elapsedSec * 0.25);
          const dx = x - smoothX;
          const dy = y - smoothY;
          const lantern = smoothActive * Math.exp(-(dx * dx + dy * dy) / 36000);
          const d = Math.min(1, n * 0.48 + lantern * 0.55);
          if (d > (bayer[by + bx] + 0.5) / 16) {
            ctx.fillRect(x + 1, y + 1, cell - 2, cell - 2);
          }
        }
      }
    };
  }

  function tick(now) {
    if (!isPlaying()) {
      rafId = 0;
      return;
    }
    telemetry.rafTicks++;
    if (telemetry.lastFrame) {
      telemetry.frameDeltas.push(now - telemetry.lastFrame);
      if (telemetry.frameDeltas.length > 180) telemetry.frameDeltas.shift();
    }
    telemetry.lastFrame = now;

    const dtSec = lastTickMs
      ? Math.min(0.05, (now - lastTickMs) / 1000)
      : 0.016;
    lastTickMs = now;
    elapsedSec += dtSec;

    const t0 = performance.now();
    if (pointerActive > 0) {
      if (smoothX < -5000) {
        smoothX = pointerX;
        smoothY = pointerY;
      } else {
        smoothX += (pointerX - smoothX) * 0.14;
        smoothY += (pointerY - smoothY) * 0.14;
      }
    }
    smoothActive += (pointerActive - smoothActive) * 0.1;
    for (let i = 0; i < 3; i++) {
      currentColor[i] += (targetColor[i] - currentColor[i]) * 0.08;
    }

    renderFrame();
    const drawDt = performance.now() - t0;
    telemetry.drawMs.push(drawDt);
    if (telemetry.drawMs.length > 180) telemetry.drawMs.shift();
    rafId = requestAnimationFrame(tick);
  }

  function syncRun() {
    updateToggleButton();
    if (!isPlaying()) {
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
      for (let i = 0; i < 3; i++) currentColor[i] = targetColor[i];
      renderFrame();
    } else if (!rafId) {
      telemetry.lastFrame = 0;
      lastTickMs = 0;
      rafId = requestAnimationFrame(tick);
    }
  }

  toggleBtn.addEventListener("click", () => {
    const currentlyPlaying = userMotion ? userMotion === "playing" : !mq.matches;
    const next = currentlyPlaying ? "paused" : "playing";
    const systemPlays = !mq.matches;
    userMotion = (next === "playing") === systemPlays ? undefined : next;
    writeStoredMotion(userMotion);
    syncRun();
  });

  mq.addEventListener("change", () => {
    userMotion = undefined;
    writeStoredMotion(undefined);
    syncRun();
  });
  document.addEventListener("visibilitychange", syncRun);

  window.addEventListener(
    "pointermove",
    (e) => {
      pointerX = e.clientX;
      pointerY = e.clientY;
      pointerActive = 1;
    },
    { passive: true }
  );
  window.addEventListener("pointerleave", () => {
    pointerActive = 0;
  });
  window.addEventListener(
    "resize",
    () => {
      if (holdHeight()) {
        resizeRenderer();
        if (!isPlaying()) renderFrame();
      }
    },
    { passive: true }
  );

  window.__setBgMode = function (mode) {
    targetColor =
      mode === "agent"
        ? [52 / 255, 211 / 255, 153 / 255]
        : [56 / 255, 189 / 255, 248 / 255];
    if (!isPlaying()) {
      for (let i = 0; i < 3; i++) currentColor[i] = targetColor[i];
      renderFrame();
    }
  };
  window.__syncBgRun = syncRun;

  holdHeight();
  resizeRenderer();
  syncRun();
})();

// =========================================================================
// Shared UI Controls: Origin Substitution, Human/Agent Mode, Tabs & Copy
// =========================================================================
(function initUiControls() {
  const origin =
    window.location.origin && window.location.origin.startsWith("http")
      ? window.location.origin
      : "https://mvp.jorgeasaur.us";
  document.querySelectorAll("[data-origin-url]").forEach((el) => {
    el.textContent = origin;
  });

  function setMode(mode, pushUrl) {
    const normalized = mode === "agent" ? "agent" : "human";
    document.documentElement.setAttribute("data-mode", normalized);
    document.querySelectorAll("[data-set-mode]").forEach((btn) => {
      if (btn.hasAttribute("aria-pressed")) {
        btn.setAttribute(
          "aria-pressed",
          String(btn.dataset.setMode === normalized)
        );
      }
    });
    if (window.__setBgMode) window.__setBgMode(normalized);
    if (pushUrl) {
      const url = new URL(window.location.href);
      if (normalized === "agent") url.searchParams.set("mode", "agent");
      else url.searchParams.delete("mode");
      window.history.replaceState(null, "", url.toString());
    }
  }

  const initialMode = new URLSearchParams(window.location.search).get("mode");
  setMode(initialMode === "agent" ? "agent" : "human", false);

  document.querySelectorAll("[data-set-mode]").forEach((btn) => {
    btn.addEventListener("click", () => setMode(btn.dataset.setMode, true));
  });

  let userSelectedTab = false;
  let isProgrammaticTabSwitch = false;
  document.querySelectorAll("[data-tabs]").forEach((tablist) => {
    const buttons = Array.from(tablist.querySelectorAll("[role='tab']"));
    function activate(btn, fromUser) {
      if (fromUser && !isProgrammaticTabSwitch) userSelectedTab = true;
      buttons.forEach((b) => {
        const active = b === btn;
        b.setAttribute("aria-selected", String(active));
        const panel = document.getElementById(b.dataset.target);
        if (panel) panel.classList.toggle("active", active);
      });
    }
    buttons.forEach((btn, idx) => {
      btn.addEventListener("click", () => activate(btn, true));
      btn.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight") {
          const next = buttons[(idx + 1) % buttons.length];
          next.focus();
          activate(next, true);
        } else if (e.key === "ArrowLeft") {
          const prev = buttons[(idx - 1 + buttons.length) % buttons.length];
          prev.focus();
          activate(prev, true);
        }
      });
    });
  });

  let userScrolledAway = false;
  let expectedScrollY = null;
  let isHydrating = false;
  let hydrationDone = false;

  window.addEventListener(
    "scroll",
    () => {
      if (isHydrating || hydrationDone || expectedScrollY === null) return;
      if (Math.abs(window.scrollY - expectedScrollY) > 4) {
        userScrolledAway = true;
      }
    },
    { passive: true }
  );

  function findHashTarget() {
    const hash = window.location.hash.replace(/^#/, "");
    if (!hash) return null;
    const panel = document.querySelector(
      '.tab-panel[id="' + CSS.escape(hash) + '"], .tab-panel[data-hash="' + CSS.escape(hash) + '"]'
    );
    if (!panel || !panel.id) return null;
    const btn = document.querySelector('[role="tab"][data-target="' + CSS.escape(panel.id) + '"]');
    return btn ? { panel, btn } : null;
  }

  function scrollToTarget(panel, behavior) {
    const sheet = panel.closest(".sheet") || panel;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const resolvedBehavior = reduced || !hydrationDone ? "instant" : behavior;
    sheet.scrollIntoView({ behavior: resolvedBehavior, block: "start" });
    expectedScrollY = resolvedBehavior === "instant" ? window.scrollY : null;
  }

  function activateTabFromHash(opts) {
    const options = opts || {};
    const target = findHashTarget();
    if (!target) return false;
    if (target.btn.getAttribute("aria-selected") !== "true") {
      isProgrammaticTabSwitch = true;
      try {
        target.btn.click();
      } finally {
        isProgrammaticTabSwitch = false;
      }
    }
    scrollToTarget(target.panel, options.behavior || "instant");
    return true;
  }

  window.__withHashHydration = function (renderFn) {
    if (expectedScrollY !== null && Math.abs(window.scrollY - expectedScrollY) > 4) {
      userScrolledAway = true;
    }
    isHydrating = true;
    try {
      renderFn();
      if (!userScrolledAway && !userSelectedTab) {
        const target = findHashTarget();
        if (target && target.panel.classList.contains("active")) {
          scrollToTarget(target.panel, "instant");
        }
      }
    } finally {
      hydrationDone = true;
      requestAnimationFrame(() => {
        isHydrating = false;
      });
    }
  };

  window.__reanchorHash = function () {
    if (expectedScrollY !== null && Math.abs(window.scrollY - expectedScrollY) > 4) {
      userScrolledAway = true;
    }
    if (userScrolledAway || userSelectedTab) return false;
    const target = findHashTarget();
    if (!target || !target.panel.classList.contains("active")) return false;
    scrollToTarget(target.panel, "instant");
    return true;
  };

  activateTabFromHash({ behavior: "instant" });
  window.addEventListener("hashchange", () => {
    userScrolledAway = false;
    userSelectedTab = false;
    activateTabFromHash({ behavior: hydrationDone ? "smooth" : "instant" });
  });

  document.addEventListener("click", async (e) => {
    const btn = e.target.closest(".copy-btn");
    if (!btn) return;
    const wrap = btn.closest(".code-wrap");
    const pre = wrap ? wrap.querySelector("pre") : null;
    if (!pre) return;
    try {
      await navigator.clipboard.writeText(pre.innerText.trim());
      btn.textContent = "Copied";
      setTimeout(() => {
        btn.textContent = "Copy";
      }, 1400);
    } catch {
      btn.textContent = "Select & Copy";
    }
  });
})();
