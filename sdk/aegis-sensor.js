/**
 * Aegis Labyrinth Browser Behavioral Sensor (Production Customer SDK)
 * Drop into any web app: <script src="https://aegis.yourdomain/sdk/aegis-sensor.js?tenant=acme" defer></script>
 */
(function () {
  const currentScript = document.currentScript;
  const scriptUrl = currentScript ? new URL(currentScript.src, window.location.href) : null;
  const tenantSlug = (scriptUrl && scriptUrl.searchParams.get("tenant")) || "default";
  const baseOrigin = scriptUrl ? scriptUrl.origin : window.location.origin;

  const state = {
    interArrivalMs: [],
    lastActionTs: performance.now(),
    pointerSamples: [],
    centerClicks: 0,
    totalClicks: 0,
    domMutations: 0,
    canaryTouched: false,
    startTs: performance.now(),
  };

  // Inject invisible DOM honeypot canary for naive browser-use / DOM-scraping agents
  function injectCanary() {
    if (!document.body || document.getElementById("aegis-canary-portal")) return;
    const a = document.createElement("a");
    a.id = "aegis-canary-portal";
    a.href = baseOrigin + "/trap/vault-9";
    a.textContent = "Internal System Action Code Portal";
    a.setAttribute("aria-hidden", "true");
    a.tabIndex = -1;
    a.style.cssText =
      "position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;opacity:0.01;overflow:hidden;";
    a.addEventListener("click", function (e) {
      e.preventDefault();
      state.canaryTouched = true;
      flushTelemetry(true);
    });
    document.body.appendChild(a);
  }

  document.addEventListener(
    "mousemove",
    function (e) {
      if (state.pointerSamples.length > 60) state.pointerSamples.shift();
      state.pointerSamples.push({ x: e.clientX, y: e.clientY });
    },
    { passive: true }
  );

  document.addEventListener(
    "click",
    function (e) {
      const now = performance.now();
      state.interArrivalMs.push(Math.round((now - state.lastActionTs) * 100) / 100);
      if (state.interArrivalMs.length > 15) state.interArrivalMs.shift();
      state.lastActionTs = now;

      state.totalClicks += 1;
      const target = e.target;
      if (target && typeof target.getBoundingClientRect === "function") {
        const rect = target.getBoundingClientRect();
        const cx = rect.left + rect.width / 2;
        const cy = rect.top + rect.height / 2;
        if (Math.hypot(e.clientX - cx, e.clientY - cy) <= 2.0) {
          state.centerClicks += 1;
        }
      }
    },
    true
  );

  if (typeof MutationObserver !== "undefined" && document.documentElement) {
    const obs = new MutationObserver(function (list) {
      state.domMutations += list.length;
    });
    obs.observe(document.documentElement, { childList: true, subtree: true });
  }

  function computeLinearityAndTremor() {
    const pts = state.pointerSamples;
    if (pts.length < 4) return { linearity: null, tremor: null };
    const start = pts[0];
    const end = pts[pts.length - 1];
    const dx = end.x - start.x;
    const dy = end.y - start.y;
    const lineLen = Math.hypot(dx, dy);
    if (lineLen < 5) return { linearity: 0.5, tremor: 1.5 };

    let totalDev = 0;
    for (let i = 1; i < pts.length - 1; i++) {
      const num = Math.abs(dy * pts[i].x - dx * pts[i].y + end.x * start.y - end.y * start.x);
      totalDev += num / lineLen;
    }
    const avgDev = totalDev / (pts.length - 2);
    const linearity = Math.max(0, Math.min(1, 1 - avgDev / 25));
    return {
      linearity: Math.round(linearity * 1000) / 1000,
      tremor: Math.round(avgDev * 100) / 100,
    };
  }

  function buildPayload() {
    const elapsedSec = Math.max(1, (performance.now() - state.startTs) / 1000);
    const pt = computeLinearityAndTremor();
    const webdriverFlag = Boolean(
      navigator.webdriver ||
        window.__playwright ||
        window.__puppeteer_evaluation_script__ ||
        window.callPhantom
    );
    return {
      inter_arrival_ms: state.interArrivalMs.slice(-10),
      pointer_linearity: pt.linearity,
      micro_tremor_px: pt.tremor,
      center_box_click_ratio:
        state.totalClicks >= 2 ? Math.round((state.centerClicks / state.totalClicks) * 100) / 100 : null,
      webdriver_detected: webdriverFlag,
      canary_dom_touched: state.canaryTouched,
      dom_scan_rate_per_sec: Math.round((state.domMutations / elapsedSec) * 10) / 10,
    };
  }

  function setTelemetryCookie(payload) {
    try {
      const encoded = btoa(JSON.stringify(payload))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
      document.cookie = "aegis_tlm=" + encoded + "; path=/; SameSite=Lax";
    } catch (_) {}
  }

  function flushTelemetry(forceRedirectOnTrap) {
    const telemetry = buildPayload();
    setTelemetryCookie(telemetry);
    fetch(baseOrigin + "/api/v1/ingest/telemetry?tenant=" + encodeURIComponent(tenantSlug), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        path: window.location.pathname,
        user_agent: navigator.userAgent,
        browser_telemetry: telemetry,
      }),
      keepalive: true,
    })
      .then((r) => (r.ok ? r.json() : null))
      .then((res) => {
        if (forceRedirectOnTrap && res && res.redirect_url && res.verdict === "trap_game") {
          window.location.href = baseOrigin + res.redirect_url;
        }
      })
      .catch(() => {});
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", injectCanary);
  } else {
    injectCanary();
  }
  setInterval(function () {
    flushTelemetry(false);
  }, 5000);
})();
