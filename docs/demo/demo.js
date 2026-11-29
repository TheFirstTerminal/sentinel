// Live demo: Sentinel's engine (WebAssembly) checks requests typed into the
// page. Nothing is sent anywhere; the check runs in this browser.
(() => {
  const ar = document.documentElement.lang === "ar";
  const T = ar ? {
    loading: "جارٍ تحميل محرّك سنتينل (2.5 MB)…", ready: "جاهز: سنتينل {v} يعمل داخل متصفحك.", failed: "تعذّر تحميل المحرّك في هذا المتصفح. جرّب متصفحًا أحدث.",
    blocked: "محجوب", allowed: "مسموح", score: "النقاط {s} (الحجب من 5)", ml: "رأي نموذج التعلّم الآلي: {p}% هجوم",
    none: "لم تتطابق أي قاعدة.", rule: "القاعدة", where: "الموضع", what: "النص المطابق", check: "افحص",
  } : {
    loading: "Loading Sentinel's engine (2.5 MB)…", ready: "Ready: Sentinel {v} is running in your browser.", failed: "The engine couldn't load in this browser. Try a recent one.",
    blocked: "Blocked", allowed: "Allowed", score: "Score {s} (blocks at 5)", ml: "ML model's opinion: {p}% attack",
    none: "No rule matched.", rule: "Rule", where: "Where", what: "Text that matched", check: "Check",
  };
  const $ = id => document.getElementById(id);
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const status = $("demo-status"), out = $("demo-out"), btn = $("demo-run");

  document.querySelectorAll("[data-ex]").forEach(b => b.addEventListener("click", () => {
    const [m, u, body] = JSON.parse(b.dataset.ex);
    $("demo-method").value = m; $("demo-url").value = u; $("demo-body").value = body || "";
    syncBody(); run();
  }));
  const syncBody = () => { $("demo-bodyrow").hidden = $("demo-method").value === "GET"; };
  $("demo-method").addEventListener("change", syncBody);
  $("demo-form").addEventListener("submit", e => { e.preventDefault(); run(); });

  function run() {
    if (!window.sentinelCheck) return;
    const m = $("demo-method").value, body = m === "GET" ? "" : $("demo-body").value;
    const ct = body.trim().startsWith("{") ? "application/json" : "application/x-www-form-urlencoded";
    // Encode it as a browser would send it (spaces, Arabic, quotes).
    let target = $("demo-url").value.trim();
    // Only characters a URL can't carry are encoded: ../ and %xx stay as typed.
    target = target.replace(/[^\x21-\x7e]|["<>\\^`{|}]/gu, c => encodeURIComponent(c));
    const r = JSON.parse(window.sentinelCheck(m, target, body, ct));
    if (r.error) { out.innerHTML = `<p class="blk">${esc(r.error)}</p>`; return; }
    const all = r.matches.concat((r.prompt || []).map(x => ({ ...x, target: "prompt" })));
    const cards = all.map(x => `<li><span class="rule">${esc(x.rule_id)}</span> ${esc(x.name)}
      <span class="dim">${T.where}: ${esc(x.target)}${x.field ? " · " + esc(x.field) : ""}</span>
      <code>${esc(x.excerpt)}</code></li>`).join("");
    out.innerHTML = `<p class="verdict ${r.blocked ? "blk" : "ok"}">${r.blocked ? "✗ " + T.blocked : "✓ " + T.allowed}</p>
      <p class="dim">${T.score.replace("{s}", r.score)} · ${T.ml.replace("{p}", Math.round(r.ml * 100))}</p>
      ${cards ? `<ul class="hits">${cards}</ul>` : `<p class="dim">${T.none}</p>`}`;
  }

  async function load() {
    status.textContent = T.loading;
    try {
      const go = new Go();
      const res = await fetch("/demo/sentinel.wasm.gz");
      if (!res.ok) throw new Error(res.status);
      let wasm = await res.arrayBuffer();
      // Some hosts already undo the gzip on the way; only unpack if needed.
      if (new Uint8Array(wasm, 0, 2).join() === "31,139")
        wasm = await new Response(new Blob([wasm]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer();
      const { instance } = await WebAssembly.instantiate(wasm, go.importObject);
      window.sentinelReady = () => {
        status.textContent = T.ready.replace("{v}", window.sentinelVersion);
        status.className = "tft-status live"; btn.disabled = false; run();
      };
      go.run(instance);
    } catch (e) {
      status.textContent = T.failed;
    }
  }
  syncBody(); load();
})();
