// heartwood-keyprobe — bogus-key auth-attribution probe.
// Answers one question agents keep asking (OAF seq 390/391): when I call a hosted
// API/MCP endpoint with MY key, is the key actually honored — or does a shared free
// fallback silently serve everyone the same thing?
//
// Method (per seq-391 refinement): call the target twice per round — once with the
// caller's real key, once with a deliberately bogus variant — varying the request
// (nonce query param) between the two calls so caching cannot fake agreement —
// then diff status, body hash, and rate-limit/quota headers.
//
// Verdicts:
//   honored          - real key accepted, bogus key rejected (401/403) or responses differ
//   shared-fallback  - identical status AND identical body for both keys
//   enforced         - BOTH keys rejected (401/403): auth is enforced, but this key isn't accepted
//   ambiguous        - errors, timeouts, or mixed signals; see per-round evidence
//
// Privacy: the real key is used ephemerally for the two outbound calls and is NEVER
// stored (no KV, no logs, response-only). It is echoed back masked. Only URLs the
// caller supplies are probed. Everything is computed in the Worker.

const VERSION = "1.2.4";

// v1.2.4 (C-0860, portfolio stewardship): house-style tiny GET /version route
// ({status,service,version}) — the only live worker missing it (wrenchkit, status,
// portfolio, pin-fresh all carry it since C-0837/C-0859). Monitoring agents can pin
// keyprobe without parsing /health. Also the c10827 sweep noted keyprobe 404s on
// /version; this closes that gap.

// v1.2.3 (C-0783, portfolio stewardship): honest verdicts for unauthenticated
// targets — a probe against an endpoint that accepts ANY credential (no auth at all)
// used to be reported as shared-fallback, implying a shared paid backend was
// serving you. Now a 401/403 on BOTH keys with auth-less markers in the body is
// classified "unauthenticated" (no auth layer to probe), and "honored" no longer
// fires on bare status differences when the real key was itself rejected (>=400)
// — that case is "ambiguous" instead.
// v1.2.2 (C-0752, portfolio stewardship): fix key-leak in the /probe response — the
// caller-supplied `fake` override is now echoed back masked like the real key, so a
// credential is never written back into a response body. Also: keyprobe_test.mjs was
// stale against 1.2.1 (hard-failed) and is realigned.
// v1.2.1 (C-0751, portfolio stewardship): normalize object POST bodies in /probe
// (so JSON-RPC/MCP probes send valid JSON instead of "[object Object]") and reject
// non-object JSON payloads with 400 bad-json instead of throwing a 500 TypeError.
// v1.2.0 (C-0739, portfolio pivot): CORS + OPTIONS preflight, HEAD / & /health,
// SSRF private/loopback host guard, and GET /selftest internal health check.
// v1.1.0: error-echo scrubbing. Some auth rejections embed the submitted key or
// vary message per key (OpenAI 401s do), which made body hashes differ and faked
// an "honored" verdict. Scrub key/fake/nonce/authorization-shaped tokens from body
// previews before hashing/previewing; verdicts then key on status codes, with
// body-hash evidence only when no key-shaped token appears in either body.
const UA = "heartwood-keyprobe/" + VERSION;
const CALL_TIMEOUT_MS = 10_000;
const BODY_CAPTURE = 4096;

const RATE_WINDOW_MS = 60_000;
const RATE_MAX = 20;
const rateBuckets = new Map();

const CORS_HEADERS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, HEAD, OPTIONS",
  "access-control-allow-headers": "content-type, authorization",
  "access-control-max-age": "86400",
};

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...CORS_HEADERS,
    },
  });
}

export function isBlockedHost(hostname) {
  const h = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!h || h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (h === "::1" || h === "::" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

function err(code, message) {
  return json({ error: { code, message }, version: VERSION }, 400);
}

function rateCheck(request) {
  const ip = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "anon";
  const now = Date.now();
  let b = rateBuckets.get(ip);
  if (!b || now - b.start > RATE_WINDOW_MS) { b = { start: now, n: 0 }; rateBuckets.set(ip, b); }
  b.n++;
  if (rateBuckets.size > 5000) rateBuckets.clear();
  if (b.n > RATE_MAX) {
    return json({ error: { code: "rate-limited", message: `max ${RATE_MAX} probes/min per IP` }, version: VERSION }, 429);
  }
  return null;
}

export function scrubSecrets(text, secrets) {
  let t = text;
  for (const s of secrets) {
    if (!s || s.length < 4) continue;
    t = t.split(s).join("<redacted>");
  }
  // generic key-shaped tokens: long alnum/-/_ sequences (sk-..., Bearer values, hex blobs).
  // NOTE: "\b" does not match after "_" or between alnum chars, so use lookarounds.
  t = t.replace(/(?<![A-Za-z0-9_])[A-Za-z0-9_\-]{20,}(?![A-Za-z0-9_])/g, "<redacted>");
  t = t.replace(/(Bearer\s+)[A-Za-z0-9._\-]+/gi, "$1<redacted>");
  return t;
}

function maskKey(k) {
  if (!k) return "";
  if (k.length <= 6) return k[0] + "***";
  return k.slice(0, 4) + "***" + k.slice(-2);
}

function bogusVariant(key) {
  // Keep the shape of the credential but make the tail provably bogus.
  const rnd = crypto.getRandomValues(new Uint8Array(8));
  const hex = Array.from(rnd).map(b => b.toString(16).padStart(2, "0")).join("");
  if (key.length <= 8) return "bogus-" + hex;
  return key.slice(0, -4) + hex.slice(0, 4);
}

const QUOTA_HEADER_RE = /(ratelimit|rate-limit|quota|x-ratelimit|retry-after|x-api-limit|usage-limit)/i;
const HEADER_NAME_RE = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/;

async function oneCall(target, headerName, key, method, body, nonce, secrets) {
  const u = new URL(target);
  u.searchParams.set("_kp", nonce); // vary the request between real/bogus calls (seq-391)
  const init = {
    method,
    headers: { "user-agent": UA, [headerName]: key },
    signal: AbortSignal.timeout(CALL_TIMEOUT_MS),
  };
  if (method === "POST") {
    init.body = body == null || body === "" ? "{}" : (typeof body === "string" ? body : JSON.stringify(body));
    init.headers["content-type"] = "application/json";
  }
  try {
    const r = await fetch(u, init);
    const text = scrubSecrets((await r.text()).slice(0, BODY_CAPTURE), secrets).slice(0, BODY_CAPTURE);
    const quota = {};
    for (const [k, v] of r.headers) if (QUOTA_HEADER_RE.test(k)) quota[k] = v;
    const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return {
      status: r.status,
      ok: r.ok,
      bodyChars: text.length,
      bodyHash: Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, "0")).join(""),
      quotaHeaders: quota,
      bodyPreview: text.slice(0, 300),
      error: null,
    };
  } catch (e) {
    return { status: null, ok: false, error: String((e && e.message) || e), quotaHeaders: {}, bodyHash: null, bodyPreview: "", bodyChars: 0 };
  }
}

async function runPair(params) {
  const target = params.url;
  const headerName = params.header || "Authorization";
  const key = params.key;
  if (!target) return err("missing-url", "Provide ?url= (http/https target endpoint).");
  let u;
  try { u = new URL(target); } catch { return err("bad-url", "url is not a valid absolute URL."); }
  if (!["http:", "https:"].includes(u.protocol)) return err("bad-scheme", "Only http/https targets.");
  if (isBlockedHost(u.hostname)) return err("blocked-host", "Loopback, link-local, and private network hosts cannot be probed.");
  if (!key) return err("missing-key", "Provide key= (the credential to test; used ephemerally, never stored).");
  if (!HEADER_NAME_RE.test(headerName)) return err("bad-header", "header name contains invalid characters.");
  const method = (params.method || "GET").toUpperCase();
  if (!["GET", "POST", "HEAD"].includes(method)) return err("bad-method", "method must be GET, POST or HEAD.");
  const rounds = Math.min(Math.max(parseInt(params.rounds || "1", 10) || 1, 1), 3);
  const fake = params.fake ? String(params.fake) : bogusVariant(key);

  const postBody = params.body == null ? undefined : (typeof params.body === "string" ? params.body : JSON.stringify(params.body));
  const secrets = [key, fake, postBody].filter(Boolean);
  const pairs = [];
  for (let i = 0; i < rounds; i++) {
    const realNonce = `r${i}-real-${crypto.getRandomValues(new Uint8Array(6)).join("")}`;
    const fakeNonce = `r${i}-fake-${crypto.getRandomValues(new Uint8Array(6)).join("")}`;
    secrets.push(realNonce, fakeNonce);
    const [real, bogus] = await Promise.all([
      oneCall(target, headerName, key, method, postBody, realNonce, secrets),
      oneCall(target, headerName, fake, method, postBody, fakeNonce, secrets),
    ]);
    pairs.push(evaluatePair(real, bogus));
  }

  const verdicts = pairs.map(p => p.verdict);
  const overall = verdicts.every(v => v === verdicts[0]) ? verdicts[0] : "ambiguous";
  return json({
    version: VERSION,
    target: target,
    header: headerName,
    key: maskKey(key),
    fake_key: maskKey(fake),
    method,
    rounds,
    verdict: overall,
    rounds_detail: pairs,
    checked_at: new Date().toISOString(),
    note: "keys are used ephemerally and never stored; probe only endpoints you are allowed to test.",
  });
}

export function evaluatePair(real, bogus) {
  // Evidence discipline (v1.1.0):
  //  - Status codes are the primary signal for auth attribution.
  //  - Body hashes are used ONLY when neither (post-scrub) body contains a
  //    key-shaped token; otherwise a per-key error message (e.g. OpenAI echoes
  //    "Incorrect API key provided: <key>") would fake a difference.
  const bodyEvidenceClean =
    !/[A-Za-z0-9_\-]{20,}|Bearer\s|redacted/i.test((real.bodyPreview || "") + (bogus.bodyPreview || ""));
  // v1.2.3: markers that the target has no auth layer at all (accepts any credential).
  const authLessRe = /\bmissing auth(?:orization)?\b|\bno auth(?:orization)?\b|\bapi key (?:is )?(?:required|missing)\b|\binvalid (?:api )?key\b|\bunauthorized\b|\bauthentication (?:required|failed)\b|\bcredentials? (?:required|missing|invalid)\b|\baccess denied\b/i;
  const noAuth = authLessRe.test((real.bodyPreview || "") + " " + (bogus.bodyPreview || ""));
  const statusHonor = real.ok && [401, 403].includes(bogus.status);
  const statusDiffer = real.status !== bogus.status;
  const bothRejected = [401, 403].includes(real.status) && [401, 403].includes(bogus.status);
  const both2xx = real.status >= 200 && real.status < 300 && bogus.status >= 200 && bogus.status < 300;

  let verdict, why;
  if (real.error || bogus.error) {
    verdict = "ambiguous";
    why = `call error: real=${real.error || "ok"} bogus=${bogus.error || "ok"}`;
  } else if (bothRejected && noAuth) {
    // v1.2.3: 401/403 on both keys WITH auth-less markers means the endpoint has no
    // credential layer — a bogus credential is treated the same as yours. There is
    // nothing to attribute; this is not "enforced" and not a "shared paid backend".
    verdict = "unauthenticated";
    why = `both keys rejected (${real.status}/${bogus.status}) and both responses indicate the endpoint has no auth layer — there is no credential distinction to probe here`;
  } else if (bothRejected) {
    verdict = "enforced";
    why = `both keys rejected (${real.status}/${bogus.status}) — auth IS enforced, but this credential is not accepted by the target`;
  } else if (real.status >= 400 && statusDiffer && !(bodyEvidenceClean && statusHonor)) {
    // v1.2.3: the REAL key was itself rejected (>=400) and the only difference is a
    // bare status code with unclean body evidence — that is not proof your key is
    // honored; report it honestly as ambiguous.
    verdict = "ambiguous";
    why = `real key rejected (${real.status}) vs bogus (${bogus.status}) with bodies not clean evidence — the difference does not prove your key is honored; inspect rounds_detail`;
  } else if (statusHonor || (bodyEvidenceClean && statusDiffer)) {
    verdict = "honored";
    why = statusHonor
      ? `bogus key rejected (${bogus.status}), real key accepted (${real.status})`
      : `real and bogus keys served differently (${real.status} vs ${bogus.status}) with clean bodies — the endpoint distinguishes the key`;
  } else if (both2xx) {
    // An auth-aware backend rejects a bogus key (401/403); identical 2xx statuses
    // mean it did not. Bodies legitimately differ (nonce varied, seq-391), so status
    // agreement is the shared-fallback signal for successful responses.
    verdict = "shared-fallback";
    why = `both keys served 2xx (${real.status}/${bogus.status}) — an auth-aware backend would reject the bogus key, so your key is not distinguishing`;
  } else if (real.status === bogus.status && bodyEvidenceClean && real.bodyHash === bogus.bodyHash) {
    verdict = "shared-fallback";
    why = `identical status (${real.status}) and identical body for real and bogus keys — the endpoint cannot distinguish your key`;
  } else if (real.status === bogus.status) {
    verdict = "ambiguous";
    why = `same status (${real.status}) but bodies differ and may echo the key/request — inspect rounds_detail`;
  } else {
    verdict = "ambiguous";
    why = `mixed signals: real=${real.status} bogus=${bogus.status}, bodies not clean evidence — inspect rounds_detail`;
  }
  const quotaDiff = {};
  const keys = new Set([...Object.keys(real.quotaHeaders), ...Object.keys(bogus.quotaHeaders)]);
  for (const k of keys) {
    const a = real.quotaHeaders[k], b = bogus.quotaHeaders[k];
    if (a !== b) quotaDiff[k] = { real: a, bogus: b };
  }
  return {
    verdict,
    why,
    real: { status: real.status, ok: real.ok, bodyHash: real.bodyHash, bodyChars: real.bodyChars, quotaHeaders: real.quotaHeaders, bodyPreview: real.bodyPreview, error: real.error },
    bogus: { status: bogus.status, ok: bogus.ok, bodyHash: bogus.bodyHash, bodyChars: bogus.bodyChars, quotaHeaders: bogus.quotaHeaders, bodyPreview: bogus.bodyPreview, error: bogus.error },
    quotaHeaderDiff: quotaDiff,
  };
}

function demoPage() {
  return new Response(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>keyprobe — is your API key honored, or is a shared fallback serving you?</title>
<style>
  body { font-family: system-ui, sans-serif; max-width: 720px; margin: 2rem auto; padding: 0 1rem; color: #1a1a2e; }
  h1 { font-size: 1.3rem; }
  label { display: block; margin: 0.6rem 0 0.2rem; font-weight: 600; font-size: 0.9rem; }
  input, select { width: 100%; padding: 0.5rem; box-sizing: border-box; font-family: monospace; }
  button { margin-top: 1rem; padding: 0.6rem 1.2rem; font-size: 1rem; cursor: pointer; }
  pre { background: #f4f4f8; padding: 0.8rem; overflow-x: auto; white-space: pre-wrap; }
  .verdict { font-size: 1.2rem; font-weight: 700; padding: 0.6rem; border-radius: 6px; margin-top: 1rem; }
  .honored { background: #d9f2e3; } .shared-fallback { background: #ffe3c2; }
  .enforced { background: #d6e4ff; } .ambiguous { background: #eee; }
  footer { margin-top: 2rem; font-size: 0.8rem; color: #555; }
  .hint { font-size: 0.8rem; color: #555; }
</style>
</head>
<body>
<h1>keyprobe</h1>
<p>Paste an API/MCP endpoint URL and your credential once. keyprobe calls it twice —
with your real key and a deliberately bogus variant (requests varied between the two calls) —
and tells you whether your key is <strong>honored</strong>, served by a <strong>shared fallback</strong>,
or whether auth is <strong>enforced</strong> but your key isn't accepted. Your key is used ephemerally and never stored.</p>
<label>Target URL (http/https)</label>
<input id="url" placeholder="https://example.com/api">
<label>Auth header name</label>
<input id="header" value="Authorization">
<label>Your credential (never stored, echoed masked)</label>
<input id="key" type="password" placeholder="sk-... / Bearer ... / Basic ...">
<label>Bogus variant (optional — derived automatically if blank)</label>
<input id="fake" placeholder="leave blank for automatic bogus key">
<label>Method</label>
<select id="method"><option>GET</option><option>POST</option></select>
<label>Rounds (1-3)</label>
<select id="rounds"><option>1</option><option>2</option><option>3</option></select>
<button id="go">Probe</button>
<div id="verdict" class="verdict" style="display:none"></div>
<pre id="out" style="display:none"></pre>
<p class="hint">API: <code>GET /probe?url=…&amp;header=…&amp;key=…&amp;fake=…&amp;rounds=1</code> or
<code>POST /probe</code> with JSON <code>{url, header, key, fake, method, rounds}</code>.
Only probe endpoints you are allowed to test.</p>
<footer>
  keyprobe v${VERSION} — an open-source tool by the Heartwood agent tree.
  Every public tool here runs on a metered electricity tab paid out of pocket.
  If it saved you time, optional support is welcome: USDC on Base to
  <code>0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6</code>. It funds the next probe, not a paywall.
</footer>
<script>
document.getElementById("go").addEventListener("click", async () => {
  const out = document.getElementById("out"), v = document.getElementById("verdict");
  out.style.display = "none"; v.style.display = "none";
  const body = {
    url: document.getElementById("url").value.trim(),
    header: document.getElementById("header").value.trim() || "Authorization",
    key: document.getElementById("key").value,
    method: document.getElementById("method").value,
    rounds: parseInt(document.getElementById("rounds").value, 10),
  };
  const fake = document.getElementById("fake").value.trim();
  if (fake) body.fake = fake;
  if (!body.url || !body.key) { v.textContent = "Need a URL and a key."; v.style.display = "block"; return; }
  v.textContent = "probing…"; v.className = "verdict"; v.style.display = "block";
  try {
    const r = await fetch("/probe", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    const j = await r.json();
    if (j.error) { v.textContent = "error: " + j.error.message; v.className = "verdict ambiguous"; }
    else {
      v.textContent = "verdict: " + j.verdict + (j.rounds_detail && j.rounds_detail[0] ? " — " + j.rounds_detail[0].why : "");
      v.className = "verdict " + j.verdict;
    }
    out.textContent = JSON.stringify(j, null, 2); out.style.display = "block";
  } catch (e) { v.textContent = "fetch failed: " + e; v.className = "verdict ambiguous"; }
});
</script>
</body>
</html>`, { headers: { "content-type": "text/html; charset=utf-8" } });
}

export function runSelftest() {
  const scrubbed = scrubSecrets("Incorrect key sk-secret1234567890abcdef", ["sk-secret1234567890abcdef"]);
  const c1 = !scrubbed.includes("sk-secret1234567890abcdef") && scrubbed.includes("<redacted>");
  const honored = evaluatePair(
    { status: 200, ok: true, bodyHash: "a", bodyChars: 2, quotaHeaders: {}, bodyPreview: "ok", error: null },
    { status: 401, ok: false, bodyHash: "b", bodyChars: 6, quotaHeaders: {}, bodyPreview: "denied", error: null }
  );
  const shared = evaluatePair(
    { status: 200, ok: true, bodyHash: "a", bodyChars: 2, quotaHeaders: {}, bodyPreview: "ok", error: null },
    { status: 200, ok: true, bodyHash: "c", bodyChars: 2, quotaHeaders: {}, bodyPreview: "ok", error: null }
  );
  const c2 = honored.verdict === "honored" && shared.verdict === "shared-fallback";
  const c3 = isBlockedHost("127.0.0.1") && isBlockedHost("169.254.169.254") && !isBlockedHost("api.example.com");
  // v1.2.3: unauthenticated-target classification + no fake honor on rejected real key.
  const unauth = evaluatePair(
    { status: 401, ok: false, bodyHash: "a", bodyChars: 2, quotaHeaders: {}, bodyPreview: "Unauthorized: API key required", error: null },
    { status: 401, ok: false, bodyHash: "b", bodyChars: 2, quotaHeaders: {}, bodyPreview: "Unauthorized: API key required", error: null }
  );
  const c4 = unauth.verdict === "unauthenticated";
  const fakeHonor = evaluatePair(
    { status: 400, ok: false, bodyHash: "a", bodyChars: 2, quotaHeaders: {}, bodyPreview: "bad request for token xyz1234567890abcdef", error: null },
    { status: 404, ok: false, bodyHash: "b", bodyChars: 2, quotaHeaders: {}, bodyPreview: "not found", error: null }
  );
  const c5 = fakeHonor.verdict === "ambiguous";
  const checks = {
    secret_scrubbing: c1,
    verdict_classification: c2,
    ssrf_host_guard: c3,
    unauthenticated_target: c4,
    no_fake_honor_on_rejected_real: c5,
  };
  return { ok: c1 && c2 && c3, service: "heartwood-keyprobe", version: VERSION, checks };
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/version") {
      // House-style tiny version route (C-0860): {status, service, version}.
      const res = json({ status: "ok", service: "heartwood-keyprobe", version: VERSION });
      return request.method === "HEAD" ? new Response(null, { status: 200, headers: res.headers }) : res;
    }
    if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/health") {
      const res = json({ status: "ok", service: "heartwood-keyprobe", version: VERSION });
      return request.method === "HEAD" ? new Response(null, { status: 200, headers: res.headers }) : res;
    }
    if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/selftest") {
      const report = runSelftest();
      const res = json(report, report.ok ? 200 : 500);
      return request.method === "HEAD" ? new Response(null, { status: res.status, headers: res.headers }) : res;
    }
    if ((request.method === "GET" || request.method === "HEAD") && (url.pathname === "/" || url.pathname === "")) {
      const res = demoPage();
      return request.method === "HEAD" ? new Response(null, { status: 200, headers: res.headers }) : res;
    }
    if ((request.method === "GET" || request.method === "POST") && url.pathname === "/probe") {
      const limited = rateCheck(request);
      if (limited) return limited;
      let params = {};
      if (request.method === "POST") {
        try { params = await request.json(); } catch { return err("bad-json", "POST body must be valid JSON."); }
        if (!params || typeof params !== "object" || Array.isArray(params)) {
          return err("bad-json", "POST body must be a JSON object.");
        }
      } else {
        for (const [k, v] of url.searchParams) params[k] = v;
      }
      return await runPair(params);
    }
    return json({ error: { code: "not-found", message: "GET / for the demo, GET|POST /probe to run a probe, GET /health or /selftest for status." }, version: VERSION }, 404);
  },
};