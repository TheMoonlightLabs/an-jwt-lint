const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...SECURITY_HEADERS
    }
  });
}

function base64UrlToUint8Array(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error('Invalid Base64URL characters');
  }
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  const base64 = str.replace(/-/g, '+').replace(/_/g, '/') + pad;
  const bin = atob(base64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function uint8ArrayToBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeJsonPart(part, label) {
  const bytes = base64UrlToUint8Array(part);
  const text = new TextDecoder().decode(bytes);
  try {
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error(label + ' must be a JSON object');
    }
    return parsed;
  } catch (err) {
    throw new Error('Invalid JSON in ' + label + ': ' + err.message);
  }
}

function algToHash(alg) {
  if (alg === 'HS256') return 'SHA-256';
  if (alg === 'HS384') return 'SHA-384';
  if (alg === 'HS512') return 'SHA-512';
  return null;
}

async function signHmac(alg, secret, data) {
  const hash = algToHash(alg);
  if (!hash) throw new Error('Unsupported HMAC algorithm: ' + alg);
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: { name: hash } },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(data));
  return uint8ArrayToBase64Url(new Uint8Array(sig));
}

function formatDelta(seconds) {
  const abs = Math.abs(Math.round(seconds));
  const dir = seconds >= 0 ? 'in ' : '';
  const suf = seconds < 0 ? ' ago' : '';
  if (abs < 60) return dir + abs + 's' + suf;
  if (abs < 3600) return dir + Math.round(abs / 60) + 'm' + suf;
  if (abs < 86400) return dir + Math.round(abs / 3600) + 'h' + suf;
  return dir + Math.round(abs / 86400) + 'd' + suf;
}

async function handleInspect(request) {
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: 'Invalid JSON request body' }, 400);
  }
  const rawToken = typeof body.token === 'string' ? body.token.trim() : '';
  const secret = typeof body.secret === 'string' ? body.secret : '';
  if (!rawToken) {
    return jsonResponse({ error: 'Token is required' }, 400);
  }

  const parts = rawToken.split('.');
  if (parts.length !== 3) {
    return jsonResponse({ error: 'JWT must have exactly 3 dot-separated segments (header.payload.signature)' }, 400);
  }

  let header, payload;
  try {
    header = decodeJsonPart(parts[0], 'header');
    payload = decodeJsonPart(parts[1], 'payload');
  } catch (err) {
    return jsonResponse({ error: err.message }, 400);
  }

  const now = Math.floor(Date.now() / 1000);
  const findings = [];
  const alg = typeof header.alg === 'string' ? header.alg : '';

  if (!alg || alg.toLowerCase() === 'none') {
    findings.push({ severity: 'error', code: 'ALG_NONE', message: 'Header uses missing or "none" algorithm. Tokens without cryptographic signatures must be rejected.' });
  } else if (!['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'EdDSA'].includes(alg)) {
    findings.push({ severity: 'warn', code: 'ALG_UNCOMMON', message: 'Uncommon or unrecognized algorithm: ' + alg });
  }

  if (header.typ && header.typ !== 'JWT') {
    findings.push({ severity: 'info', code: 'TYP_CUSTOM', message: 'Non-standard typ header: ' + String(header.typ) });
  }

  if (typeof payload.exp !== 'number') {
    findings.push({ severity: 'warn', code: 'NO_EXP', message: 'Missing numeric "exp" claim. Tokens without expiration never expire.' });
  } else {
    const delta = payload.exp - now;
    if (delta <= 0) {
      findings.push({ severity: 'error', code: 'EXPIRED', message: 'Token expired ' + formatDelta(delta) + ' (' + new Date(payload.exp * 1000).toISOString() + ').' });
    } else {
      findings.push({ severity: 'ok', code: 'EXP_VALID', message: 'Token expires ' + formatDelta(delta) + ' (' + new Date(payload.exp * 1000).toISOString() + ').' });
    }
    if (typeof payload.iat === 'number' && payload.exp - payload.iat > 2592000) {
      findings.push({ severity: 'warn', code: 'LONG_TTL', message: 'Token lifetime exceeds 30 days (' + Math.round((payload.exp - payload.iat) / 86400) + ' days).' });
    }
  }

  if (typeof payload.nbf === 'number' && payload.nbf > now) {
    findings.push({ severity: 'error', code: 'NOT_BEFORE', message: 'Token is not valid yet (nbf ' + formatDelta(payload.nbf - now) + ').' });
  }

  if (typeof payload.iat === 'number' && payload.iat > now + 60) {
    findings.push({ severity: 'warn', code: 'FUTURE_IAT', message: 'Issued-at (iat) is in the future by ' + (payload.iat - now) + 's.' });
  }

  if (!payload.sub) {
    findings.push({ severity: 'info', code: 'NO_SUB', message: 'No "sub" (subject) claim present.' });
  }
  if (!payload.iss) {
    findings.push({ severity: 'info', code: 'NO_ISS', message: 'No "iss" (issuer) claim present.' });
  }

  const sensitiveRe = /(password|passwd|secret|ssn|credit_card|api_key|private_key|token)/i;
  const sensitiveKeys = Object.keys(payload).filter((k) => sensitiveRe.test(k));
  if (sensitiveKeys.length > 0) {
    findings.push({ severity: 'error', code: 'SENSITIVE_PAYLOAD', message: 'Potentially sensitive keys in unencrypted JWT payload: ' + sensitiveKeys.join(', ') });
  }

  let signature = { status: 'unverified', message: 'Provide a shared secret to verify HS256/HS384/HS512 signatures.' };
  if (secret) {
    if (algToHash(alg)) {
      const expected = await signHmac(alg, secret, parts[0] + '.' + parts[1]);
      if (expected === parts[2]) {
        signature = { status: 'valid', message: alg + ' signature verified.' };
        findings.unshift({ severity: 'ok', code: 'SIG_VALID', message: alg + ' HMAC signature is valid.' });
      } else {
        signature = { status: 'invalid', message: alg + ' signature mismatch.' };
        findings.unshift({ severity: 'error', code: 'SIG_INVALID', message: alg + ' HMAC signature verification failed.' });
      }
    } else {
      signature = { status: 'unsupported', message: 'Secret verification only supports HS256/HS384/HS512 (got ' + (alg || 'none') + ').' };
    }
  }

  const score = Math.max(0, 100 - findings.reduce((acc, f) => acc + (f.severity === 'error' ? 30 : f.severity === 'warn' ? 12 : 0), 0));

  return jsonResponse({
    header,
    payload,
    signature,
    score,
    findings,
    meta: {
      bytes: rawToken.length,
      alg: alg || 'none',
      checkedAt: new Date(now * 1000).toISOString()
    }
  });
}

async function handleSign(request) {
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: 'Invalid JSON request body' }, 400);
  }
  const alg = typeof body.alg === 'string' ? body.alg : 'HS256';
  const secret = typeof body.secret === 'string' ? body.secret : '';
  if (!algToHash(alg)) {
    return jsonResponse({ error: 'Algorithm must be HS256, HS384, or HS512' }, 400);
  }
  if (!secret) {
    return jsonResponse({ error: 'Secret is required to sign a JWT' }, 400);
  }
  let payload = body.payload;
  if (typeof payload === 'string') {
    try {
      payload = JSON.parse(payload);
    } catch (err) {
      return jsonResponse({ error: 'Invalid payload JSON: ' + err.message }, 400);
    }
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return jsonResponse({ error: 'Payload must be a JSON object' }, 400);
  }

  const header = { alg, typ: 'JWT' };
  const enc = new TextEncoder();
  const h64 = uint8ArrayToBase64Url(enc.encode(JSON.stringify(header)));
  const p64 = uint8ArrayToBase64Url(enc.encode(JSON.stringify(payload)));
  const sig = await signHmac(alg, secret, h64 + '.' + p64);
  return jsonResponse({ token: h64 + '.' + p64 + '.' + sig, header, payload });
}

const HTML = `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>JWT Lint & Signer</title>
<style>
  :root {
    --bg: #0b1020;
    --panel: #131a2e;
    --panel-2: #1a233d;
    --text: #e6ecf8;
    --muted: #93a1be;
    --border: #273355;
    --accent: #60a5fa;
    --ok: #34d399;
    --warn: #fbbf24;
    --err: #f87171;
    --info: #93c5fd;
  }
  [data-theme="light"] {
    --bg: #f4f7fb;
    --panel: #ffffff;
    --panel-2: #eef2f8;
    --text: #0f172a;
    --muted: #475569;
    --border: #cbd5e1;
    --accent: #2563eb;
    --ok: #059669;
    --warn: #d97706;
    --err: #dc2626;
    --info: #2563eb;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; max-width: 100%; overflow-x: hidden; background: var(--bg); color: var(--text); font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.45; }
  .wrap { max-width: 1040px; margin: 0 auto; padding: 16px; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 16px; }
  h1 { margin: 0; font-size: 1.35rem; letter-spacing: -0.02em; }
  .sub { margin: 2px 0 0; color: var(--muted); font-size: 0.9rem; }
  .btn { background: var(--accent); color: #fff; border: 0; border-radius: 8px; padding: 9px 14px; font-weight: 600; font-size: 0.88rem; cursor: pointer; }
  .btn.ghost { background: var(--panel-2); color: var(--text); border: 1px solid var(--border); }
  .btn:active { transform: translateY(1px); }
  .tabs { display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }
  .tab { background: var(--panel); color: var(--muted); border: 1px solid var(--border); border-radius: 8px; padding: 8px 14px; cursor: pointer; font-weight: 600; font-size: 0.88rem; }
  .tab.active { background: var(--accent); color: #fff; border-color: var(--accent); }
  .grid { display: grid; grid-template-columns: 1fr; gap: 14px; }
  @media (min-width: 820px) { .grid-2 { grid-template-columns: 1fr 1fr; } }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px; min-width: 0; }
  label { display: block; font-size: 0.82rem; font-weight: 600; color: var(--muted); margin-bottom: 6px; }
  textarea, input, select { width: 100%; max-width: 100%; background: var(--panel-2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 10px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; }
  textarea { min-height: 110px; resize: vertical; word-break: break-all; }
  .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 10px; }
  .pill { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 0.76rem; font-weight: 700; border: 1px solid var(--border); background: var(--panel-2); }
  .pill.ok { color: var(--ok); border-color: var(--ok); }
  .pill.warn { color: var(--warn); border-color: var(--warn); }
  .pill.error { color: var(--err); border-color: var(--err); }
  .pill.info { color: var(--info); border-color: var(--info); }
  pre { margin: 0; padding: 10px; background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; overflow-x: auto; font-size: 0.8rem; max-width: 100%; }
  .finding { display: flex; gap: 8px; align-items: flex-start; padding: 8px 10px; border-radius: 8px; background: var(--panel-2); border: 1px solid var(--border); margin-bottom: 8px; font-size: 0.84rem; }
  .finding:last-child { margin-bottom: 0; }
  .hidden { display: none; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>JWT Lint &amp; Signer</h1>
      <p class="sub">Decode, verify HMAC signatures, lint security claims, and mint RFC 7519 JWTs.</p>
    </div>
    <button id="themeBtn" class="btn ghost" type="button">Toggle Theme</button>
  </header>

  <div class="tabs">
    <button class="tab active" data-tab="inspect" type="button">Inspect &amp; Lint</button>
    <button class="tab" data-tab="sign" type="button">Mint / Sign JWT</button>
  </div>

  <section id="panel-inspect" class="grid">
    <div class="card">
      <label for="tokenInput">JWT Token</label>
      <textarea id="tokenInput" placeholder="Paste header.payload.signature..."></textarea>
      <div class="row">
        <div style="flex:1; min-width: 180px;">
          <label for="secretInput">HMAC Secret (optional, for HS256/384/512 verification)</label>
          <input id="secretInput" type="text" value="dev-secret-key" placeholder="Enter shared secret...">
        </div>
      </div>
      <div class="row">
        <button id="inspectBtn" class="btn" type="button">Inspect &amp; Lint</button>
        <button id="sampleValidBtn" class="btn ghost" type="button">Sample Valid</button>
        <button id="sampleWeakBtn" class="btn ghost" type="button">Sample Weak (alg:none)</button>
      </div>
    </div>

    <div id="inspectError" class="card hidden" style="border-color: var(--err); color: var(--err);"></div>

    <div id="inspectResults" class="grid hidden">
      <div class="card">
        <div class="row" style="margin-top:0; justify-content:space-between;">
          <strong>Security Lint Report</strong>
          <div>
            <span id="scorePill" class="pill">Score: --</span>
            <span id="sigPill" class="pill">Signature: --</span>
          </div>
        </div>
        <div id="findingsList" style="margin-top:10px;"></div>
      </div>
      <div class="grid grid-2">
        <div class="card">
          <label>Decoded Header</label>
          <pre id="headerOut"></pre>
        </div>
        <div class="card">
          <label>Decoded Payload</label>
          <pre id="payloadOut"></pre>
        </div>
      </div>
    </div>
  </section>

  <section id="panel-sign" class="grid hidden">
    <div class="card">
      <div class="grid grid-2">
        <div>
          <label for="signAlg">Algorithm</label>
          <select id="signAlg">
            <option value="HS256">HS256 (HMAC-SHA256)</option>
            <option value="HS384">HS384 (HMAC-SHA384)</option>
            <option value="HS512">HS512 (HMAC-SHA512)</option>
          </select>
        </div>
        <div>
          <label for="signSecret">Signing Secret</label>
          <input id="signSecret" type="text" value="dev-secret-key">
        </div>
      </div>
      <div style="margin-top:10px;">
        <label for="signPayload">Payload JSON</label>
        <textarea id="signPayload"></textarea>
      </div>
      <div class="row">
        <button id="signBtn" class="btn" type="button">Sign JWT</button>
        <button id="sendToInspectBtn" class="btn ghost hidden" type="button">Inspect Minted Token</button>
      </div>
      <div id="signError" style="color: var(--err); margin-top: 8px; font-size: 0.85rem;"></div>
      <div id="signedWrap" class="hidden" style="margin-top: 10px;">
        <label>Signed JWT</label>
        <pre id="signedOut" style="white-space: pre-wrap; word-break: break-all;"></pre>
      </div>
    </div>
  </section>
</div>
<script>
  const $ = (id) => document.getElementById(id);
  const nowSec = () => Math.floor(Date.now() / 1000);

  $('themeBtn').addEventListener('click', () => {
    const root = document.documentElement;
    root.setAttribute('data-theme', root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
  });

  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const t = btn.getAttribute('data-tab');
      $('panel-inspect').classList.toggle('hidden', t !== 'inspect');
      $('panel-sign').classList.toggle('hidden', t !== 'sign');
    });
  });

  function setDefaultSignPayload() {
    const n = nowSec();
    $('signPayload').value = JSON.stringify({ sub: 'usr_42', iss: 'jwt-lint.edge', role: 'admin', iat: n, exp: n + 3600 }, null, 2);
  }
  setDefaultSignPayload();

  async function runInspect() {
    $('inspectError').classList.add('hidden');
    const res = await fetch('/api/inspect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: $('tokenInput').value.trim(), secret: $('secretInput').value })
    });
    const data = await res.json();
    if (!res.ok) {
      $('inspectResults').classList.add('hidden');
      $('inspectError').textContent = data.error || 'Inspection failed';
      $('inspectError').classList.remove('hidden');
      return;
    }
    $('headerOut').textContent = JSON.stringify(data.header, null, 2);
    $('payloadOut').textContent = JSON.stringify(data.payload, null, 2);
    const sp = $('scorePill');
    sp.textContent = 'Score: ' + data.score + '/100';
    sp.className = 'pill ' + (data.score >= 80 ? 'ok' : data.score >= 50 ? 'warn' : 'error');
    const sigp = $('sigPill');
    sigp.textContent = 'Sig: ' + data.signature.status;
    sigp.className = 'pill ' + (data.signature.status === 'valid' ? 'ok' : data.signature.status === 'invalid' ? 'error' : 'info');
    const list = $('findingsList');
    list.innerHTML = '';
    data.findings.forEach((f) => {
      const div = document.createElement('div');
      div.className = 'finding';
      const badge = document.createElement('span');
      badge.className = 'pill ' + f.severity;
      badge.textContent = f.code;
      const msg = document.createElement('span');
      msg.textContent = f.message;
      div.appendChild(badge);
      div.appendChild(msg);
      list.appendChild(div);
    });
    $('inspectResults').classList.remove('hidden');
  }

  async function loadValidSample() {
    const n = nowSec();
    const res = await fetch('/api/sign', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        alg: 'HS256',
        secret: 'dev-secret-key',
        payload: { sub: 'usr_101', iss: 'auth.example.com', scope: 'read:builds', iat: n, exp: n + 1800 }
      })
    });
    const data = await res.json();
    if (data.token) {
      $('tokenInput').value = data.token;
      $('secretInput').value = 'dev-secret-key';
      runInspect();
    }
  }

  function loadWeakSample() {
    const h = btoa(JSON.stringify({ alg: 'none', typ: 'JWT' })).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const p = btoa(JSON.stringify({ sub: 'guest', password: 'leaked', exp: nowSec() - 600 })).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    $('tokenInput').value = h + '.' + p + '.unsigned';
    $('secretInput').value = '';
    runInspect();
  }

  $('inspectBtn').addEventListener('click', runInspect);
  $('sampleValidBtn').addEventListener('click', loadValidSample);
  $('sampleWeakBtn').addEventListener('click', loadWeakSample);

  let lastSigned = '';
  $('signBtn').addEventListener('click', async () => {
    $('signError').textContent = '';
    const res = await fetch('/api/sign', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        alg: $('signAlg').value,
        secret: $('signSecret').value,
        payload: $('signPayload').value
      })
    });
    const data = await res.json();
    if (!res.ok) {
      $('signError').textContent = data.error || 'Signing failed';
      $('signedWrap').classList.add('hidden');
      $('sendToInspectBtn').classList.add('hidden');
      return;
    }
    lastSigned = data.token;
    $('signedOut').textContent = data.token;
    $('signedWrap').classList.remove('hidden');
    $('sendToInspectBtn').classList.remove('hidden');
  });

  $('sendToInspectBtn').addEventListener('click', () => {
    $('tokenInput').value = lastSigned;
    $('secretInput').value = $('signSecret').value;
    document.querySelector('[data-tab="inspect"]').click();
    runInspect();
  });

  loadValidSample();
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true });
    }
    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(HTML, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...SECURITY_HEADERS
        }
      });
    }
    if (request.method === 'POST' && url.pathname === '/api/inspect') {
      return handleInspect(request);
    }
    if (request.method === 'POST' && url.pathname === '/api/sign') {
      return handleSign(request);
    }
    return jsonResponse({ error: 'Not Found' }, 404);
  }
};