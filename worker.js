// PELEX EDGE SHIELD (Cloudflare Worker)
// Sits between the Pelex website and the Render backend.
// The Worker is the only public address; the Render URL is never sent to the browser.
//
// Cloudflare Worker > Settings > Variables and Secrets:
//   ORIGIN_URL                 Text    Render backend base URL, e.g. https://pelexn8n.onrender.com
//   EDGE_SECRET                Secret  same value as Render's EDGE_SECRET
//   ALLOWED_ORIGINS            Text    optional, https://pelex.tech,https://www.pelex.tech
//   PAYSTACK_SECRET_KEY        Secret  Paystack secret key (verifies x-paystack-signature)
//   FLW_SECRET_HASH            Secret  Flutterwave secret hash (verif-hash header)
//   SUPABASE_URL               Text    https://<project>.supabase.co
//   SUPABASE_SERVICE_ROLE_KEY  Secret  Supabase service role key (writes payments to the ledger)
//
// Render must also set MEDIA_PUBLIC_URL to this Worker's public base URL.

const UPSTREAM_TIMEOUT_MS = 55000;   // Render can take a while to wake up; answer the browser before it gives up
const MAX_BODY = 6500000;

// ---- Payment webhooks (Paystack, Flutterwave) that save to the ledger: verified, then saved.
const LEDGER_HOOK = /^\/hooks\/(paystack|flutterwave)\/[^/]+$/;

// ---- Backend hooks forwarded untouched (raw body kept so signatures still verify on Render)
const FORWARD_HOOKS = ['/hooks/paystack', '/hooks/user-created', '/emails/product-update'];

const enc = new TextEncoder();

// Best-effort per-isolate guest issuance limits; configure edge-wide limits in Cloudflare too.
const guestRate = new Map();
function rateAllowed(key, limit, windowMs) {
  const now = Date.now();
  let item = guestRate.get(key);
  if (!item || now - item.start >= windowMs) item = { start: now, count: 0 };
  item.count += 1; guestRate.set(key, item);
  if (guestRate.size > 5000) for (const [k, v] of guestRate) if (now - v.start > 86400000) guestRate.delete(k);
  return item.count <= limit;
}
function base64url(bytes) {
  let binary = '';
  for (const b of new Uint8Array(bytes)) binary += String.fromCharCode(b);
  return btoa(binary).replace(/=/g, '').replace(/\\+/g, '-').replace(/\\//g, '_');
}
async function guestSigningSecret(env) {
  if (env.SIGNING_SECRET) return String(env.SIGNING_SECRET);
  const serviceKey = env.SUPABASE_SERVICE_KEY || env.SUPABASE_SERVICE_ROLE_KEY;
  if (serviceKey) {
    const digest = await crypto.subtle.digest('SHA-256', enc.encode('pelex-media-signing:' + serviceKey));
    return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
  }
  return '';
}
async function issueGuestToken(env) {
  const secret = await guestSigningSecret(env);
  if (!secret) return null;
  const payload = { id: Array.from(crypto.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2, '0')).join(''), exp: Date.now() + 30 * 60 * 1000 };
  const body = base64url(enc.encode(JSON.stringify(payload)));
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const signature = base64url(await crypto.subtle.sign('HMAC', key, enc.encode(body)));
  return { token: 'g1.' + body + '.' + signature, expiresIn: payload.exp - Date.now() };
}
async function handleGuestRequest(request, env, reply) {
  if (request.method !== 'POST') return reply(405, { error: 'Method not allowed.' });
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  if (!rateAllowed('gip:' + ip, 10, 60000) || !rateAllowed('gday:' + ip, 60, 86400000)) return reply(429, { error: 'Too many requests. Wait a moment and try again.' });
  if (Number(request.headers.get('Content-Length') || 0) > 16384) return reply(413, { error: 'Request too large.' });
  try { await request.clone().text(); } catch (_) { return reply(400, { error: 'Bad request.' }); }
  const guest = await issueGuestToken(env);
  if (!guest) return reply(503, { error: 'Guest access is not configured yet.' });
  return reply(200, guest);
}
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');

async function hmacSha512Hex(secret, body) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-512' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', key, enc.encode(body)));
}
function sameText(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

function fromPaystack(evt) {
  if (evt.event !== 'charge.success' || !evt.data) return null;
  const d = evt.data, cust = d.customer || {};
  return { event_id: String(d.id || d.reference), event_type: evt.event, amount: Number(d.amount) / 100, currency: d.currency || null,
    customer: [cust.first_name, cust.last_name].filter(Boolean).join(' ') || cust.email || null, paid_at: d.paid_at || d.created_at || null };
}
function fromFlutterwave(evt) {
  if (evt.event !== 'charge.completed' || !evt.data || evt.data.status !== 'successful') return null;
  const d = evt.data, cust = d.customer || {};
  return { event_id: String(d.id || d.tx_ref), event_type: evt.event, amount: Number(d.amount), currency: d.currency || null,
    customer: cust.name || cust.email || null, paid_at: d.created_at || null };
}

async function saveToLedger(env, token, provider, p, raw) {
  const r = await fetch(`${env.SUPABASE_URL}/rest/v1/rpc/ingest_payment`, {
    method: 'POST',
    headers: { apikey: env.SUPABASE_SERVICE_ROLE_KEY, Authorization: 'Bearer ' + env.SUPABASE_SERVICE_ROLE_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ p_token: token, p_provider: provider, p_event_id: p.event_id, p_event_type: p.event_type, p_amount: p.amount,
      p_currency: p.currency, p_customer: p.customer, p_paid_at: p.paid_at, p_raw: raw })
  });
  if (!r.ok) throw new Error('ingest failed: ' + r.status + ' ' + (await r.text()).slice(0, 200));
  return r.json();
}

async function handlePaymentWebhook(request, env) {
  const url = new URL(request.url);
  const [, , provider, token] = url.pathname.split('/');
  if (request.method !== 'POST' || !token || !['paystack', 'flutterwave'].includes(provider)) return new Response('not found', { status: 404 });
  const body = await request.text();
  let evt; try { evt = JSON.parse(body); } catch (e) { return new Response('bad json', { status: 400 }); }

  if (provider === 'paystack') {
    const sig = request.headers.get('x-paystack-signature') || '';
    const want = await hmacSha512Hex(env.PAYSTACK_SECRET_KEY || '', body);
    if (!sameText(sig, want)) return new Response('bad signature', { status: 401 });
    const p = fromPaystack(evt);
    if (!p) return new Response('ignored', { status: 200 });
    const res = await saveToLedger(env, token, 'paystack', p, evt);
    return new Response(res, { status: 200 });
  }

  if (!sameText(request.headers.get('verif-hash') || '', env.FLW_SECRET_HASH || '')) return new Response('bad signature', { status: 401 });
  const p = fromFlutterwave(evt);
  if (!p) return new Response('ignored', { status: 200 });
  const res = await saveToLedger(env, token, 'flutterwave', p, evt);
  return new Response(res, { status: 200 });
}

async function forwardHook(request, env, originUrl, url) {
  if (request.method !== 'POST') return new Response('not found', { status: 404 });
  const raw = await request.arrayBuffer();
  if (raw.byteLength > 1000000) return new Response('payload too large', { status: 413 });
  const headersIn = new Headers({
    'Content-Type': request.headers.get('Content-Type') || 'application/json',
    'X-Pelex-Edge': env.EDGE_SECRET
  });
  for (const k of ['x-paystack-signature', 'x-pelex-hook']) {
    const v = request.headers.get(k); if (v) headersIn.set(k, v);
  }
  try {
    const up = await fetch(originUrl + url.pathname, { method: 'POST', headers: headersIn, body: raw, signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS) });
    return new Response(up.body, { status: up.status, headers: { 'Content-Type': up.headers.get('Content-Type') || 'application/json', 'Cache-Control': 'no-store' } });
  } catch (e) {
    return new Response('the backend is not answering', { status: 502 });
  }
}

const PATHS = ['/chat', '/chat/stream', '/auth/guest', '/voice/stt'];
const GET_PATHS = ['/commands'];

// Removes any backend address or internal path from text the browser is about to show.
// Users see the answer, never where it came from.
function scrubText(text, originHost) {
  let t = String(text || '');
  if (originHost) t = t.split(originHost).join('pelex.tech');
  t = t.replace(/https?:\/\/[a-z0-9.-]*onrender\.com[^\s)"']*/gi, '');
  t = t.replace(/\/(?:opt|home|mnt|usr|app|var|srv)\/[^\s)"']*/g, '');
  return t;
}
function scrubStream(readable, originHost) {
  const decoder = new TextDecoder(), encoder = new TextEncoder();
  const transform = new TransformStream({
    transform(chunk, controller) {
      controller.enqueue(encoder.encode(scrubText(decoder.decode(chunk, { stream: true }), originHost)));
    }
  });
  return readable.pipeThrough(transform);
}

// Browser-facing security headers are set on every reply, including errors.
function safeHeaders(extra) {
  return { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', ...extra };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    let healthPath = url.pathname;
    while (healthPath.length > 1 && healthPath.endsWith('/')) healthPath = healthPath.slice(0, -1);
    const allowed = String(env.ALLOWED_ORIGINS || 'https://pelex.tech,https://www.pelex.tech')
      .split(',').map(s => s.trim()).filter(Boolean);
    const origin = request.headers.get('Origin') || '';
    const okOrigin = allowed.includes(origin);
    const originHost = env.ORIGIN_URL ? String(env.ORIGIN_URL).replace(/^https?:\/\//, '').replace(/\/+$/, '') : '';

    // Echo the headers the browser asks for, so a preflight never fails on a header list.
    const cors = okOrigin ? {
      'Access-Control-Allow-Origin': origin,
      'Vary': 'Origin',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': request.headers.get('Access-Control-Request-Headers') || 'Content-Type, Authorization',
      'Access-Control-Max-Age': '600'
    } : {};
    const reply = (status, obj) => new Response(JSON.stringify(obj), {
      status, headers: safeHeaders({ 'Content-Type': 'application/json', ...cors })
    });

    if (LEDGER_HOOK.test(url.pathname)) {
      try { return await handlePaymentWebhook(request, env); }
      catch (e) { return new Response('webhook error', { status: 500 }); }
    }

    if (FORWARD_HOOKS.includes(url.pathname)) {
      if (!env.ORIGIN_URL || !env.EDGE_SECRET) return new Response('the shield is not set up yet', { status: 500 });
      return await forwardHook(request, env, String(env.ORIGIN_URL).replace(/\/+$/, ''), url);
    }

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: okOrigin ? 204 : 403, headers: safeHeaders(cors) });
    }
    if (url.pathname === '/auth/guest') {
      if (!okOrigin) return reply(403, { error: 'This address only works from the Pelex site.' });
      return await handleGuestRequest(request, env, reply);
    }

    // Full backend inventory. A configured key is not a live-provider test;
    // this endpoint reports configuration and migration status separately.
    if ((healthPath === '/health' || healthPath === '/') && request.method === 'GET') {
      const providerDefs = [
        ['openrouter', 'OPENROUTER_API_KEY', ['OPENROUTER_MODELS', 'OPENROUTER_CODE_MODELS', 'OPENROUTER_VISION_MODELS']],
        ['groq', 'GROQ_API_KEY', ['GROQ_MODEL', 'GROQ_MODELS', 'GROQ_VISION_MODEL']],
        ['gemini', 'GEMINI_API_KEY', ['GEMINI_MODEL', 'GEMINI_MODELS']],
        ['anthropic', 'ANTHROPIC_API_KEY', ['ANTHROPIC_BASE', 'ANTHROPIC_VERSION']],
        ['mistral', 'MISTRAL_API_KEY', ['MISTRAL_MODEL', 'MISTRAL_CODE_MODEL']],
        ['nvidia', 'NVIDIA_API_KEY', ['NVIDIA_MODELS']],
        ['sambanova', 'SAMBANOVA_API_KEY', ['SAMBANOVA_MODEL', 'SAMBANOVA_MODELS']],
        ['cloudflare_ai', 'CF_API_TOKEN', ['CF_ACCOUNT_ID', 'CF_MODEL', 'CF_MODELS']]
      ];
      const providers = Object.fromEntries(providerDefs.map(([id, key, modelKeys]) => [id, {
        configured: !!env[key] && (id !== 'cloudflare_ai' || !!env.CF_ACCOUNT_ID),
        credential: !!env[key],
        models: modelKeys.filter(k => !!env[k]).flatMap(k => String(env[k]).split(',').map(v => v.trim()).filter(Boolean))
      }]));
      const integrations = {
        supabase: !!(env.SUPABASE_URL && (env.SUPABASE_SERVICE_KEY || env.SUPABASE_SERVICE_ROLE_KEY)),
        supabase_anon: !!env.SUPABASE_ANON_KEY,
        turnstile: !!env.TURNSTILE_SECRET_KEY,
        signing: !!env.SIGNING_SECRET,
        edge_secret: !!env.EDGE_SECRET,
        serper_search: !!env.SERPER_API_KEY,
        lockally_email: !!env.LOCKALLY_API_KEY,
        paystack: !!env.PAYSTACK_SECRET_KEY,
        flutterwave: !!env.FLW_SECRET_HASH,
        media_storage: !!(env.SUPABASE_URL && (env.SUPABASE_SERVICE_KEY || env.SUPABASE_SERVICE_ROLE_KEY))
      };
      const agents = [
        { id: 'general', label: 'General Agent', implemented_in_backend: true, migration: 'not_migrated_to_worker' },
        { id: 'business', label: 'Business Agent', implemented_in_backend: false, migration: 'not_migrated_to_worker' },
        { id: 'pitch', label: 'Pitch Agent', implemented_in_backend: false, migration: 'not_migrated_to_worker' },
        { id: 'mailbot', label: 'Mailbot Agent', implemented_in_backend: false, migration: 'not_migrated_to_worker' }
      ];
      const builtinTools = ['read_website','get_time','calculator','get_weather','wikipedia','convert_currency','crypto_price','define_word','country_info','web_search'];
      const extraTools = ['base64_text','chart_tool','convert_units','create_file','csv_tool','document_generation','document_tool','find_image','find_videos','json_tool','project_tool','public_holidays','qr_code','read_document','remote_jobs','satellite_view','serper_search','spotlight_catalog','tavily_search'];
      const toolInventory = [...builtinTools, ...extraTools].map(name => ({
        name, implemented_in_backend: true, migration: 'not_migrated_to_worker'
      }));
      const modelEnvKeys = providerDefs.flatMap(([, , keys]) => keys);
      const configuredModels = [...new Set(modelEnvKeys.flatMap(k => String(env[k] || '').split(',').map(v => v.trim()).filter(Boolean)))];
      return reply(200, {
        service: 'Pelex - Your Intelligent AI Platform',
        runtime: 'cloudflare-worker',
        worker_build: 'pelex-edge-shield-health-route-v2',
        status: 'migration-in-progress',
        providers,
        models: { configured: configuredModels, note: 'Only model IDs explicitly set in Worker variables are listed; provider credentials do not prove model availability.' },
        integrations,
        agents,
        tools: { count: toolInventory.length, inventory: toolInventory },
        security: { guest_chat_captcha_required: false, signup_signin_captcha: 'frontend_flow_not_yet_migrated', rate_limits: 'backend policy must be ported and verified' },
        migration: { health: 'native_worker', chat: 'pending', guest_auth: 'pending', memory: 'pending', agents: 'pending', tools: 'pending', voice: 'pending', media: 'pending', payments: 'pending', email: 'pending' }
      });
    }

    if (!env.ORIGIN_URL || !env.EDGE_SECRET) {
      return reply(503, { error: 'Pelex backend routes are being migrated to Cloudflare.' });
    }
    const originUrl = String(env.ORIGIN_URL).replace(/\/+$/, '');

    if (url.pathname === '/media/download' && request.method === 'GET') {
      try {
        const media = await fetch(originUrl + url.pathname + url.search, {
          method: 'GET',
          headers: { 'X-Pelex-Edge': env.EDGE_SECRET, 'Accept': request.headers.get('Accept') || '*/*' },
          redirect: 'manual',
          signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS)
        });
        const headersOut = new Headers(media.headers);
        headersOut.set('Cache-Control', 'private, no-store');
        headersOut.set('X-Content-Type-Options', 'nosniff');
        headersOut.delete('Location');
        headersOut.delete('Server');
        for (const [k, v] of Object.entries(cors)) headersOut.set(k, v);
        return new Response(media.body, { status: media.status, statusText: media.statusText, headers: headersOut });
      } catch (e) {
        return reply(502, { error: 'The media server is not answering. Try again shortly.' });
      }
    }

    const isCommandsGet = url.pathname === '/commands' && request.method === 'GET';
    if (!(PATHS.includes(url.pathname) || (GET_PATHS.includes(url.pathname) && isCommandsGet))) {
      return reply(404, { error: 'Not found' });
    }
    if (!okOrigin) return reply(403, { error: 'This address only works from the Pelex site.' });
    if (!isCommandsGet && request.method !== 'POST') return reply(405, { error: 'Method not allowed' });
    if (!isCommandsGet && !(request.headers.get('Content-Type') || '').includes('application/json')) {
      return reply(415, { error: 'Unsupported content type.' });
    }
    if (!isCommandsGet && Number(request.headers.get('Content-Length') || 0) > MAX_BODY) {
      return reply(413, { error: 'Message too large.' });
    }

    const headersIn = new Headers({
      'Content-Type': 'application/json',
      'X-Pelex-Edge': env.EDGE_SECRET,
      'Origin': origin
    });
    const ip = request.headers.get('CF-Connecting-IP');
    if (ip) headersIn.set('X-Real-Client-IP', ip);
    const auth = request.headers.get('Authorization');
    if (auth) headersIn.set('Authorization', auth);

    try {
      const upstream = await fetch(originUrl + url.pathname + url.search, {
        method: isCommandsGet ? 'GET' : 'POST',
        headers: headersIn,
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
        ...(isCommandsGet ? {} : { body: request.body })
      });
      const headersOut = new Headers(upstream.headers);
      for (const key of ['set-cookie', 'server', 'x-powered-by', 'location', 'access-control-allow-origin', 'access-control-allow-headers', 'access-control-allow-methods', 'vary']) {
        headersOut.delete(key);
      }
      for (const [k, v] of Object.entries(cors)) headersOut.set(k, v);
      headersOut.set('Cache-Control', 'no-store');
      headersOut.set('X-Content-Type-Options', 'nosniff');
      const isText = /text|json|event-stream/.test(headersOut.get('Content-Type') || '');
      const body = isText && upstream.body ? scrubStream(upstream.body, originHost) : upstream.body;
      return new Response(body, { status: upstream.status, statusText: upstream.statusText, headers: headersOut });
    } catch (e) {
      const timedOut = e && (e.name === 'TimeoutError' || e.name === 'AbortError');
      return reply(timedOut ? 504 : 502, { error: timedOut
        ? 'The server took too long to answer. Please send your message again.'
        : 'The server is not answering. Try again in a moment.' });
    }
  }
};
