import {
  SESSION_COOKIE_NAME,
  SESSION_TTL_MS,
  buildClearCookieHeader,
  buildSetCookieHeader,
  parseCookies,
  resolvePasswordHash,
  sha256Hex,
  createSessionToken,
  verifyPasswordInput,
  verifySessionToken
} from '../../../server-api/auth.mjs';

const MAX_LOGIN_BODY_BYTES = 4096;
const LOGIN_LIMIT_MAX_FAILS = 15;
const LOGIN_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const MAX_LIMITER_BUCKETS = 4096;

const loginFailures = new Map();

function pruneFailureWindow(timestamps, now) {
  const cutoff = now - LOGIN_LIMIT_WINDOW_MS;
  return Array.isArray(timestamps)
    ? timestamps.filter(ts => typeof ts === 'number' && Number.isFinite(ts) && ts > cutoff)
    : [];
}

function pruneFailureBuckets(now) {
  for (const [ip, timestamps] of loginFailures) {
    const fresh = pruneFailureWindow(timestamps, now);
    if (fresh.length === 0) loginFailures.delete(ip);
    else loginFailures.set(ip, fresh);
  }
  if (loginFailures.size < MAX_LIMITER_BUCKETS) return;
  // 优先淘汰未触发锁定的低频 IP，尽量保留锁定中的攻击源记录。
  const candidates = [...loginFailures.entries()].sort((a, b) => {
    const aLocked = a[1].length >= LOGIN_LIMIT_MAX_FAILS ? 1 : 0;
    const bLocked = b[1].length >= LOGIN_LIMIT_MAX_FAILS ? 1 : 0;
    if (aLocked !== bLocked) return aLocked - bLocked;
    return a[1].length - b[1].length || (a[1][0] || 0) - (b[1][0] || 0);
  });
  const dropCount = loginFailures.size - MAX_LIMITER_BUCKETS + 1;
  for (let i = 0; i < dropCount && i < candidates.length; i++) {
    loginFailures.delete(candidates[i][0]);
  }
}

function getRetryAfterSeconds(timestamps, now) {
  const oldest = timestamps[0] ?? now;
  return Math.max(1, Math.ceil((oldest + LOGIN_LIMIT_WINDOW_MS - now) / 1000));
}

function getClientIp(request) {
  return (request.headers.get('CF-Connecting-IP') || '').trim() || 'unknown';
}

async function readKvFailures(kv, kvKey, now) {
  if (!kv) return [];
  try {
    const raw = await kv.get(kvKey);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return pruneFailureWindow(parsed?.timestamps, now);
  } catch {
    return [];
  }
}

async function checkLoginLimit(clientIp, kv, kvKey, now) {
  const memFresh = pruneFailureWindow(loginFailures.get(clientIp), now);
  if (memFresh.length === 0) loginFailures.delete(clientIp);
  else loginFailures.set(clientIp, memFresh);
  if (memFresh.length >= LOGIN_LIMIT_MAX_FAILS) {
    return { blocked: true, retryAfter: getRetryAfterSeconds(memFresh, now), timestamps: memFresh };
  }
  const kvFresh = await readKvFailures(kv, kvKey, now);
  if (kvFresh.length >= LOGIN_LIMIT_MAX_FAILS) {
    loginFailures.set(clientIp, kvFresh.slice(-LOGIN_LIMIT_MAX_FAILS));
    return { blocked: true, retryAfter: getRetryAfterSeconds(kvFresh, now), timestamps: kvFresh };
  }
  const merged = kvFresh.length > memFresh.length ? kvFresh : memFresh;
  return { blocked: false, retryAfter: 0, timestamps: merged };
}

function recordLoginFailure(clientIp, kv, kvKey, existingTimestamps, now, schedule) {
  if (!loginFailures.has(clientIp) && loginFailures.size >= MAX_LIMITER_BUCKETS) {
    pruneFailureBuckets(now);
  }
  const liveFresh = pruneFailureWindow(loginFailures.get(clientIp), now);
  const existingFresh = pruneFailureWindow(existingTimestamps, now);
  const base = liveFresh.length >= existingFresh.length ? liveFresh : existingFresh;
  base.push(now);
  const capped = base.slice(-LOGIN_LIMIT_MAX_FAILS);
  loginFailures.set(clientIp, capped);
  if (kv) {
    const ttl = Math.ceil(LOGIN_LIMIT_WINDOW_MS / 1000);
    schedule(kv.put(kvKey, JSON.stringify({ timestamps: capped }), { expirationTtl: ttl }));
  }
}

function clearLoginFailures(clientIp, kv, kvKey, schedule) {
  loginFailures.delete(clientIp);
  if (kv) {
    schedule(kv.delete(kvKey));
  }
}

function jsonResponse(payload, status = 200, extraHeaders = {}, { head = false, secure = false } = {}) {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    ...extraHeaders
  });
  if (secure) {
    headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  return new Response(head ? null : JSON.stringify(payload), { status, headers });
}

function getAction(params, pathname) {
  if (Array.isArray(params?.action)) {
    return params.action.join('/');
  }
  if (typeof params?.action === 'string' && params.action) {
    return params.action;
  }
  return pathname.replace(/^\/api\/auth\/?/, '');
}

async function readBodyWithLimit(request, maxBytes) {
  const declaredLength = Number(request.headers.get('Content-Length') || '0');
  if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
    return { tooLarge: true };
  }
  if (!request.body || typeof request.body.getReader !== 'function') {
    const text = await request.text();
    if (new TextEncoder().encode(text).byteLength > maxBytes) {
      return { tooLarge: true };
    }
    return { text };
  }
  const reader = request.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let total = 0;
  let text = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel('请求体过大').catch(() => {});
        return { tooLarge: true };
      }
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    return { text };
  } finally {
    reader.releaseLock();
  }
}

function isHttpsRequest(request, url) {
  const forwardedProto = (request.headers.get('X-Forwarded-Proto') || '').split(',').at(-1).trim().toLowerCase();
  return url.protocol === 'https:' || forwardedProto === 'https';
}

export async function onRequest(context) {
  const { request, env = {}, params, waitUntil } = context;
  const schedule = typeof waitUntil === 'function'
    ? promise => {
        try {
          waitUntil(Promise.resolve(promise).catch(() => {}));
        } catch {}
      }
    : promise => {
        Promise.resolve(promise).catch(() => {});
      };
  const url = new URL(request.url);
  const action = getAction(params, url.pathname);
  const secure = isHttpsRequest(request, url);
  const sessionSecret = typeof env.SESSION_SECRET === 'string' ? env.SESSION_SECRET.trim() : '';

  if (action === 'status') {
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return jsonResponse({ ok: false, error: 'Method Not Allowed' }, 405, { Allow: 'GET, HEAD' }, { secure });
    }
    const canonicalHash = await resolvePasswordHash({
      password: env.PASSWORD || '',
      passwordHash: env.PASSWORD_HASH || ''
    });
    const cookies = parseCookies(request.headers.get('Cookie') || '');
    const token = cookies[SESSION_COOKIE_NAME] || '';
    const authenticated = Boolean(
      canonicalHash && token && await verifySessionToken(token, canonicalHash, Date.now(), sessionSecret)
    );
    return jsonResponse({
      configured: Boolean(canonicalHash),
      authenticated
    }, 200, {}, { head: request.method === 'HEAD', secure });
  }

  if (action === 'login') {
    if (request.method !== 'POST') {
      return jsonResponse({ ok: false, error: 'Method Not Allowed' }, 405, { Allow: 'POST' }, { secure });
    }
    const canonicalHash = await resolvePasswordHash({
      password: env.PASSWORD || '',
      passwordHash: env.PASSWORD_HASH || ''
    });
    if (!canonicalHash) {
      return jsonResponse({ ok: false, error: '未配置访问密码' }, 503, {}, { secure });
    }

    const mediaType = (request.headers.get('Content-Type') || '').split(';')[0].trim().toLowerCase();
    if (mediaType !== 'application/json') {
      return jsonResponse({ ok: false, error: 'Content-Type 必须为 application/json' }, 415, {}, { secure });
    }

    const clientIp = getClientIp(request);
    const kv = env.AUTH_RATE_LIMIT_KV || null;
    const kvKey = kv ? `auth_fail:${await sha256Hex(clientIp)}` : '';
    const now = Date.now();
    const limitState = await checkLoginLimit(clientIp, kv, kvKey, now);
    if (limitState.blocked) {
      return jsonResponse({ ok: false, error: '尝试次数过多，请稍后再试' }, 429, {
        'Retry-After': String(limitState.retryAfter)
      }, { secure });
    }

    let body;
    try {
      const read = await readBodyWithLimit(request, MAX_LOGIN_BODY_BYTES);
      if (read.tooLarge) {
        return jsonResponse({ ok: false, error: '请求体过大' }, 413, {}, { secure });
      }
      const trimmedText = read.text.trim();
      if (!trimmedText) {
        return jsonResponse({ ok: false, error: '无效的 JSON 请求' }, 400, {}, { secure });
      }
      body = JSON.parse(trimmedText);
      if (typeof body !== 'object' || body === null || Array.isArray(body)) {
        return jsonResponse({ ok: false, error: '无效的 JSON 请求' }, 400, {}, { secure });
      }
    } catch {
      return jsonResponse({ ok: false, error: '无效的 JSON 请求' }, 400, {}, { secure });
    }

    // 校验密码前再次检查滑窗限制，缩小并发竞态窗口。
    const recheck = await checkLoginLimit(clientIp, kv, kvKey, Date.now());
    if (recheck.blocked) {
      return jsonResponse({ ok: false, error: '尝试次数过多，请稍后再试' }, 429, {
        'Retry-After': String(recheck.retryAfter)
      }, { secure });
    }

    const password = typeof body?.password === 'string' ? body.password : '';
    const hash = typeof body?.hash === 'string' ? body.hash : '';
    const valid = await verifyPasswordInput({ password, hash }, canonicalHash);
    if (!valid) {
      recordLoginFailure(clientIp, kv, kvKey, recheck.timestamps, Date.now(), schedule);
      return jsonResponse({ ok: false, error: '密码错误' }, 401, {}, { secure });
    }

    clearLoginFailures(clientIp, kv, kvKey, schedule);
    const token = await createSessionToken(canonicalHash, Date.now(), SESSION_TTL_MS, sessionSecret);
    const maxAgeSeconds = Math.floor(SESSION_TTL_MS / 1000);
    return jsonResponse({ ok: true }, 200, {
      'Set-Cookie': buildSetCookieHeader(token, { secure, maxAgeSeconds })
    }, { secure });
  }

  if (action === 'logout') {
    if (request.method !== 'POST') {
      return jsonResponse({ ok: false, error: 'Method Not Allowed' }, 405, { Allow: 'POST' }, { secure });
    }
    return jsonResponse({ ok: true }, 200, {
      'Set-Cookie': buildClearCookieHeader({ secure })
    }, { secure });
  }

  return jsonResponse({ ok: false, error: 'Not Found' }, 404, {}, { secure });
}
