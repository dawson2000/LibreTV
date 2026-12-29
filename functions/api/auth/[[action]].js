import {
  SESSION_COOKIE_NAME,
  ADMIN_SESSION_COOKIE_NAME,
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
import {
  isAllowedLogoutOrigin,
  isHttpsWebRequest
} from '../../../server-api/http-utils.mjs';
import {
  HSTS_HEADER,
  PERMISSIONS_POLICY
} from '../../../server-api/proxy-headers.mjs';
import {
  createRateLimiter,
  pruneWindow
} from '../../../server-api/rate-limit.mjs';

const MAX_LOGIN_BODY_BYTES = 4096;
const LOGIN_LIMIT_MAX_FAILS = 15;
const LOGIN_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const MAX_LIMITER_BUCKETS = 4096;

const loginFailureLimiter = createRateLimiter({
  windowMs: LOGIN_LIMIT_WINDOW_MS,
  max: LOGIN_LIMIT_MAX_FAILS,
  maxEntries: MAX_LIMITER_BUCKETS
});

function getClientIp(request) {
  return (request.headers.get('CF-Connecting-IP') || '').trim() || 'unknown';
}

async function readKvFailures(kv, kvKey, now) {
  if (!kv) return [];
  try {
    const raw = await kv.get(kvKey);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return pruneWindow(parsed?.timestamps, LOGIN_LIMIT_WINDOW_MS, now);
  } catch {
    return [];
  }
}

async function checkLoginLimit(clientIp, kv, kvKey, now) {
  const mem = loginFailureLimiter.check(clientIp, now);
  if (mem.blocked) {
    return mem;
  }
  const kvFresh = await readKvFailures(kv, kvKey, now);
  if (kvFresh.length >= LOGIN_LIMIT_MAX_FAILS) {
    return loginFailureLimiter.sync(clientIp, kvFresh.slice(-LOGIN_LIMIT_MAX_FAILS), now);
  }
  const merged = kvFresh.length > mem.timestamps.length ? kvFresh : mem.timestamps;
  return { blocked: false, retryAfter: 0, timestamps: merged };
}

function recordLoginFailure(clientIp, kv, kvKey, existingTimestamps, now, schedule) {
  const { timestamps } = loginFailureLimiter.record(clientIp, now, {
    seedTimestamps: existingTimestamps,
    cap: true
  });
  if (kv) {
    const ttl = Math.ceil(LOGIN_LIMIT_WINDOW_MS / 1000);
    schedule(kv.put(kvKey, JSON.stringify({ timestamps }), { expirationTtl: ttl }));
  }
}

function clearLoginFailures(clientIp, kv, kvKey, schedule) {
  loginFailureLimiter.reset(clientIp);
  if (kv) {
    schedule(kv.delete(kvKey));
  }
}

function jsonResponse(payload, status = 200, extraHeaders = {}, { head = false, secure = false, setCookies = [] } = {}) {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': PERMISSIONS_POLICY,
    ...extraHeaders
  });
  for (const cookie of setCookies) {
    headers.append('Set-Cookie', cookie);
  }
  if (secure) {
    headers.set('Strict-Transport-Security', HSTS_HEADER);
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
  const secure = isHttpsWebRequest(request, url);
  const sessionSecret = typeof env.SESSION_SECRET === 'string' ? env.SESSION_SECRET.trim() : '';

  if (action === 'status') {
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return jsonResponse({ ok: false, error: 'Method Not Allowed' }, 405, { Allow: 'GET, HEAD' }, { secure });
    }
    const canonicalHash = await resolvePasswordHash({
      password: env.PASSWORD || '',
      passwordHash: env.PASSWORD_HASH || ''
    });
    const adminCanonicalHash = await resolvePasswordHash({
      password: env.ADMINPASSWORD || '',
      passwordHash: env.ADMINPASSWORD_HASH || ''
    });
    const cookies = parseCookies(request.headers.get('Cookie') || '');
    const token = cookies[SESSION_COOKIE_NAME] || '';
    const adminToken = cookies[ADMIN_SESSION_COOKIE_NAME] || '';
    const authenticated = Boolean(
      canonicalHash && token && await verifySessionToken(token, canonicalHash, Date.now(), sessionSecret, 'session')
    );
    const adminConfigured = Boolean(adminCanonicalHash);
    const adminAuthenticated = Boolean(
      adminConfigured && authenticated && adminToken &&
      await verifySessionToken(adminToken, adminCanonicalHash, Date.now(), sessionSecret, 'admin')
    );
    return jsonResponse({
      configured: Boolean(canonicalHash),
      authenticated,
      adminConfigured,
      adminAuthenticated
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

  if (action === 'admin-login') {
    if (request.method !== 'POST') {
      return jsonResponse({ ok: false, error: 'Method Not Allowed' }, 405, { Allow: 'POST' }, { secure });
    }
    const canonicalHash = await resolvePasswordHash({
      password: env.PASSWORD || '',
      passwordHash: env.PASSWORD_HASH || ''
    });
    const cookies = parseCookies(request.headers.get('Cookie') || '');
    const sessionToken = cookies[SESSION_COOKIE_NAME] || '';
    const hasSiteSession = Boolean(
      canonicalHash && sessionToken && await verifySessionToken(sessionToken, canonicalHash, Date.now(), sessionSecret, 'session')
    );
    if (!hasSiteSession) {
      return jsonResponse({ ok: false, code: 'session_required', error: '请先完成访问验证' }, 401, {}, { secure });
    }
    const adminCanonicalHash = await resolvePasswordHash({
      password: env.ADMINPASSWORD || '',
      passwordHash: env.ADMINPASSWORD_HASH || ''
    });
    if (!adminCanonicalHash) {
      return jsonResponse({ ok: false, error: '未配置设置密码' }, 503, {}, { secure });
    }

    const mediaType = (request.headers.get('Content-Type') || '').split(';')[0].trim().toLowerCase();
    if (mediaType !== 'application/json') {
      return jsonResponse({ ok: false, error: 'Content-Type 必须为 application/json' }, 415, {}, { secure });
    }

    const clientIp = getClientIp(request);
    const limitKey = `admin:${clientIp}`;
    const kv = env.AUTH_RATE_LIMIT_KV || null;
    const kvKey = kv ? `admin_auth_fail:${await sha256Hex(clientIp)}` : '';
    const now = Date.now();
    const limitState = await checkLoginLimit(limitKey, kv, kvKey, now);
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

    const recheck = await checkLoginLimit(limitKey, kv, kvKey, Date.now());
    if (recheck.blocked) {
      return jsonResponse({ ok: false, error: '尝试次数过多，请稍后再试' }, 429, {
        'Retry-After': String(recheck.retryAfter)
      }, { secure });
    }

    const password = typeof body?.password === 'string' ? body.password : '';
    const hash = typeof body?.hash === 'string' ? body.hash : '';
    const valid = await verifyPasswordInput({ password, hash }, adminCanonicalHash);
    if (!valid) {
      recordLoginFailure(limitKey, kv, kvKey, recheck.timestamps, Date.now(), schedule);
      return jsonResponse({ ok: false, error: '设置密码错误' }, 401, {}, { secure });
    }

    clearLoginFailures(limitKey, kv, kvKey, schedule);
    const token = await createSessionToken(adminCanonicalHash, Date.now(), SESSION_TTL_MS, sessionSecret, 'admin');
    const maxAgeSeconds = Math.floor(SESSION_TTL_MS / 1000);
    return jsonResponse({ ok: true }, 200, {
      'Set-Cookie': buildSetCookieHeader(token, {
        secure,
        maxAgeSeconds,
        cookieName: ADMIN_SESSION_COOKIE_NAME
      })
    }, { secure });
  }

  if (action === 'logout') {
    if (request.method !== 'POST') {
      return jsonResponse({ ok: false, error: 'Method Not Allowed' }, 405, { Allow: 'POST' }, { secure });
    }
    const expectedOrigin = secure && url.protocol === 'http:' ? `https://${url.host}` : url.origin;
    if (!isAllowedLogoutOrigin({
      origin: request.headers.get('Origin') || '',
      secFetchSite: request.headers.get('Sec-Fetch-Site') || '',
      expectedOrigin
    })) {
      return jsonResponse({ ok: false, error: '拒绝跨站退出登录请求' }, 403, {}, { secure });
    }
    return jsonResponse({ ok: true }, 200, {}, {
      secure,
      setCookies: [
        buildClearCookieHeader({ secure }),
        buildClearCookieHeader({ secure, cookieName: ADMIN_SESSION_COOKIE_NAME })
      ]
    });
  }

  return jsonResponse({ ok: false, error: 'Not Found' }, 404, {}, { secure });
}
