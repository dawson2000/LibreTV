import {
  SESSION_COOKIE_NAME,
  SESSION_TTL_MS,
  buildClearCookieHeader,
  buildSetCookieHeader,
  parseCookies,
  resolvePasswordHash,
  createSessionToken,
  verifyPasswordInput,
  verifySessionToken
} from '../../../server-api/auth.mjs';

const MAX_LOGIN_BODY_BYTES = 4096;

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders
  });
  return new Response(JSON.stringify(payload), { status, headers });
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

export async function onRequest(context) {
  const { request, env, params } = context;
  const url = new URL(request.url);
  const action = getAction(params, url.pathname);
  const secure = url.protocol === 'https:';

  if (action === 'status') {
    if (request.method !== 'GET') {
      return jsonResponse({ ok: false, error: 'Method Not Allowed' }, 405, { Allow: 'GET' });
    }
    const canonicalHash = await resolvePasswordHash({
      password: env.PASSWORD || '',
      passwordHash: env.PASSWORD_HASH || ''
    });
    const cookies = parseCookies(request.headers.get('Cookie') || '');
    const token = cookies[SESSION_COOKIE_NAME] || '';
    const authenticated = Boolean(
      canonicalHash && token && await verifySessionToken(token, canonicalHash)
    );
    return jsonResponse({
      configured: Boolean(canonicalHash),
      authenticated
    });
  }

  if (action === 'login') {
    if (request.method !== 'POST') {
      return jsonResponse({ ok: false, error: 'Method Not Allowed' }, 405, { Allow: 'POST' });
    }
    const canonicalHash = await resolvePasswordHash({
      password: env.PASSWORD || '',
      passwordHash: env.PASSWORD_HASH || ''
    });
    if (!canonicalHash) {
      return jsonResponse({ ok: false, error: '未配置访问密码' }, 503);
    }

    const declaredLength = Number(request.headers.get('Content-Length') || '0');
    if (declaredLength > MAX_LOGIN_BODY_BYTES) {
      return jsonResponse({ ok: false, error: '请求体过大' }, 413);
    }

    let body;
    try {
      const rawText = await request.text();
      if (new TextEncoder().encode(rawText).byteLength > MAX_LOGIN_BODY_BYTES) {
        return jsonResponse({ ok: false, error: '请求体过大' }, 413);
      }
      body = rawText ? JSON.parse(rawText) : {};
    } catch {
      return jsonResponse({ ok: false, error: '无效的 JSON 请求' }, 400);
    }

    const password = typeof body?.password === 'string' ? body.password : '';
    const hash = typeof body?.hash === 'string' ? body.hash : '';
    const valid = await verifyPasswordInput({ password, hash }, canonicalHash);
    if (!valid) {
      return jsonResponse({ ok: false, error: '密码错误' }, 401);
    }

    const token = await createSessionToken(canonicalHash);
    const maxAgeSeconds = Math.floor(SESSION_TTL_MS / 1000);
    return jsonResponse({ ok: true }, 200, {
      'Set-Cookie': buildSetCookieHeader(token, { secure, maxAgeSeconds })
    });
  }

  if (action === 'logout') {
    if (request.method !== 'POST') {
      return jsonResponse({ ok: false, error: 'Method Not Allowed' }, 405, { Allow: 'POST' });
    }
    return jsonResponse({ ok: true }, 200, {
      'Set-Cookie': buildClearCookieHeader({ secure })
    });
  }

  return jsonResponse({ ok: false, error: 'Not Found' }, 404);
}
