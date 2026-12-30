import { handleApi } from '../../../server-api/api.mjs';
import {
  buildApiCorsHeaders,
  combineSignal,
  isHttpsWebRequest,
  readResponseTextWithLimit
} from '../../../server-api/http-utils.mjs';
import {
  HSTS_HEADER,
  PERMISSIONS_POLICY
} from '../../../server-api/proxy-headers.mjs';
import { isValidPublicUrl, stripUrlCredentialsAndHash } from '../../../server-api/ssrf.mjs';

const MAX_BYTES = 12 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36';

async function fetchText(url, { timeout, accept = '*/*', referer, signal: outerSignal } = {}) {
  const { signal, cleanup } = combineSignal(timeout, outerSignal);
  try {
    let currentUrl;
    try {
      currentUrl = stripUrlCredentialsAndHash(String(url || '')).href;
    } catch {
      throw new Error('禁止访问私有或本地网络地址');
    }
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      if (!isValidPublicUrl(currentUrl)) {
        throw new Error('禁止访问私有或本地网络地址');
      }
      const response = await fetch(currentUrl, {
        signal,
        redirect: 'manual',
        headers: {
          'User-Agent': USER_AGENT,
          Accept: accept,
          ...(referer ? { Referer: referer } : {})
        }
      });
      if (REDIRECT_STATUSES.has(response.status)) {
        const location = response.headers.get('location');
        await response.body?.cancel?.().catch(() => {});
        if (!location) {
          throw new Error(`HTTP ${response.status}`);
        }
        if (hop === MAX_REDIRECTS) {
          throw new Error('重定向次数过多');
        }
        let nextUrl;
        try {
          nextUrl = stripUrlCredentialsAndHash(new URL(location, currentUrl)).href;
        } catch {
          throw new Error('无效的重定向地址');
        }
        if (!isValidPublicUrl(nextUrl)) {
          throw new Error('禁止访问私有或本地网络地址');
        }
        currentUrl = nextUrl;
        continue;
      }
      if (!response.ok) {
        await response.body?.cancel?.().catch(() => {});
        throw new Error(`HTTP ${response.status}`);
      }
      return { body: await readResponseTextWithLimit(response, MAX_BYTES, { message: '内容过大' }), url: currentUrl };
    }
    throw new Error('重定向次数过多');
  } finally {
    cleanup();
  }
}

function applyApiV1SecurityHeaders(headers, request) {
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('Permissions-Policy', PERMISSIONS_POLICY);
  if (isHttpsWebRequest(request)) {
    headers.set('Strict-Transport-Security', HSTS_HEADER);
  }
}

export function onRequestOptions({ request, env = {} } = {}) {
  const headers = new Headers({
    ...buildApiCorsHeaders(env.CORS_ORIGIN),
    'Cache-Control': 'no-store'
  });
  applyApiV1SecurityHeaders(headers, request);
  return new Response(null, { status: 204, headers });
}

export async function onRequest({ request, env = {} }) {
  if (request.method === 'OPTIONS') {
    return onRequestOptions({ request, env });
  }
  const corsHeaders = buildApiCorsHeaders(env.CORS_ORIGIN);
  const apiKey = typeof env.API_KEY === 'string' ? env.API_KEY : '';
  const response = await handleApi(request, { apiKey, fetchText, signal: request.signal });
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(corsHeaders)) {
    headers.set(key, value);
  }
  applyApiV1SecurityHeaders(headers, request);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}
