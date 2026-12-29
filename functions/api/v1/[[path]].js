import { handleApi } from '../../../server-api/api.mjs';
import { isValidPublicUrl, stripUrlCredentialsAndHash } from '../../../server-api/ssrf.mjs';

const MAX_BYTES = 12 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36';

function buildCorsHeaders(env = {}) {
  const rawOrigin = typeof env.CORS_ORIGIN === 'string' ? env.CORS_ORIGIN.trim() : '';
  const origin = rawOrigin || '*';
  const headers = {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key'
  };
  if (origin !== '*') {
    headers.Vary = 'Origin';
  }
  return headers;
}

function combineSignal(timeout, outerSignal) {
  const timeoutSignal = timeout ? AbortSignal.timeout(timeout) : null;
  if (!outerSignal) return { signal: timeoutSignal || undefined, cleanup: () => {} };
  if (!timeoutSignal) return { signal: outerSignal, cleanup: () => {} };
  if (typeof AbortSignal.any === 'function') {
    return { signal: AbortSignal.any([timeoutSignal, outerSignal]), cleanup: () => {} };
  }
  const controller = new AbortController();
  const onTimeout = () => controller.abort(timeoutSignal.reason);
  const onOuter = () => controller.abort(outerSignal.reason);
  if (timeoutSignal.aborted) onTimeout();
  else if (outerSignal.aborted) onOuter();
  else {
    timeoutSignal.addEventListener('abort', onTimeout, { once: true });
    outerSignal.addEventListener('abort', onOuter, { once: true });
  }
  return {
    signal: controller.signal,
    cleanup: () => {
      timeoutSignal.removeEventListener('abort', onTimeout);
      outerSignal.removeEventListener('abort', onOuter);
    }
  };
}

async function readTextWithLimit(response, maxBytes) {
  if (!response.body || typeof response.body.getReader !== 'function') {
    const body = await response.text();
    if (new TextEncoder().encode(body).byteLength > maxBytes) throw new Error('内容过大');
    return body;
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let total = 0;
  let body = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel('内容过大').catch(() => {});
        throw new Error('内容过大');
      }
      body += decoder.decode(value, { stream: true });
    }
    body += decoder.decode();
    return body;
  } finally {
    reader.releaseLock();
  }
}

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
      if (Number(response.headers.get('content-length')) > MAX_BYTES) {
        await response.body?.cancel?.('内容过大').catch(() => {});
        throw new Error('内容过大');
      }
      return { body: await readTextWithLimit(response, MAX_BYTES), url: currentUrl };
    }
    throw new Error('重定向次数过多');
  } finally {
    cleanup();
  }
}

export function onRequestOptions({ env = {} } = {}) {
  return new Response(null, {
    status: 204,
    headers: {
      ...buildCorsHeaders(env),
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    }
  });
}

export async function onRequest({ request, env = {} }) {
  if (request.method === 'OPTIONS') {
    return onRequestOptions({ env });
  }
  const corsHeaders = buildCorsHeaders(env);
  const apiKey = typeof env.API_KEY === 'string' ? env.API_KEY : '';
  const response = await handleApi(request, { apiKey, fetchText, signal: request.signal });
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(corsHeaders)) {
    headers.set(key, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}
