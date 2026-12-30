import { resolvePasswordHash, renderEnvInjection } from '../server-api/auth.mjs';

const HTML_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https: http:; media-src 'self' blob: https: http:; connect-src 'self' https: http: blob: data:; worker-src 'self' blob:; frame-ancestors 'self'; base-uri 'self'; object-src 'none'";
const HSTS_HEADER = 'max-age=31536000; includeSubDomains';
const PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=()';

const ALLOWED_HTML_PATHS = new Set([
  '/',
  '/index.html',
  '/player.html',
  '/watch.html',
  '/cast.html',
  '/diagnostics.html',
  '/about.html',
  '/offline.html',
  '/player',
  '/watch',
  '/cast',
  '/diagnostics',
  '/about',
  '/offline'
]);

const ALLOWED_STATIC_PATHS = new Set([
  '/manifest.json',
  '/robots.txt',
  '/service-worker.js',
  '/VERSION.txt',
  '/favicon.ico'
]);

const ALLOWED_PREFIXES = ['/js/', '/css/', '/libs/', '/image/', '/download/'];

function isHttpsRequest(request) {
  if (!request) return false;
  let isHttpsUrl = false;
  try {
    isHttpsUrl = new URL(request.url).protocol === 'https:';
  } catch {}
  const forwardedProto = (request.headers?.get('X-Forwarded-Proto') || '').split(',').at(-1).trim().toLowerCase();
  return isHttpsUrl || forwardedProto === 'https';
}

function applyBaselineSecurityHeaders(headers, request) {
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'SAMEORIGIN');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('Permissions-Policy', PERMISSIONS_POLICY);
  if (isHttpsRequest(request)) {
    headers.set('Strict-Transport-Security', HSTS_HEADER);
  }
}

function notFoundResponse(request) {
  const headers = new Headers({
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  applyBaselineSecurityHeaders(headers, request);
  return new Response('Not Found', { status: 404, headers });
}

function hasUnsafePathSequence(pathname, decodedPath) {
  if (
    !decodedPath ||
    decodedPath.includes('\0') ||
    decodedPath.includes('\\') ||
    decodedPath.includes('//') ||
    decodedPath.includes('..') ||
    /%2e%2e|%252e/i.test(pathname)
  ) {
    return true;
  }
  const segments = decodedPath.split('/').slice(1);
  return segments.some(seg => seg === '.' || seg.startsWith('.'));
}

function isSearchRoute(pathname, decodedPath) {
  return (
    pathname.startsWith('/s=') &&
    pathname.length > 3 &&
    !pathname.slice(3).includes('/') &&
    !decodedPath.slice(3).includes('/')
  );
}

function isHtmlPagePath(pathname, decodedPath) {
  return ALLOWED_HTML_PATHS.has(pathname) || isSearchRoute(pathname, decodedPath);
}

function isAllowedApiPath(pathname, decodedPath) {
  if (hasUnsafePathSequence(pathname, decodedPath)) {
    return false;
  }
  const matches = value => (
    value === '/api/auth' ||
    value.startsWith('/api/auth/') ||
    value === '/api/v1' ||
    value.startsWith('/api/v1/')
  );
  return matches(pathname) && matches(decodedPath);
}

function isAllowedRuntimePath(pathname, decodedPath) {
  if (hasUnsafePathSequence(pathname, decodedPath)) {
    return false;
  }
  if (ALLOWED_HTML_PATHS.has(pathname) || ALLOWED_STATIC_PATHS.has(pathname)) {
    return true;
  }
  if (isSearchRoute(pathname, decodedPath)) {
    return true;
  }
  if (decodedPath.endsWith('/')) {
    return false;
  }
  return ALLOWED_PREFIXES.some(prefix => pathname.startsWith(prefix) && pathname.length > prefix.length);
}

export async function onRequest(context) {
  const { request, env = {}, next } = context;

  let pathname = null;
  let decodedPath = null;
  if (request) {
    try {
      pathname = new URL(request.url).pathname;
    } catch {
      return notFoundResponse(request);
    }

    if (pathname === '/proxy' || pathname.startsWith('/proxy/')) {
      return next();
    }

    if (pathname === '/api' || pathname.startsWith('/api/')) {
      let apiDecoded;
      try {
        apiDecoded = decodeURIComponent(pathname);
      } catch {
        return notFoundResponse(request);
      }
      if (!isAllowedApiPath(pathname, apiDecoded)) {
        return notFoundResponse(request);
      }
      return next();
    }

    try {
      decodedPath = decodeURIComponent(pathname);
    } catch {
      return notFoundResponse(request);
    }

    if (!isAllowedRuntimePath(pathname, decodedPath)) {
      return notFoundResponse(request);
    }
  }

  let nextRequest = request;
  if (request && pathname !== null && isHtmlPagePath(pathname, decodedPath)) {
    const reqHeaders = new Headers(request.headers);
    reqHeaders.delete('if-none-match');
    reqHeaders.delete('if-modified-since');
    nextRequest = new Request(request, { headers: reqHeaders });
  }

  const response = await (nextRequest !== request ? next(nextRequest) : next());
  const contentType = response.headers.get('content-type') || '';
  const mediaType = contentType.split(';', 1)[0].trim().toLowerCase();

  if (mediaType === 'text/html' && response.status !== 204 && response.status !== 304) {
    const html = await response.text();
    const canonicalHash = await resolvePasswordHash({
      password: env.PASSWORD || '',
      passwordHash: env.PASSWORD_HASH || ''
    });
    // SESSION_SECRET 仅在服务端会话签名/校验阶段使用，不注入 HTML。
    const rendered = renderEnvInjection(html, {
      passwordConfigured: Boolean(canonicalHash)
    });

    const headers = new Headers(response.headers);
    headers.delete('content-length');
    headers.delete('etag');
    headers.delete('last-modified');
    headers.set('Cache-Control', 'no-store');
    headers.set('Content-Security-Policy', HTML_CSP);
    applyBaselineSecurityHeaders(headers, request);
    return new Response(request?.method === 'HEAD' ? null : rendered, {
      headers,
      status: response.status,
      statusText: response.statusText
    });
  }

  const headers = new Headers(response.headers);
  applyBaselineSecurityHeaders(headers, request);
  const emptyStatus = response.status === 204 || response.status === 304 || response.status === 205;
  return new Response(emptyStatus || request?.method === 'HEAD' ? null : response.body, {
    headers,
    status: response.status,
    statusText: response.statusText
  });
}
