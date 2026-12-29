import { resolvePasswordHash, renderEnvInjection } from '../server-api/auth.mjs';

const HTML_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https: http:; media-src 'self' blob: https: http:; connect-src 'self' https: http: blob: data:; worker-src 'self' blob:; frame-ancestors 'self'; base-uri 'self'; object-src 'none'";

function isHttpsRequest(request) {
  if (!request) return false;
  const forwardedProto = (request.headers?.get('X-Forwarded-Proto') || '').split(',').at(-1).trim().toLowerCase();
  if (forwardedProto) return forwardedProto === 'https';
  try {
    return new URL(request.url).protocol === 'https:';
  } catch {
    return false;
  }
}

export async function onRequest(context) {
  const { request, env = {}, next } = context;
  const response = await next();
  const contentType = response.headers.get('content-type') || '';

  if (contentType.includes('text/html') && response.status !== 204 && response.status !== 304) {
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
    headers.set('Referrer-Policy', 'no-referrer');
    headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    headers.set('Content-Security-Policy', HTML_CSP);
    headers.set('X-Content-Type-Options', 'nosniff');
    if (isHttpsRequest(request)) {
      headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    return new Response(rendered, {
      headers,
      status: response.status,
      statusText: response.statusText
    });
  }

  return response;
}
