import { resolvePasswordHash, renderEnvInjection } from '../server-api/auth.mjs';

export async function onRequest(context) {
  const { env, next } = context;
  const response = await next();
  const contentType = response.headers.get('content-type') || '';

  if (contentType.includes('text/html') && response.status !== 204 && response.status !== 304) {
    const html = await response.text();
    const canonicalHash = await resolvePasswordHash({
      password: env.PASSWORD || '',
      passwordHash: env.PASSWORD_HASH || ''
    });
    const rendered = renderEnvInjection(html, {
      passwordConfigured: Boolean(canonicalHash)
    });

    const headers = new Headers(response.headers);
    headers.delete('content-length');
    return new Response(rendered, {
      headers,
      status: response.status,
      statusText: response.statusText
    });
  }

  return response;
}
