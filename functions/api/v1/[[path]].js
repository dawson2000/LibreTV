import { handleApi } from '../../../server-api/api.mjs';
import {
  buildApiCorsHeaders,
  isHttpsWebRequest
} from '../../../server-api/http-utils.mjs';
import {
  HSTS_HEADER,
  PERMISSIONS_POLICY
} from '../../../server-api/proxy-headers.mjs';
import { fetchWebText } from '../../../server-api/web-fetch.mjs';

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
  const response = await handleApi(request, { apiKey, fetchText: fetchWebText, signal: request.signal });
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
