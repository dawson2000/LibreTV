import { handleApi } from '../../../server-api/api.mjs';

const MAX_BYTES = 12 * 1024 * 1024;
const USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36';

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
    const response = await fetch(url, {
      signal,
      headers: {
        'User-Agent': USER_AGENT,
        Accept: accept,
        ...(referer ? { Referer: referer } : {})
      }
    });
    if (!response.ok) {
      await response.body?.cancel?.().catch(() => {});
      throw new Error(`HTTP ${response.status}`);
    }
    if (Number(response.headers.get('content-length')) > MAX_BYTES) {
      await response.body?.cancel?.('内容过大').catch(() => {});
      throw new Error('内容过大');
    }
    return { body: await readTextWithLimit(response, MAX_BYTES), url: response.url };
  } finally {
    cleanup();
  }
}

export const onRequest = ({ request, env }) => handleApi(request, { apiKey: env.API_KEY, fetchText, signal: request.signal });
