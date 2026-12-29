// 零依赖跨运行时 HTTP 辅助模块：不使用 node:* 内置模块，兼容 Node 20+ 与 Cloudflare Workers。

const ENCODER = new TextEncoder();
const NOOP = () => {};

function createTimeoutError() {
  if (typeof DOMException === 'function') {
    return new DOMException('The operation was aborted due to timeout', 'TimeoutError');
  }
  return Object.assign(new Error('TimeoutError'), { name: 'TimeoutError' });
}

/**
 * 组合超时与外部 AbortSignal，或组合两个 AbortSignal。
 * - `combineSignal(timeoutMs, outerSignal)`: 使用可显式取消的定时器（收头后可调用 clearHeaderTimeout 撤除收头超时，不误杀长连接流）。
 * - `combineSignal(signalA, signalB)`: 合并两个 AbortSignal，任一中止即中止返回信号。
 */
export function combineSignal(timeoutOrSignal, outerSignal) {
  if (typeof timeoutOrSignal === 'number') {
    const timeoutMs = timeoutOrSignal > 0 && Number.isFinite(timeoutOrSignal) ? timeoutOrSignal : 0;
    if (!timeoutMs) {
      return { signal: outerSignal || undefined, clearHeaderTimeout: NOOP, cleanup: NOOP };
    }
    const controller = new AbortController();
    let timer = null;

    const clearHeaderTimeout = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
    };

    const onOuterAbort = () => {
      clearHeaderTimeout();
      controller.abort(outerSignal.reason);
    };

    if (outerSignal?.aborted) {
      controller.abort(outerSignal.reason);
      return { signal: controller.signal, clearHeaderTimeout: NOOP, cleanup: NOOP };
    }

    timer = setTimeout(() => {
      timer = null;
      controller.abort(createTimeoutError());
    }, timeoutMs);
    timer.unref?.();

    if (outerSignal) {
      outerSignal.addEventListener('abort', onOuterAbort, { once: true });
    }

    const cleanup = () => {
      clearHeaderTimeout();
      if (outerSignal) {
        outerSignal.removeEventListener('abort', onOuterAbort);
      }
    };

    return { signal: controller.signal, clearHeaderTimeout, cleanup };
  }

  const first = timeoutOrSignal || null;
  const second = outerSignal || null;
  if (!first) return { signal: second || undefined, clearHeaderTimeout: NOOP, cleanup: NOOP };
  if (!second) return { signal: first, clearHeaderTimeout: NOOP, cleanup: NOOP };

  if (typeof AbortSignal.any === 'function') {
    return { signal: AbortSignal.any([first, second]), clearHeaderTimeout: NOOP, cleanup: NOOP };
  }

  const controller = new AbortController();
  const onFirst = () => controller.abort(first.reason);
  const onSecond = () => controller.abort(second.reason);
  if (first.aborted) onFirst();
  else if (second.aborted) onSecond();
  else {
    first.addEventListener('abort', onFirst, { once: true });
    second.addEventListener('abort', onSecond, { once: true });
  }
  return {
    signal: controller.signal,
    clearHeaderTimeout: NOOP,
    cleanup: () => {
      first.removeEventListener('abort', onFirst);
      second.removeEventListener('abort', onSecond);
    }
  };
}

export function buildApiCorsHeaders(rawCorsOrigin = '') {
  const origin = String(rawCorsOrigin ?? '').trim() || '*';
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

/**
 * 退出登录 CSRF 防护：
 * - 浏览器跨站请求（Sec-Fetch-Site 为 cross-site / same-site，或 Origin 与当前站源不一致/为 null）一律拒绝 (403)；
 * - 同源浏览器请求（Sec-Fetch-Site: same-origin 且 Origin 匹配）与不带 Origin / Sec-Fetch-Site 的非浏览器直连（如 curl）放行。
 */
export function isAllowedLogoutOrigin({ origin = '', secFetchSite = '', expectedOrigin = '' } = {}) {
  const site = String(secFetchSite || '').trim().toLowerCase();
  if (site && site !== 'same-origin' && site !== 'none') {
    return false;
  }
  const rawOrigin = String(origin || '').trim();
  if (!rawOrigin) {
    return true;
  }
  if (rawOrigin.toLowerCase() === 'null' || !expectedOrigin) {
    return false;
  }
  try {
    return new URL(rawOrigin).origin === new URL(expectedOrigin).origin;
  } catch {
    return false;
  }
}

export function isHttpsWebRequest(request, parsedUrl = null) {
  if (!request) return false;
  let isHttpsUrl = false;
  try {
    const url = parsedUrl || new URL(request.url);
    isHttpsUrl = url.protocol === 'https:';
  } catch {}
  const forwardedProto = (request.headers?.get('X-Forwarded-Proto') || '').split(',').at(-1).trim().toLowerCase();
  return isHttpsUrl || forwardedProto === 'https';
}

export async function readResponseTextWithLimit(response, maxBytes, { message = '内容过大', status } = {}) {
  const makeError = () => {
    const err = new Error(message);
    if (status !== undefined) err.status = status;
    return err;
  };

  const rawLength = response.headers?.get?.('content-length');
  if (rawLength !== null && rawLength !== undefined && String(rawLength).trim() !== '') {
    const declaredLength = Number(rawLength);
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      await response.body?.cancel?.(message).catch(() => {});
      throw makeError();
    }
  }

  if (!response.body || typeof response.body.getReader !== 'function') {
    const text = await response.text();
    if (ENCODER.encode(text).byteLength > maxBytes) {
      throw makeError();
    }
    return text;
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let total = 0;
  let text = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel(message).catch(() => {});
        throw makeError();
      }
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    return text;
  } finally {
    reader.releaseLock();
  }
}
