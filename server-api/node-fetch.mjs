// Node 下取网页内容：不依赖任何 npm 包，拒绝内网地址，跳转后的地址同样检查。
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import zlib from 'node:zlib';
import {
  isPrivateAddress,
  isValidPublicUrl,
  matchesBlockedIpPrefix,
  stripUrlCredentialsAndHash
} from './ssrf.mjs';

export { isPrivateAddress, isValidPublicUrl };

const MAX_BYTES = 12 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const MAX_CONTENT_ENCODINGS = 4;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36';
const DECODERS = Object.assign(Object.create(null), {
  gzip: zlib.createGunzip,
  'x-gzip': zlib.createGunzip,
  deflate: zlib.createInflate,
  br: zlib.createBrotliDecompress
});

export function combineSignal(timeout, outerSignal) {
  const timeoutSignal = timeout ? AbortSignal.timeout(timeout) : null;
  if (!outerSignal) return { signal: timeoutSignal || undefined, cleanup: () => {} };
  if (!timeoutSignal) return { signal: outerSignal, cleanup: () => {} };
  if (typeof AbortSignal.any === 'function') {
    return { signal: AbortSignal.any([outerSignal, timeoutSignal]), cleanup: () => {} };
  }
  const controller = new AbortController();
  const onOuter = () => controller.abort(outerSignal.reason);
  const onTimeout = () => controller.abort(timeoutSignal.reason);
  if (outerSignal.aborted) onOuter();
  else if (timeoutSignal.aborted) onTimeout();
  else {
    outerSignal.addEventListener('abort', onOuter, { once: true });
    timeoutSignal.addEventListener('abort', onTimeout, { once: true });
  }
  return {
    signal: controller.signal,
    cleanup: () => {
      outerSignal.removeEventListener('abort', onOuter);
      timeoutSignal.removeEventListener('abort', onTimeout);
    }
  };
}

export function buildDecoderChain(response, encodingHeader) {
  const raw = Array.isArray(encodingHeader) ? encodingHeader.join(',') : String(encodingHeader || '');
  const codings = raw
    .split(',')
    .map(part => part.toLowerCase().trim())
    .filter(part => part && part !== 'identity');
  if (!codings.length) {
    return { stream: response, decoders: [], codings: [], unsupported: null };
  }
  if (codings.length > MAX_CONTENT_ENCODINGS) {
    return { stream: response, decoders: [], codings, unsupported: 'too-many-encodings' };
  }
  const reversed = [...codings].reverse();
  for (const coding of reversed) {
    if (!Object.hasOwn(DECODERS, coding)) {
      return { stream: response, decoders: [], codings, unsupported: coding };
    }
  }
  const decoders = [];
  let stream = response;
  for (const coding of reversed) {
    const decoder = DECODERS[coding]();
    decoders.push(decoder);
    if (stream) {
      stream = stream.pipe(decoder);
    }
  }
  return { stream, decoders, codings, unsupported: null };
}

function parseBlockedIpPrefixes(raw = process.env.BLOCKED_IP_PREFIXES) {
  return String(raw || '')
    .split(',')
    .map(item => item.trim().toLowerCase())
    .filter(Boolean);
}

function destroyResponseStream(response) {
  if (!response) return;
  if (typeof response.destroy === 'function') {
    if (!response.destroyed) response.destroy();
  } else {
    response.resume?.();
  }
}

const NUMERIC_IP_LITERAL_RE = /^(?:\d+|0x[0-9a-f]+)(?:\.(?:\d+|0x[0-9a-f]+)){0,3}$/i;

// 在建立连接时检查解析结果，域名指向内网或命中的 IP 前缀也会被拒绝
export function publicLookup(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  const {
    allowProxychainsDns = Boolean(process.env.PROXY_URL),
    blockedIpPrefixes,
    ...lookupOptions
  } = options || {};
  const normalizedHost = String(hostname || '').trim().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  // 仅允许域名在 proxychains 远程 DNS 模式下豁免 224/8，任何 IP 字面量（含十进制/八进制/十六进制）永不豁免
  const isIpLiteral = net.isIP(normalizedHost) !== 0 || NUMERIC_IP_LITERAL_RE.test(normalizedHost);
  const allowProxychains = Boolean(allowProxychainsDns) && !isIpLiteral;
  const prefixes = Array.isArray(blockedIpPrefixes) ? blockedIpPrefixes : parseBlockedIpPrefixes();

  dns.lookup(hostname, { ...lookupOptions, all: true }, (error, addresses) => {
    if (error) return callback(error);
    if (
      !addresses.length ||
      addresses.some(item =>
        isPrivateAddress(item.address, { allowProxychainsDns: allowProxychains }) ||
        matchesBlockedIpPrefix(item.address, prefixes)
      )
    ) {
      const err = new Error('目标地址指向内网，已拒绝');
      err.ssrfBlocked = true;
      return callback(err);
    }
    return lookupOptions.all ? callback(null, addresses) : callback(null, addresses[0].address, addresses[0].family);
  });
}

function requestOnce(target, headers, signal, maxBytes = MAX_BYTES) {
  return new Promise((resolve, reject) => {
    let cleanTarget;
    try {
      cleanTarget = stripUrlCredentialsAndHash(target);
    } catch {
      const err = new Error('不允许的地址');
      err.ssrfBlocked = true;
      return reject(err);
    }
    const blockedIpPrefixes = parseBlockedIpPrefixes();
    if (!isValidPublicUrl(cleanTarget.href, { blockedIpPrefixes })) {
      const err = new Error('不允许的地址');
      err.ssrfBlocked = true;
      return reject(err);
    }
    if (signal?.aborted) {
      return reject(signal.reason instanceof Error ? signal.reason : Object.assign(new Error('请求已取消'), { name: 'AbortError', code: 'ABORT_ERR' }));
    }

    let decoders = [];
    let activeResponse = null;
    let request = null;
    let settled = false;

    const destroyDecoders = () => {
      for (const decoder of decoders) {
        if (!decoder.destroyed) decoder.destroy();
      }
    };
    const destroyAll = () => {
      destroyDecoders();
      destroyResponseStream(activeResponse);
      if (request && !request.destroyed && typeof request.destroy === 'function') {
        request.destroy();
      }
    };
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      fn(value);
    };
    const fail = error => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      destroyAll();
      reject(error);
    };
    const onAbort = () => {
      const abortError = signal?.reason instanceof Error
        ? signal.reason
        : Object.assign(new Error('请求已取消'), { name: 'AbortError', code: 'ABORT_ERR' });
      fail(abortError);
    };

    signal?.addEventListener('abort', onAbort, { once: true });
    request = (cleanTarget.protocol === 'https:' ? https : http).get(cleanTarget, { headers, signal, lookup: publicLookup }, response => {
      activeResponse = response;
      response.on('error', fail);
      response.on('aborted', () => fail(new Error('上游响应流中断')));

      if (settled) {
        destroyResponseStream(response);
        return;
      }

      const { statusCode, headers: received = {} } = response;
      if (REDIRECT_STATUSES.has(statusCode) && received.location) {
        destroyResponseStream(response);
        let redirect;
        try {
          const location = Array.isArray(received.location) ? received.location[0] : received.location;
          redirect = stripUrlCredentialsAndHash(new URL(location, cleanTarget));
        } catch {
          return fail(new Error('无效的重定向地址'));
        }
        return finish(resolve, { redirect });
      }

      const rawContentLength = Array.isArray(received['content-length'])
        ? received['content-length'][0]
        : received['content-length'];
      if (rawContentLength !== undefined && String(rawContentLength).trim() !== '') {
        const declaredLength = Number(rawContentLength);
        if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
          return fail(new Error('内容过大'));
        }
      }

      const chain = buildDecoderChain(response, received['content-encoding']);
      decoders = chain.decoders;
      for (const decoder of decoders) decoder.on('error', fail);
      if (chain.unsupported) {
        return fail(new Error(`不支持的内容编码: ${chain.unsupported}`));
      }

      const { stream } = chain;
      const chunks = [];
      let size = 0;
      stream.on('data', chunk => {
        if (settled) return;
        size += chunk.length;
        if (size > maxBytes) {
          fail(new Error('内容过大'));
          return;
        }
        chunks.push(chunk);
      });
      stream.on('end', () => finish(resolve, { status: statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    request.on('error', fail);
  });
}

export async function fetchText(url, { timeout, accept = '*/*', referer, signal: outerSignal, maxBytes = MAX_BYTES } = {}) {
  const { signal, cleanup } = combineSignal(timeout, outerSignal);
  try {
    let target = stripUrlCredentialsAndHash(url);
    const headers = {
      'User-Agent': USER_AGENT,
      Accept: accept,
      'Accept-Encoding': 'gzip, deflate, br',
      ...(referer ? { Referer: referer } : {})
    };
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      signal?.throwIfAborted?.();
      const result = await requestOnce(target, headers, signal, maxBytes);
      if (!result.redirect) {
        if (result.status !== 200) throw new Error(`HTTP ${result.status}`);
        return { body: result.body, url: target.href };
      }
      target = result.redirect;
    }
    throw new Error('跳转次数过多');
  } finally {
    cleanup();
  }
}
