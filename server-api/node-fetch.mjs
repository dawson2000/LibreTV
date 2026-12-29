// Node 下取网页内容：不依赖任何 npm 包，拒绝内网地址，跳转后的地址同样检查。
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import zlib from 'node:zlib';
import { isPrivateAddress, isValidPublicUrl } from './ssrf.mjs';

export { isPrivateAddress, isValidPublicUrl };

const MAX_BYTES = 12 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const MAX_CONTENT_ENCODINGS = 4;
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

// 在建立连接时检查解析结果，域名指向内网也会被拒绝
export function publicLookup(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  const { allowProxychainsDns = Boolean(process.env.PROXY_URL), ...lookupOptions } = options || {};
  dns.lookup(hostname, { ...lookupOptions, all: true }, (error, addresses) => {
    if (error) return callback(error);
    if (!addresses.length || addresses.some(item => isPrivateAddress(item.address, { allowProxychainsDns }))) {
      const err = new Error('目标地址指向内网，已拒绝');
      err.ssrfBlocked = true;
      return callback(err);
    }
    return lookupOptions.all ? callback(null, addresses) : callback(null, addresses[0].address, addresses[0].family);
  });
}

function requestOnce(target, headers, signal) {
  return new Promise((resolve, reject) => {
    const allowProxychainsDns = Boolean(process.env.PROXY_URL);
    if (!isValidPublicUrl(target.href, { allowProxychainsDns })) {
      const err = new Error('不允许的地址');
      err.ssrfBlocked = true;
      return reject(err);
    }
    if (signal?.aborted) return reject(signal.reason || new Error('请求已取消'));
    let decoders = [];
    let settled = false;
    const destroyDecoders = () => decoders.forEach(decoder => {
      if (!decoder.destroyed) decoder.destroy();
    });
    const onAbort = () => destroyDecoders();
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      fn(value);
    };
    const fail = error => {
      destroyDecoders();
      finish(reject, error);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    const request = (target.protocol === 'https:' ? https : http).get(target, { headers, signal, lookup: publicLookup }, response => {
      const { statusCode, headers: received } = response;
      if (statusCode >= 300 && statusCode < 400 && received.location) {
        response.resume();
        let redirect;
        try {
          const location = Array.isArray(received.location) ? received.location[0] : received.location;
          redirect = new URL(location, target);
        } catch {
          return fail(new Error('无效的重定向地址'));
        }
        return finish(resolve, { redirect });
      }
      const chain = buildDecoderChain(response, received['content-encoding']);
      decoders = chain.decoders;
      if (chain.unsupported) {
        response.resume();
        return fail(new Error(`不支持的内容编码: ${chain.unsupported}`));
      }
      const { stream } = chain;
      const chunks = [];
      let size = 0;
      response.on('error', fail);
      for (const decoder of decoders) decoder.on('error', fail);
      stream.on('data', chunk => {
        size += chunk.length;
        if (size > MAX_BYTES) {
          destroyDecoders();
          return request.destroy(new Error('内容过大'));
        }
        chunks.push(chunk);
      });
      stream.on('end', () => finish(resolve, { status: statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    request.on('error', fail);
  });
}

export async function fetchText(url, { timeout, accept = '*/*', referer, signal: outerSignal } = {}) {
  const { signal, cleanup } = combineSignal(timeout, outerSignal);
  try {
    let target = new URL(url);
    const headers = {
      'User-Agent': USER_AGENT,
      Accept: accept,
      'Accept-Encoding': 'gzip, deflate, br',
      ...(referer ? { Referer: referer } : {})
    };
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      signal?.throwIfAborted?.();
      const result = await requestOnce(target, headers, signal);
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
