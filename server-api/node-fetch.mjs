// Node 下取网页内容：不依赖任何 npm 包，拒绝内网地址，跳转后的地址同样检查。
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import zlib from 'node:zlib';

function isPrivateIPv4(a, b) {
  return a === 0 || a === 10 || a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 240;
}

function parseIPv6Groups(address) {
  let ip = address;
  if (ip.includes('.')) {
    const lastColon = ip.lastIndexOf(':');
    if (lastColon === -1) return null;
    const ipv4Part = ip.slice(lastColon + 1);
    if (!net.isIPv4(ipv4Part)) return null;
    const [a, b, c, d] = ipv4Part.split('.').map(Number);
    const hi = ((a << 8) | b).toString(16);
    const lo = ((c << 8) | d).toString(16);
    ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  let parts;
  if (ip.includes('::')) {
    const halves = ip.split('::');
    if (halves.length !== 2) return null;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return null;
    parts = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    parts = ip.split(':');
    if (parts.length !== 8) return null;
  }
  const groups = parts.map(part => (/^[0-9a-f]{1,4}$/.test(part) ? parseInt(part, 16) : -1));
  return groups.every(n => n >= 0 && n <= 0xffff) ? groups : null;
}

// 内网与保留地址：代理不能被用来访问服务器所在的内网或云厂商的元数据接口。
// 224.0.0.0/4 不在其中：设置 PROXY_URL 时 proxychains 的 proxy_dns 会把域名解析成这个网段的占位地址。
export function isPrivateAddress(address) {
  let ip = String(address || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  const zoneIndex = ip.indexOf('%');
  if (zoneIndex !== -1) ip = ip.slice(0, zoneIndex);
  if (!ip) return false;
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return isPrivateIPv4(a, b);
  }
  if (net.isIPv6(ip)) {
    const groups = parseIPv6Groups(ip);
    if (!groups) return true;
    const [g0, g1, g2, g3, g4, g5] = groups;
    const prefix96Zero = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0;
    // ::/96（含 ::、::1 及已弃用的 IPv4-compatible 地址）
    if (prefix96Zero) return true;
    // ::ffff:0:0/96（所有 IPv4-mapped IPv6，含十六进制压缩形式如 ::ffff:7f00:1）
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) return true;
    // ::ffff:0:0:0/96（SIIT IPv4-translated）
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) return true;
    // 64:ff9b::/96 与 64:ff9b:1::/48（NAT64）
    if (g0 === 0x0064 && g1 === 0xff9b && ((g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) || g2 === 0x0001)) return true;
    // 100::/64（Discard-Only）
    if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
    // fc00::/7（ULA）、fe80::/10（Link-Local）、fec0::/10（Site-Local）、ff00::/8（Multicast）
    if ((g0 & 0xfe00) === 0xfc00 || (g0 & 0xffc0) === 0xfe80 || (g0 & 0xffc0) === 0xfec0 || (g0 & 0xff00) === 0xff00) return true;
    // 2002::/16（6to4 内嵌私有 IPv4）
    if (g0 === 0x2002 && isPrivateIPv4(g1 >> 8, g1 & 0xff)) return true;
    return false;
  }
  return false;
}

const MAX_BYTES = 12 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36';
const DECODERS = {
  gzip: zlib.createGunzip,
  'x-gzip': zlib.createGunzip,
  deflate: zlib.createInflate,
  br: zlib.createBrotliDecompress
};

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

function buildDecoderChain(response, encodingHeader) {
  const raw = Array.isArray(encodingHeader) ? encodingHeader.join(',') : String(encodingHeader || '');
  const codings = raw.split(',').map(part => part.toLowerCase().trim()).filter(part => part && part !== 'identity');
  if (!codings.length) return { stream: response, decoders: [] };
  const decoders = [];
  let stream = response;
  for (const coding of codings.reverse()) {
    const create = DECODERS[coding];
    if (!create) return { stream: response, decoders, unsupported: coding };
    const decoder = create();
    decoders.push(decoder);
    stream = stream.pipe(decoder);
  }
  return { stream, decoders };
}

// 在建立连接时检查解析结果，域名指向内网也会被拒绝
function publicLookup(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  dns.lookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) return callback(error);
    if (!addresses.length || addresses.some(item => isPrivateAddress(item.address))) return callback(new Error('目标地址指向内网，已拒绝'));
    return options.all ? callback(null, addresses) : callback(null, addresses[0].address, addresses[0].family);
  });
}

function requestOnce(target, headers, signal) {
  return new Promise((resolve, reject) => {
    const host = target.hostname.replace(/^\[|\]$/g, '');
    if (!/^https?:$/.test(target.protocol) || isPrivateAddress(host)) return reject(new Error('不允许的地址'));
    if (signal?.aborted) return reject(signal.reason || new Error('请求已取消'));
    let decoders = [];
    const destroyDecoders = () => decoders.forEach(decoder => decoder.destroy());
    const onAbort = () => destroyDecoders();
    const finish = (fn, value) => {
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
