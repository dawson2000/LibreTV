// Node 下取网页内容：不依赖任何 npm 包，拒绝内网地址，跳转后的地址同样检查。
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import zlib from 'node:zlib';

// 内网与保留地址：代理不能被用来访问服务器所在的内网或云厂商的元数据接口。
// 224.0.0.0/4 不在其中：设置 PROXY_URL 时 proxychains 的 proxy_dns 会把域名解析成这个网段的占位地址。
export function isPrivateAddress(address) {
  let ip = String(address || '').toLowerCase();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19));
  }
  if (net.isIPv6(ip)) {
    return ip === '::' || ip === '::1' || /^f[cd]/.test(ip) || /^fe[89ab]/.test(ip);
  }
  return false;
}

const MAX_BYTES = 12 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36';
const DECODERS = { gzip: zlib.createGunzip, deflate: zlib.createInflate, br: zlib.createBrotliDecompress };

// 在建立连接时检查解析结果，域名指向内网也会被拒绝
function publicLookup(hostname, options, callback) {
  dns.lookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) return callback(error);
    if (!addresses.length || addresses.some(item => isPrivateAddress(item.address))) return callback(new Error('目标地址指向内网，已拒绝'));
    return options.all ? callback(null, addresses) : callback(null, addresses[0].address, addresses[0].family);
  });
}

function requestOnce(target, headers, signal, allowPrivate) {
  return new Promise((resolve, reject) => {
    const host = target.hostname.replace(/^\[|\]$/g, '');
    if (!/^https?:$/.test(target.protocol) || (!allowPrivate && isPrivateAddress(host))) return reject(new Error('不允许的地址'));
    const request = (target.protocol === 'https:' ? https : http).get(target, { headers, signal, ...(allowPrivate ? {} : { lookup: publicLookup }) }, response => {
      const { statusCode, headers: received } = response;
      if (statusCode >= 300 && statusCode < 400 && received.location) {
        response.resume();
        return resolve({ redirect: new URL(received.location, target) });
      }
      const decoder = DECODERS[received['content-encoding']]?.();
      const stream = decoder ? response.pipe(decoder) : response;
      const chunks = [];
      let size = 0;
      response.on('error', reject);
      stream.on('error', reject);
      stream.on('data', chunk => {
        size += chunk.length;
        if (size > MAX_BYTES) return request.destroy(new Error('内容过大'));
        chunks.push(chunk);
      });
      stream.on('end', () => resolve({ status: statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    request.on('error', reject);
  });
}

// allowPrivate 只用于管理员自己配置的地址，不能用于资源站返回的地址
export async function fetchText(url, { timeout, accept = '*/*', referer, headers = {}, allowPrivate = false }) {
  const signal = AbortSignal.timeout(timeout);
  let target = new URL(url);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const result = await requestOnce(target, {
      'User-Agent': USER_AGENT, Accept: accept, 'Accept-Encoding': 'gzip, deflate, br', Referer: referer || `${target.origin}/`, ...headers
    }, signal, allowPrivate);
    if (!result.redirect) {
      if (result.status !== 200) throw Object.assign(new Error(`HTTP ${result.status}`), { status: result.status });
      return { body: result.body, url: target.href };
    }
    // 自带的请求头里可能有 key，不跟着跳到别的站点
    if (Object.keys(headers).length && result.redirect.origin !== target.origin) throw new Error('跳转到了其他站点');
    target = result.redirect;
  }
  throw new Error('跳转次数过多');
}
