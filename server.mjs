import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import dns from 'node:dns';
import net from 'node:net';
import tls from 'node:tls';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { handleApi } from './server-api/api.mjs';
import { isPrivateAddress } from './server-api/node-fetch.mjs';
import {
  SESSION_COOKIE_NAME,
  resolvePasswordHash,
  parseCookies,
  createSessionToken,
  verifySessionToken,
  verifyPasswordInput,
  buildSetCookieHeader,
  buildClearCookieHeader,
  renderEnvInjection
} from './server-api/auth.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_REALPATH = fs.realpathSync(__dirname);

// 零依赖最小 .env 加载器：忽略注释与空行，剥离成对引号，绝不覆盖已有 process.env 键
function loadEnvFile(envPath) {
  let content;
  try {
    content = fs.readFileSync(envPath, 'utf8');
  } catch (error) {
    if (error?.code === 'ENOENT') return;
    console.warn('读取 .env 失败:', error?.message || 'Unknown error');
    return;
  }

  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const entry = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed;
    const eq = entry.indexOf('=');
    if (eq <= 0) continue;
    const key = entry.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    if (Object.hasOwn(process.env, key)) continue;

    let value = entry.slice(eq + 1).trim();
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
      value = value.slice(1, -1)
        .replace(/\\n/g, '\n')
        .replace(/\\r/g, '\r')
        .replace(/\\t/g, '\t')
        .replace(/\\"/g, '"')
        .replace(/\\\\/g, '\\');
    } else if (value.length >= 2 && value.startsWith("'") && value.endsWith("'")) {
      value = value.slice(1, -1);
    }
    process.env[key] = value;
  }
}

loadEnvFile(path.join(__dirname, '.env'));

function parseNonNegativeInt(raw, fallback) {
  const value = Number.parseInt(String(raw ?? ''), 10);
  return Number.isInteger(value) && value >= 0 ? value : fallback;
}

function parsePositiveInt(raw, fallback) {
  const value = Number.parseInt(String(raw ?? ''), 10);
  return Number.isInteger(value) && value > 0 ? value : fallback;
}

function parseTrustProxySetting(raw) {
  const value = String(raw ?? '').trim().toLowerCase();
  if (!value) return 'auto';
  if (['1', 'true', 'yes', 'on'].includes(value)) return 'always';
  if (['0', 'false', 'no', 'off'].includes(value)) return 'never';
  return 'auto';
}

function parseCacheMaxAgeSeconds(raw, fallbackSeconds = 86400) {
  const text = String(raw ?? '').trim().toLowerCase();
  if (!text) return fallbackSeconds;
  if (/^\d+$/.test(text)) {
    const secs = Number(text);
    return Number.isSafeInteger(secs) && secs >= 0 ? secs : fallbackSeconds;
  }
  const match = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d|w|y)$/.exec(text);
  if (!match) return fallbackSeconds;
  const amount = Number(match[1]);
  const unitSeconds = {
    ms: 0.001,
    s: 1,
    m: 60,
    h: 3600,
    d: 86400,
    w: 604800,
    y: 31557600
  }[match[2]];
  return Math.max(0, Math.floor(amount * unitSeconds));
}

const config = {
  host: process.env.HOST || '0.0.0.0',
  port: parseNonNegativeInt(process.env.PORT, 8080),
  password: process.env.PASSWORD || '',
  passwordHash: process.env.PASSWORD_HASH || '',
  corsOrigin: (process.env.CORS_ORIGIN || '').trim(),
  timeout: parsePositiveInt(process.env.REQUEST_TIMEOUT, 5000),
  maxRetries: parseNonNegativeInt(process.env.MAX_RETRIES, 2),
  cacheMaxAge: process.env.CACHE_MAX_AGE || '1d',
  proxyRateLimit: parsePositiveInt(process.env.PROXY_RATE_LIMIT, 300),
  proxyMaxBytes: parsePositiveInt(process.env.PROXY_MAX_BYTES, 50 * 1024 * 1024),
  trustProxy: parseTrustProxySetting(process.env.TRUST_PROXY),
  userAgent: process.env.USER_AGENT || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
  debug: process.env.DEBUG === 'true'
};

const CACHE_MAX_AGE_SECONDS = parseCacheMaxAgeSeconds(config.cacheMaxAge, 86400);
const AUTH_BODY_LIMIT_BYTES = 4 * 1024;
const API_FETCH_MAX_BYTES = 12 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const LOOPBACK_ADDRESSES = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const SENSITIVE_QUERY_PARAM_RE = /^(?:x[-_]?)?(?:api[-_]?key|key|token|access[-_]?token|auth|authorization|secret|password|passwd|sig|signature)$/i;

const canonicalHash = await resolvePasswordHash({
  password: config.password,
  passwordHash: config.passwordHash
});

function sanitizeUrlForLog(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username) parsed.username = '***';
    if (parsed.password) parsed.password = '***';
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (SENSITIVE_QUERY_PARAM_RE.test(key)) {
        parsed.searchParams.set(key, '***');
      }
    }
    return parsed.href;
  } catch {
    return '[invalid-url]';
  }
}

const log = (...args) => {
  if (config.debug) {
    console.log('[DEBUG]', ...args);
  }
};

function createRateLimiter({ windowMs, max, maxEntries = 10000 }) {
  const buckets = new Map();

  function pruneBuckets(now) {
    for (const [key, timestamps] of buckets) {
      const active = timestamps.filter(ts => now - ts < windowMs);
      if (active.length === 0) buckets.delete(key);
      else buckets.set(key, active);
    }
    while (buckets.size > maxEntries) {
      const oldestKey = buckets.keys().next().value;
      buckets.delete(oldestKey);
    }
  }

  return {
    check(key, now = Date.now()) {
      const timestamps = (buckets.get(key) || []).filter(ts => now - ts < windowMs);
      if (timestamps.length === 0) buckets.delete(key);
      else buckets.set(key, timestamps);
      const blocked = timestamps.length >= max;
      const retryAfter = blocked ? Math.max(1, Math.ceil((timestamps[0] + windowMs - now) / 1000)) : 0;
      return { blocked, count: timestamps.length, retryAfter };
    },
    record(key, now = Date.now()) {
      if (!buckets.has(key) && buckets.size >= maxEntries) pruneBuckets(now);
      const timestamps = (buckets.get(key) || []).filter(ts => now - ts < windowMs);
      timestamps.push(now);
      buckets.set(key, timestamps);
      return timestamps.length;
    },
    consume(key, now = Date.now()) {
      const state = this.check(key, now);
      if (state.blocked) return state;
      const count = this.record(key, now);
      return { blocked: false, count, retryAfter: 0 };
    },
    reset(key) {
      buckets.delete(key);
    }
  };
}

const loginFailureLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 15
});

const proxyRateLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  max: config.proxyRateLimit
});

// 仅在显式开启 TRUST_PROXY 或来自本机回环反代连接时信任转发头，避免公网直连伪造
function isTrustedProxy(req) {
  if (config.trustProxy === 'always') return true;
  if (config.trustProxy === 'never') return false;
  const remote = String(req.socket?.remoteAddress || '').trim().toLowerCase();
  return LOOPBACK_ADDRESSES.has(remote);
}

function getClientIp(req) {
  if (isTrustedProxy(req)) {
    const xff = String(req.headers['x-forwarded-for'] || '').trim();
    if (xff) {
      const parts = xff.split(',').map(part => part.trim()).filter(Boolean);
      const rightmost = parts[parts.length - 1];
      if (rightmost) return rightmost.startsWith('::ffff:') ? rightmost.slice(7) : rightmost;
    }
  }
  const raw = String(req.socket?.remoteAddress || 'unknown').trim();
  return raw.startsWith('::ffff:') ? raw.slice(7) : raw;
}

function isSecureRequest(req) {
  if (req.socket?.encrypted) return true;
  if (!isTrustedProxy(req)) return false;
  const protoHeader = String(req.headers['x-forwarded-proto'] || '').trim();
  if (!protoHeader) return false;
  const parts = protoHeader.split(',').map(part => part.trim().toLowerCase()).filter(Boolean);
  return parts[parts.length - 1] === 'https';
}

async function hasValidSession(req) {
  if (!canonicalHash) return false;
  const cookies = parseCookies(req.headers.cookie || '');
  const token = cookies[SESSION_COOKIE_NAME];
  if (!token) return false;
  return verifySessionToken(token, canonicalHash);
}

function applySecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-XSS-Protection', '1; mode=block');
}

function sendBody(req, res, statusCode, body, headers = {}) {
  if (res.writableEnded || res.destroyed) return;
  for (const [key, value] of Object.entries(headers)) {
    if (value !== undefined) res.setHeader(key, value);
  }
  const buffer = Buffer.isBuffer(body) ? body : Buffer.from(String(body ?? ''), 'utf8');
  if (!res.hasHeader('Content-Length')) {
    res.setHeader('Content-Length', String(buffer.length));
  }
  res.statusCode = statusCode;
  if (req.method === 'HEAD') {
    res.end();
  } else {
    res.end(buffer);
  }
}

function sendJson(req, res, statusCode, payload, headers = {}) {
  sendBody(req, res, statusCode, JSON.stringify(payload), {
    'Content-Type': 'application/json; charset=utf-8',
    ...headers
  });
}

function sendText(req, res, statusCode, text, headers = {}) {
  sendBody(req, res, statusCode, text, {
    'Content-Type': 'text/plain; charset=utf-8',
    ...headers
  });
}

function sendHtml(req, res, statusCode, html, headers = {}) {
  sendBody(req, res, statusCode, html, {
    'Content-Type': 'text/html; charset=utf-8',
    ...headers
  });
}

function renderPage(filePath) {
  const content = fs.readFileSync(filePath, 'utf8');
  return renderEnvInjection(content, { passwordConfigured: Boolean(canonicalHash) });
}

function createHttpError(status, message) {
  const err = new Error(message);
  err.httpStatus = status;
  return err;
}

function isJsonContentType(rawHeader) {
  const mediaType = String(rawHeader || '').split(';')[0].trim().toLowerCase();
  return mediaType === 'application/json' || /^application\/[a-z0-9.+-]+\+json$/.test(mediaType);
}

function readJsonBody(req, limitBytes = AUTH_BODY_LIMIT_BYTES) {
  return new Promise((resolve, reject) => {
    const rawLength = req.headers['content-length'];
    if (rawLength !== undefined) {
      const parsedLength = Number(rawLength);
      if (Number.isFinite(parsedLength) && parsedLength > limitBytes) {
        return reject(createHttpError(413, '请求体过大'));
      }
    }

    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
      req.removeListener('aborted', onAborted);
    };

    const fail = err => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const onData = chunk => {
      totalBytes += chunk.length;
      if (totalBytes > limitBytes) {
        req.pause();
        fail(createHttpError(413, '请求体过大'));
        return;
      }
      chunks.push(chunk);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      const rawText = Buffer.concat(chunks).toString('utf8').trim();
      if (!rawText) {
        return reject(createHttpError(400, '无效的请求体'));
      }
      let parsed;
      try {
        parsed = JSON.parse(rawText);
      } catch {
        return reject(createHttpError(400, '无效的请求体'));
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return reject(createHttpError(400, '无效的请求体'));
      }
      resolve(parsed);
    };

    const onError = () => fail(createHttpError(400, '无效的请求体'));
    const onAborted = () => fail(createHttpError(400, '请求已中断'));

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
  });
}

function createSsrfError(message) {
  const err = new Error(message);
  err.ssrfBlocked = true;
  return err;
}

function isSsrfError(error, depth = 0) {
  if (!error || typeof error !== 'object' || depth > 6) return false;
  if (error.ssrfBlocked === true) return true;
  if (error.cause && isSsrfError(error.cause, depth + 1)) return true;
  if (Array.isArray(error.errors) && error.errors.some(item => isSsrfError(item, depth + 1))) return true;
  return false;
}

function isAbortError(error, signal) {
  return Boolean(
    signal?.aborted ||
    error?.name === 'AbortError' ||
    error?.code === 'ABORT_ERR' ||
    error?.code === 'ERR_CANCELED'
  );
}

// 每次建立连接（包括跳转后的地址）都检查解析出的 IP，域名指向内网或跳转到内网都会被拒绝
function safeLookup(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  dns.lookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) return callback(error);
    if (!addresses.length || addresses.some(item => isPrivateAddress(item.address))) {
      return callback(createSsrfError('目标地址指向内网，已拒绝'));
    }
    if (options.all) return callback(null, addresses);
    return callback(null, addresses[0].address, addresses[0].family);
  });
}

function isValidUrl(urlString) {
  try {
    const parsed = new URL(urlString);
    const allowedProtocols = ['http:', 'https:'];

    // 从环境变量获取阻止的主机名列表
    const blockedHostnames = (process.env.BLOCKED_HOSTS || 'localhost,127.0.0.1,0.0.0.0,::1')
      .split(',')
      .map(item => item.trim().toLowerCase())
      .filter(Boolean);

    // 从环境变量获取阻止的 IP 前缀
    const blockedPrefixes = (process.env.BLOCKED_IP_PREFIXES || '192.168.,10.,172.')
      .split(',')
      .map(item => item.trim().toLowerCase())
      .filter(Boolean);

    if (!allowedProtocols.includes(parsed.protocol)) return false;
    const rawHost = parsed.hostname.toLowerCase();
    const hostname = rawHost.replace(/^\[|\]$/g, '');
    if (blockedHostnames.includes(rawHost) || blockedHostnames.includes(hostname)) return false;
    if (hostname === 'localhost' || hostname.endsWith('.localhost') || isPrivateAddress(hostname)) return false;

    for (const prefix of blockedPrefixes) {
      if (hostname.startsWith(prefix)) return false;
    }

    return true;
  } catch {
    return false;
  }
}

function getTargetReferer(targetUrl) {
  const target = new URL(targetUrl);
  if (target.hostname.endsWith('doubanio.com')) {
    return 'https://movie.douban.com/';
  }
  return `${target.origin}/`;
}

function shouldBypassProxy(hostname) {
  const raw = process.env.NO_PROXY || process.env.no_proxy || '';
  if (!raw) return false;
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  for (const entry of raw.split(',')) {
    const item = entry.trim().toLowerCase();
    if (!item) continue;
    if (item === '*') return true;
    const normalized = item.startsWith('.') ? item.slice(1) : item;
    if (host === normalized || host.endsWith(`.${normalized}`)) return true;
  }
  return false;
}

function getEnvProxyUrl(targetUrl) {
  if (shouldBypassProxy(targetUrl.hostname)) return null;
  const raw = targetUrl.protocol === 'https:'
    ? (process.env.HTTPS_PROXY || process.env.https_proxy || process.env.HTTP_PROXY || process.env.http_proxy)
    : (process.env.HTTP_PROXY || process.env.http_proxy);
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed : null;
  } catch {
    return null;
  }
}

function buildProxyAuthHeader(proxyUrl) {
  if (!proxyUrl.username && !proxyUrl.password) return null;
  const user = decodeURIComponent(proxyUrl.username || '');
  const pass = decodeURIComponent(proxyUrl.password || '');
  return `Basic ${Buffer.from(`${user}:${pass}`, 'utf8').toString('base64')}`;
}

function createCombinedSignal(timeoutMs, externalSignal) {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  if (!externalSignal) {
    return { signal: timeoutSignal, cleanup() {} };
  }
  if (typeof AbortSignal.any === 'function') {
    return { signal: AbortSignal.any([externalSignal, timeoutSignal]), cleanup() {} };
  }
  const controller = new AbortController();
  const onAbort = () => controller.abort(externalSignal.reason);
  const onTimeout = () => controller.abort(timeoutSignal.reason);
  if (externalSignal.aborted) {
    controller.abort(externalSignal.reason);
  } else {
    externalSignal.addEventListener('abort', onAbort, { once: true });
    timeoutSignal.addEventListener('abort', onTimeout, { once: true });
  }
  return {
    signal: controller.signal,
    cleanup() {
      externalSignal.removeEventListener('abort', onAbort);
      timeoutSignal.removeEventListener('abort', onTimeout);
    }
  };
}

function createDecompressPipeline(rawEncoding) {
  const encodings = String(rawEncoding || '')
    .split(',')
    .map(part => part.trim().toLowerCase())
    .filter(part => part && part !== 'identity');
  if (encodings.length === 0) return { decoders: [], unsupported: false };

  const decoders = [];
  for (let i = encodings.length - 1; i >= 0; i--) {
    const enc = encodings[i];
    if (enc === 'gzip' || enc === 'x-gzip') {
      decoders.push(zlib.createGunzip());
    } else if (enc === 'deflate') {
      decoders.push(zlib.createInflate());
    } else if (enc === 'br') {
      decoders.push(zlib.createBrotliDecompress());
    } else {
      for (const decoder of decoders) decoder.destroy();
      return { decoders: [], unsupported: true };
    }
  }
  return { decoders, unsupported: false };
}

function openSingleUpstreamRequest(targetUrl, { headers, timeout, signal, registerCleanup }) {
  return new Promise((resolve, reject) => {
    if (!isValidUrl(targetUrl.href)) {
      return reject(createSsrfError('不允许的地址'));
    }
    if (signal?.aborted) {
      return reject(Object.assign(new Error('请求已取消'), { name: 'AbortError', code: 'ERR_CANCELED' }));
    }

    const proxyUrl = getEnvProxyUrl(targetUrl);
    let settled = false;
    let activeReq = null;
    let tunnelReq = null;
    let tunnelSocket = null;

    const destroyTransport = () => {
      if (activeReq && !activeReq.destroyed) activeReq.destroy();
      if (tunnelReq && !tunnelReq.destroyed) tunnelReq.destroy();
      if (tunnelSocket && !tunnelSocket.destroyed) tunnelSocket.destroy();
    };

    const onAbort = () => {
      destroyTransport();
      fail(Object.assign(new Error('请求已取消'), { name: 'AbortError', code: 'ERR_CANCELED' }));
    };

    const finish = fn => {
      if (settled) return;
      settled = true;
      if (signal) signal.removeEventListener('abort', onAbort);
      fn();
    };

    const fail = err => finish(() => reject(err));

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    const attachRequestHandlers = req => {
      activeReq = req;
      if (typeof registerCleanup === 'function') {
        registerCleanup(destroyTransport);
      }
      req.setTimeout(timeout, () => {
        req.destroy(Object.assign(new Error(`timeout of ${timeout}ms exceeded`), { code: 'ETIMEDOUT' }));
      });
      req.on('error', fail);
    };

    const handleResponse = response => {
      finish(() => resolve({ request: activeReq, response, destroyTransport }));
    };

    // 通过 HTTP(S)_PROXY 出站时目标由代理解析，这里仍已校验目标 URL 与每一跳重定向地址
    if (proxyUrl) {
      const proxyAuth = buildProxyAuthHeader(proxyUrl);
      const proxyTransport = proxyUrl.protocol === 'https:' ? https : http;
      const proxyPort = Number(proxyUrl.port) || (proxyUrl.protocol === 'https:' ? 443 : 80);
      const proxyHost = proxyUrl.hostname.replace(/^\[|\]$/g, '');

      if (targetUrl.protocol === 'http:') {
        const reqHeaders = { ...headers, Host: targetUrl.host };
        if (proxyAuth) reqHeaders['Proxy-Authorization'] = proxyAuth;
        const req = proxyTransport.request({
          protocol: proxyUrl.protocol,
          hostname: proxyHost,
          port: proxyPort,
          method: 'GET',
          path: targetUrl.href,
          headers: reqHeaders
        }, handleResponse);
        attachRequestHandlers(req);
        req.end();
        return;
      }

      // HTTPS 目标经 HTTP(S) 代理走 CONNECT 隧道
      const connectPort = Number(targetUrl.port) || 443;
      const connectAuthority = `${targetUrl.hostname}:${connectPort}`;
      const connectHeaders = { Host: connectAuthority };
      if (proxyAuth) connectHeaders['Proxy-Authorization'] = proxyAuth;

      tunnelReq = proxyTransport.request({
        protocol: proxyUrl.protocol,
        hostname: proxyHost,
        port: proxyPort,
        method: 'CONNECT',
        path: connectAuthority,
        headers: connectHeaders
      });
      tunnelReq.setTimeout(timeout, () => {
        tunnelReq.destroy(Object.assign(new Error(`timeout of ${timeout}ms exceeded`), { code: 'ETIMEDOUT' }));
      });
      tunnelReq.on('error', fail);
      tunnelReq.on('connect', (connectRes, socket) => {
        tunnelSocket = socket;
        socket.on('error', fail);
        if (settled || signal?.aborted) {
          socket.destroy();
          return;
        }
        if (connectRes.statusCode !== 200) {
          socket.destroy();
          return fail(new Error(`代理隧道建立失败: HTTP ${connectRes.statusCode}`));
        }
        const targetHost = targetUrl.hostname.replace(/^\[|\]$/g, '');
        const req = https.request({
          hostname: targetHost,
          port: connectPort,
          method: 'GET',
          path: `${targetUrl.pathname}${targetUrl.search}`,
          headers: { ...headers, Host: targetUrl.host },
          agent: false,
          createConnection: () => tls.connect({
            socket,
            ...(net.isIP(targetHost) ? {} : { servername: targetHost })
          })
        }, handleResponse);
        attachRequestHandlers(req);
        req.end();
      });
      tunnelReq.end();
      return;
    }

    const transport = targetUrl.protocol === 'https:' ? https : http;
    const req = transport.request(targetUrl, {
      method: 'GET',
      headers,
      lookup: safeLookup
    }, handleResponse);
    attachRequestHandlers(req);
    req.end();
  });
}

async function fetchUpstreamWithRedirects(initialUrl, { headersBuilder, timeout, signal, registerCleanup }) {
  let currentUrl;
  try {
    currentUrl = new URL(initialUrl);
  } catch {
    throw createSsrfError('无效的 URL');
  }

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (!isValidUrl(currentUrl.href)) {
      throw createSsrfError(hop === 0 ? '无效的 URL' : '跳转到了不允许的地址');
    }

    const result = await openSingleUpstreamRequest(currentUrl, {
      headers: headersBuilder(currentUrl),
      timeout,
      signal,
      registerCleanup
    });

    const { response, destroyTransport } = result;
    const statusCode = Number(response.statusCode) || 0;
    const rawLocation = response.headers?.location;

    if (REDIRECT_STATUSES.has(statusCode) && rawLocation) {
      response.resume();
      response.destroy();
      destroyTransport();

      if (hop >= MAX_REDIRECTS) {
        throw new Error('跳转次数过多');
      }

      const location = Array.isArray(rawLocation) ? rawLocation[0] : rawLocation;
      let nextUrl;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        throw new Error('无效的重定向地址');
      }
      if (!isValidUrl(nextUrl.href)) {
        throw createSsrfError('跳转到了不允许的地址');
      }
      currentUrl = nextUrl;
      continue;
    }

    return { ...result, finalUrl: currentUrl.href, statusCode };
  }

  throw new Error('跳转次数过多');
}

// 代理返回的内容出现在本站域名下：上游网页或脚本不能在这里运行，也不能写 Cookie、注册
// Service Worker。网页 / 脚本类内容改成纯文本（前端用 fetch 读取不受影响），并统一加上沙箱。
const DROPPED_PROXY_HEADERS = new Set([
  'set-cookie', 'service-worker-allowed', 'clear-site-data', 'refresh', 'link',
  'content-security-policy', 'x-frame-options', 'access-control-allow-origin',
  'access-control-allow-credentials',
  // 上游压缩过的内容已被解压、改成分块传输，原来的长度与编码不再适用
  'content-length', 'content-encoding', 'transfer-encoding', 'connection', 'keep-alive'
]);

function proxyResponseHeaders(upstreamHeaders) {
  const extra = (process.env.FILTERED_HEADERS || '').split(',').map(name => name.trim().toLowerCase()).filter(Boolean);
  const headers = {};
  for (const [key, value] of Object.entries(upstreamHeaders || {})) {
    const lowerKey = key.toLowerCase();
    if (DROPPED_PROXY_HEADERS.has(lowerKey) || extra.includes(lowerKey) || value === undefined) continue;
    headers[lowerKey] = value;
  }
  const contentType = String(headers['content-type'] || '');
  if (/html|xml|javascript|ecmascript/i.test(contentType) && !/svg/i.test(contentType)) {
    headers['content-type'] = 'text/plain; charset=utf-8';
  }
  headers['x-content-type-options'] = 'nosniff';
  headers['content-security-policy'] = "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'";
  if (config.corsOrigin) {
    headers['access-control-allow-origin'] = config.corsOrigin;
    if (config.corsOrigin !== '*') {
      headers['vary'] = headers['vary'] ? `${headers['vary']}, Origin` : 'Origin';
    }
  }
  return headers;
}

function shouldRetryProxyError(error, statusCode, signal) {
  if (signal?.aborted) return false;
  if (isAbortError(error, signal)) return false;
  if (isSsrfError(error)) return false;
  if (Number.isInteger(statusCode) && statusCode > 0) {
    return statusCode >= 500 && statusCode < 600;
  }
  return true;
}

function streamUpstreamResponse(upstream, { req, res, controller, probe, isDisconnected, registerCleanup }) {
  const { response: upstreamRes, destroyTransport, statusCode } = upstream;
  const { decoders, unsupported } = createDecompressPipeline(upstreamRes.headers?.['content-encoding']);

  let activeStream = upstreamRes;
  for (const decoder of decoders) {
    activeStream = activeStream.pipe(decoder);
  }

  let finished = false;
  let headersWritten = false;
  let exceeded = false;
  let streamedBytes = 0;

  const destroyAll = () => {
    for (const decoder of decoders) {
      if (!decoder.destroyed) decoder.destroy();
    }
    if (!upstreamRes.destroyed) upstreamRes.destroy();
    destroyTransport();
  };

  registerCleanup(destroyAll);

  if (isDisconnected() || controller.signal.aborted) {
    destroyAll();
    return;
  }

  if (unsupported) {
    finished = true;
    controller.abort();
    destroyAll();
    if (!res.headersSent) {
      sendText(req, res, 502, '不支持的内容编码');
    } else if (!res.destroyed) {
      res.destroy();
    }
    return;
  }

  const declaredLength = Number(upstreamRes.headers?.['content-length']);
  if (Number.isFinite(declaredLength) && declaredLength > config.proxyMaxBytes) {
    finished = true;
    controller.abort();
    destroyAll();
    if (!res.headersSent) {
      sendText(req, res, 413, '响应内容超过大小限制', { 'Cache-Control': 'no-store' });
    } else if (!res.destroyed) {
      res.destroy();
    }
    return;
  }

  const headers = proxyResponseHeaders(upstreamRes.headers);
  if (probe) headers['cache-control'] = 'no-store';

  const writeResponseHeaders = () => {
    if (headersWritten || res.headersSent) return;
    headersWritten = true;
    for (const [key, value] of Object.entries(headers)) {
      res.setHeader(key, value);
    }
    res.writeHead(statusCode || 500);
  };

  const handleExceed = () => {
    if (finished) return;
    finished = true;
    exceeded = true;
    controller.abort();
    destroyAll();
    // 首包即超限时尚未写头，确保完整返回 413 且后续上游 error 事件不会中途销毁连接
    if (!res.headersSent) {
      sendText(req, res, 413, '响应内容超过大小限制', { 'Cache-Control': 'no-store' });
    } else if (!res.destroyed) {
      res.destroy();
    }
  };

  const handleStreamError = () => {
    if (finished || exceeded) return;
    finished = true;
    controller.abort();
    destroyAll();
    if (isDisconnected()) return;
    if (!res.headersSent) {
      sendText(req, res, 502, '上游响应流中断');
    } else if (!res.destroyed) {
      res.destroy();
    }
  };

  upstreamRes.on('error', handleStreamError);
  for (const decoder of decoders) {
    decoder.on('error', handleStreamError);
  }
  activeStream.on('error', handleStreamError);

  res.on('error', () => {
    if (finished) return;
    finished = true;
    controller.abort();
    destroyAll();
  });

  if (req.method === 'HEAD') {
    finished = true;
    writeResponseHeaders();
    res.end();
    destroyAll();
    return;
  }

  const onDrain = () => {
    if (!finished && !isDisconnected()) {
      activeStream.resume();
    }
  };

  activeStream.on('data', chunk => {
    if (finished || isDisconnected() || controller.signal.aborted) {
      destroyAll();
      return;
    }
    streamedBytes += chunk.length;
    if (streamedBytes > config.proxyMaxBytes) {
      handleExceed();
      return;
    }
    writeResponseHeaders();
    if (!res.write(chunk)) {
      activeStream.pause();
      res.once('drain', onDrain);
    }
  });

  activeStream.on('end', () => {
    if (finished || exceeded || isDisconnected()) return;
    finished = true;
    res.removeListener('drain', onDrain);
    writeResponseHeaders();
    res.end();
  });
}

// 点播 API 取资源站数据用：拒绝内网地址与跳转，12 MiB 上限，仅在调用方显式传入时携带 Referer
async function fetchText(url, { timeout, accept = '*/*', referer, signal: externalSignal } = {}) {
  const effectiveTimeout = parsePositiveInt(timeout, config.timeout);
  const { signal, cleanup: cleanupSignal } = createCombinedSignal(effectiveTimeout, externalSignal);
  const cleanups = [];
  const registerCleanup = fn => cleanups.push(fn);

  try {
    if (!isValidUrl(url)) throw createSsrfError('无效的 URL');

    const upstream = await fetchUpstreamWithRedirects(url, {
      headersBuilder: () => {
        const headers = {
          'User-Agent': config.userAgent,
          Accept: accept,
          'Accept-Encoding': 'gzip, deflate, br'
        };
        if (referer) headers.Referer = referer;
        return headers;
      },
      timeout: effectiveTimeout,
      signal,
      registerCleanup
    });

    const { response, destroyTransport, statusCode, finalUrl } = upstream;
    if (statusCode !== 200) {
      response.resume();
      destroyTransport();
      throw new Error(`HTTP ${statusCode}`);
    }

    const declaredLength = Number(response.headers?.['content-length']);
    if (Number.isFinite(declaredLength) && declaredLength > API_FETCH_MAX_BYTES) {
      response.destroy();
      destroyTransport();
      throw new Error('内容过大');
    }

    const { decoders, unsupported } = createDecompressPipeline(response.headers?.['content-encoding']);
    if (unsupported) {
      response.destroy();
      destroyTransport();
      throw new Error('不支持的内容编码');
    }
    let stream = response;
    for (const decoder of decoders) {
      stream = stream.pipe(decoder);
    }

    const body = await new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      let settled = false;

      const destroyAll = () => {
        for (const decoder of decoders) {
          if (!decoder.destroyed) decoder.destroy();
        }
        if (!response.destroyed) response.destroy();
        destroyTransport();
      };

      const onAbort = () => fail(signal.reason || new Error('请求已取消'));
      const fail = err => {
        if (settled) return;
        settled = true;
        signal.removeEventListener('abort', onAbort);
        destroyAll();
        reject(err);
      };

      signal.addEventListener('abort', onAbort, { once: true });
      response.on('error', fail);
      for (const decoder of decoders) decoder.on('error', fail);
      stream.on('error', fail);

      stream.on('data', chunk => {
        size += chunk.length;
        if (size > API_FETCH_MAX_BYTES) {
          fail(new Error('内容过大'));
          return;
        }
        chunks.push(chunk);
      });

      stream.on('end', () => {
        if (settled) return;
        settled = true;
        signal.removeEventListener('abort', onAbort);
        resolve(Buffer.concat(chunks).toString('utf8'));
      });
    });

    return { body, url: finalUrl };
  } finally {
    cleanupSignal();
    for (const fn of cleanups.splice(0)) {
      fn();
    }
  }
}

// 严格静态资源白名单：仅允许显式公开的目录与根文件，拒绝路径穿越、点文件及服务端源码/配置。
const ALLOWED_STATIC_DIRS = new Set(['css', 'js', 'libs', 'image', 'download']);
const LONG_CACHE_DIRS = new Set(['libs', 'image']);
const ALLOWED_ROOT_FILES = new Set([
  'about.html',
  'cast.html',
  'watch.html',
  'offline.html',
  'manifest.json',
  'service-worker.js',
  'robots.txt',
  'VERSION.txt'
]);

const MIME_TYPES = {
  '.apk': 'application/vnd.android.package-archive',
  '.css': 'text/css; charset=utf-8',
  '.gif': 'image/gif',
  '.html': 'text/html; charset=utf-8',
  '.ico': 'image/x-icon',
  '.jpeg': 'image/jpeg',
  '.jpg': 'image/jpeg',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8',
  '.webp': 'image/webp',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2'
};

function getContentType(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  return MIME_TYPES[ext] || 'application/octet-stream';
}

const STATIC_DIR_REALPATHS = new Map();
for (const dir of ALLOWED_STATIC_DIRS) {
  const fullDir = path.join(__dirname, dir);
  if (fs.existsSync(fullDir)) {
    STATIC_DIR_REALPATHS.set(dir, fs.realpathSync(fullDir));
  }
}

function serveStaticFile(req, res, realFile, cacheControl) {
  let stat;
  try {
    stat = fs.statSync(realFile);
    if (!stat.isFile()) {
      sendText(req, res, 404, '页面未找到');
      return;
    }
  } catch {
    sendText(req, res, 404, '页面未找到');
    return;
  }

  res.setHeader('Content-Type', getContentType(realFile));
  res.setHeader('Content-Length', String(stat.size));
  res.setHeader('Cache-Control', cacheControl);
  res.setHeader('Last-Modified', stat.mtime.toUTCString());
  res.statusCode = 200;

  if (req.method === 'HEAD') {
    res.end();
    return;
  }

  const stream = fs.createReadStream(realFile);
  res.on('close', () => {
    if (!stream.destroyed) stream.destroy();
  });
  stream.on('error', () => {
    if (!res.headersSent) {
      sendText(req, res, 404, '页面未找到');
    } else if (!res.destroyed) {
      res.destroy();
    }
  });
  stream.pipe(res);
}

function tryServeAllowlistedStatic(req, res, rawPathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return false;

  let decodedPath;
  try {
    decodedPath = decodeURIComponent(rawPathname);
  } catch {
    sendText(req, res, 404, '页面未找到');
    return true;
  }

  if (!decodedPath || decodedPath.includes('\0') || decodedPath.includes('\\')) {
    sendText(req, res, 404, '页面未找到');
    return true;
  }

  const segments = decodedPath.split('/').filter(Boolean);
  if (segments.length === 0) return false;

  // 拒绝任何点文件或相对路径段（. / .. / .git / .env 等）
  if (segments.some(seg => seg.startsWith('.'))) {
    sendText(req, res, 404, '页面未找到');
    return true;
  }

  // 显式允许的根目录文件
  if (segments.length === 1 && decodedPath === `/${segments[0]}` && ALLOWED_ROOT_FILES.has(segments[0])) {
    const candidate = path.resolve(__dirname, segments[0]);
    if (path.dirname(candidate) !== __dirname) {
      sendText(req, res, 404, '页面未找到');
      return true;
    }
    let realFile;
    try {
      const stat = fs.statSync(candidate);
      if (!stat.isFile()) {
        sendText(req, res, 404, '页面未找到');
        return true;
      }
      realFile = fs.realpathSync(candidate);
    } catch {
      sendText(req, res, 404, '页面未找到');
      return true;
    }
    if (path.dirname(realFile) !== ROOT_REALPATH || !ALLOWED_ROOT_FILES.has(path.basename(realFile))) {
      sendText(req, res, 404, '页面未找到');
      return true;
    }
    serveStaticFile(req, res, realFile, 'no-cache');
    return true;
  }

  // 显式允许的静态子目录
  const topDir = segments[0];
  if (segments.length >= 2 && ALLOWED_STATIC_DIRS.has(topDir)) {
    const realBase = STATIC_DIR_REALPATHS.get(topDir);
    if (!realBase) {
      sendText(req, res, 404, '页面未找到');
      return true;
    }
    const subPath = segments.slice(1).join('/');
    const candidate = path.resolve(realBase, subPath);
    if (!candidate.startsWith(realBase + path.sep)) {
      sendText(req, res, 404, '页面未找到');
      return true;
    }
    let realFile;
    try {
      const stat = fs.statSync(candidate);
      if (!stat.isFile()) {
        sendText(req, res, 404, '页面未找到');
        return true;
      }
      realFile = fs.realpathSync(candidate);
    } catch {
      sendText(req, res, 404, '页面未找到');
      return true;
    }
    if (!realFile.startsWith(realBase + path.sep)) {
      sendText(req, res, 404, '页面未找到');
      return true;
    }
    const safeRelPath = path.relative(realBase, realFile).split(path.sep).join('/');
    if (!safeRelPath || safeRelPath.startsWith('..') || safeRelPath.split('/').some(seg => seg.startsWith('.'))) {
      sendText(req, res, 404, '页面未找到');
      return true;
    }

    const cacheControl = LONG_CACHE_DIRS.has(topDir)
      ? `public, max-age=${CACHE_MAX_AGE_SECONDS}`
      : 'no-cache';
    serveStaticFile(req, res, realFile, cacheControl);
    return true;
  }

  return false;
}

async function handleProxyRoute(req, res, rawPathname, searchParams) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    sendText(req, res, 405, '不支持的请求方法', { Allow: 'GET, HEAD' });
    return;
  }

  const controller = new AbortController();
  const cleanups = [];
  let clientDisconnected = false;

  const registerCleanup = fn => {
    if (clientDisconnected) {
      fn();
    } else {
      cleanups.push(fn);
    }
  };

  const abortUpstream = () => {
    if (clientDisconnected) return;
    clientDisconnected = true;
    controller.abort();
    for (const fn of cleanups.splice(0)) {
      fn();
    }
  };

  const onResClose = () => {
    req.removeListener('aborted', abortUpstream);
    res.removeListener('close', onResClose);
    if (!res.writableEnded) {
      abortUpstream();
    }
  };

  req.on('aborted', abortUpstream);
  res.on('close', onResClose);

  try {
    // 严格校验 HttpOnly 会话 Cookie（移除 ?auth= 查询参数鉴权）
    if (!(await hasValidSession(req))) {
      sendJson(req, res, 401, {
        success: false,
        error: '代理访问未授权：请先登录'
      }, { 'Cache-Control': 'no-store' });
      return;
    }

    // 单 IP 代理频率限制
    const clientIp = getClientIp(req);
    const rateState = proxyRateLimiter.consume(clientIp);
    if (rateState.blocked) {
      sendJson(req, res, 429, {
        success: false,
        error: '代理请求过于频繁，请稍后再试'
      }, {
        'Cache-Control': 'no-store',
        'Retry-After': String(rateState.retryAfter)
      });
      return;
    }

    const encodedUrl = rawPathname.slice('/proxy/'.length);
    if (!encodedUrl || encodedUrl.includes('/')) {
      sendText(req, res, 404, '页面未找到');
      return;
    }

    let targetUrl;
    try {
      targetUrl = decodeURIComponent(encodedUrl);
    } catch {
      sendText(req, res, 400, '无效的 URL');
      return;
    }

    const probe = searchParams.get('probe') === '1';
    const range = String(req.headers.range || '');
    // 测速只读开头至多 2 MiB，与 Cloudflare 版代理一致
    if (probe) {
      const rangeEnd = /^bytes=0-(\d+)$/.exec(range);
      if (!rangeEnd || Number(rangeEnd[1]) > 2097151) {
        sendText(req, res, 400, '无效的测速范围', { 'Cache-Control': 'no-store' });
        return;
      }
    }

    if (!isValidUrl(targetUrl)) {
      sendText(req, res, 400, '无效的 URL');
      return;
    }

    log(`代理请求: ${sanitizeUrlForLog(targetUrl)}`);

    const maxRetries = config.maxRetries;
    let retries = 0;

    const executeRequest = async () => {
      try {
        const upstream = await fetchUpstreamWithRedirects(targetUrl, {
          headersBuilder: currentUrl => {
            const headers = {
              'User-Agent': config.userAgent,
              Referer: getTargetReferer(currentUrl.href),
              Accept: '*/*',
              'Accept-Encoding': 'gzip, deflate, br'
            };
            // 拖动 MP4 进度与测速都依赖分段请求
            if (range) headers.Range = range;
            return headers;
          },
          timeout: config.timeout,
          signal: controller.signal,
          registerCleanup
        });

        if (upstream.statusCode >= 500 && upstream.statusCode < 600 && retries < maxRetries && shouldRetryProxyError(null, upstream.statusCode, controller.signal)) {
          upstream.response.resume();
          upstream.response.destroy();
          upstream.destroyTransport();
          retries++;
          log(`重试请求 (${retries}/${maxRetries}): ${sanitizeUrlForLog(targetUrl)}`);
          return executeRequest();
        }
        return upstream;
      } catch (error) {
        if (retries < maxRetries && shouldRetryProxyError(error, 0, controller.signal)) {
          retries++;
          log(`重试请求 (${retries}/${maxRetries}): ${sanitizeUrlForLog(targetUrl)}`);
          return executeRequest();
        }
        throw error;
      }
    };

    const upstream = await executeRequest();
    streamUpstreamResponse(upstream, {
      req,
      res,
      controller,
      probe,
      isDisconnected: () => clientDisconnected,
      registerCleanup
    });
  } catch (error) {
    if (clientDisconnected || controller.signal.aborted || isAbortError(error, controller.signal)) {
      return;
    }
    if (isSsrfError(error)) {
      sendText(req, res, 400, '无效的 URL');
      return;
    }
    console.error('代理请求错误:', error?.message || 'Unknown error');
    if (!res.headersSent) {
      sendText(req, res, 500, `请求失败: ${error?.message || 'Unknown error'}`);
    }
  }
}

async function handleApiV1Route(req, res, rawTarget) {
  const origin = config.corsOrigin || '*';
  const corsHeaders = {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key'
  };
  if (origin !== '*') {
    corsHeaders.Vary = 'Origin';
  }

  for (const [key, value] of Object.entries(corsHeaders)) {
    res.setHeader(key, value);
  }

  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    res.end();
    return;
  }

  const request = new Request(new URL(rawTarget, 'http://localhost'), {
    method: req.method,
    headers: {
      authorization: req.headers.authorization || '',
      'x-api-key': String(req.headers['x-api-key'] || '')
    }
  });
  const response = await handleApi(request, { apiKey: process.env.API_KEY, fetchText });
  const responseHeaders = {};
  response.headers.forEach((value, key) => {
    responseHeaders[key] = value;
  });
  // 以服务端配置的 CORS_ORIGIN 为准覆盖响应头
  for (const [key, value] of Object.entries(corsHeaders)) {
    responseHeaders[key] = value;
  }
  const body = Buffer.from(await response.arrayBuffer());
  sendBody(req, res, response.status, body, responseHeaders);
}

async function handleRequest(req, res) {
  applySecurityHeaders(res);

  const rawTarget = String(req.url || '/');
  // 拒绝协议相对路径（如 //about.html），防止 new URL 将其解析为主机名
  if (!rawTarget.startsWith('/') || rawTarget.startsWith('//')) {
    sendText(req, res, 404, '页面未找到');
    return;
  }

  const hashIndex = rawTarget.indexOf('#');
  const withoutHash = hashIndex === -1 ? rawTarget : rawTarget.slice(0, hashIndex);
  const queryIndex = withoutHash.indexOf('?');
  const rawPathname = queryIndex === -1 ? withoutHash : withoutHash.slice(0, queryIndex);
  const rawQuery = queryIndex === -1 ? '' : withoutHash.slice(queryIndex + 1);
  const searchParams = new URLSearchParams(rawQuery);

  // 页面渲染路由：每次向服务器确认，绝不注入密码或 64 位哈希
  if ((req.method === 'GET' || req.method === 'HEAD') && (
    rawPathname === '/' ||
    rawPathname === '/index.html' ||
    rawPathname === '/player.html' ||
    rawPathname === '/diagnostics.html' ||
    (rawPathname.startsWith('/s=') && rawPathname.length > 3 && !rawPathname.slice(3).includes('/'))
  )) {
    try {
      let filePath;
      switch (rawPathname) {
        case '/player.html':
          filePath = path.join(__dirname, 'player.html');
          break;
        case '/diagnostics.html':
          filePath = path.join(__dirname, 'diagnostics.html');
          break;
        default:
          filePath = path.join(__dirname, 'index.html');
          break;
      }
      sendHtml(req, res, 200, renderPage(filePath), { 'Cache-Control': 'no-cache' });
    } catch (error) {
      console.error('页面渲染错误:', error?.message || 'Unknown error');
      sendText(req, res, 500, '读取静态页面失败');
    }
    return;
  }

  // 会话鉴权接口：使用 HttpOnly Cookie，绝不向页面注入密码或哈希
  if (rawPathname === '/api/auth/status') {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(req, res, 405, { ok: false, error: '不支持的请求方法' }, { 'Cache-Control': 'no-store', Allow: 'GET, HEAD' });
      return;
    }
    const configured = Boolean(canonicalHash);
    const authenticated = configured ? await hasValidSession(req) : false;
    sendJson(req, res, 200, { configured, authenticated }, { 'Cache-Control': 'no-store' });
    return;
  }

  if (rawPathname === '/api/auth/login') {
    if (req.method !== 'POST') {
      sendJson(req, res, 405, { ok: false, error: '不支持的请求方法' }, { 'Cache-Control': 'no-store', Allow: 'POST' });
      return;
    }
    if (!canonicalHash) {
      sendJson(req, res, 503, { ok: false, error: '服务器未配置访问密码' }, { 'Cache-Control': 'no-store' });
      return;
    }

    const clientIp = getClientIp(req);
    const limitState = loginFailureLimiter.check(clientIp);
    if (limitState.blocked) {
      sendJson(req, res, 429, { ok: false, error: '登录尝试过于频繁，请稍后再试' }, {
        'Cache-Control': 'no-store',
        'Retry-After': String(limitState.retryAfter)
      });
      return;
    }

    if (!isJsonContentType(req.headers['content-type'])) {
      sendJson(req, res, 415, { ok: false, error: '不支持的 Content-Type，请使用 application/json' }, {
        'Cache-Control': 'no-store'
      });
      return;
    }

    let body;
    try {
      body = await readJsonBody(req, AUTH_BODY_LIMIT_BYTES);
    } catch (error) {
      const status = error?.httpStatus === 413 ? 413 : 400;
      const message = status === 413 ? '请求体过大' : '无效的请求体';
      sendJson(req, res, status, { ok: false, error: message }, {
        'Cache-Control': 'no-store',
        ...(status === 413 ? { Connection: 'close' } : {})
      });
      return;
    }

    const password = typeof body.password === 'string' ? body.password : '';
    const hash = typeof body.hash === 'string' ? body.hash : '';

    const valid = await verifyPasswordInput({ password, hash }, canonicalHash);
    if (!valid) {
      loginFailureLimiter.record(clientIp);
      sendJson(req, res, 401, { ok: false, error: '密码错误' }, { 'Cache-Control': 'no-store' });
      return;
    }

    loginFailureLimiter.reset(clientIp);
    const token = await createSessionToken(canonicalHash);
    sendJson(req, res, 200, { ok: true }, {
      'Cache-Control': 'no-store',
      'Set-Cookie': buildSetCookieHeader(token, { secure: isSecureRequest(req) })
    });
    return;
  }

  if (rawPathname === '/api/auth/logout') {
    if (req.method !== 'POST') {
      sendJson(req, res, 405, { ok: false, error: '不支持的请求方法' }, { 'Cache-Control': 'no-store', Allow: 'POST' });
      return;
    }
    sendJson(req, res, 200, { ok: true }, {
      'Cache-Control': 'no-store',
      'Set-Cookie': buildClearCookieHeader({ secure: isSecureRequest(req) })
    });
    return;
  }

  if (rawPathname.startsWith('/proxy/')) {
    await handleProxyRoute(req, res, rawPathname, searchParams);
    return;
  }

  if (rawPathname === '/api/v1' || rawPathname.startsWith('/api/v1/')) {
    await handleApiV1Route(req, res, withoutHash);
    return;
  }

  if (tryServeAllowlistedStatic(req, res, rawPathname)) {
    return;
  }

  sendText(req, res, 404, '页面未找到');
}

const server = http.createServer((req, res) => {
  handleRequest(req, res).catch(error => {
    console.error('服务器错误:', error?.message || 'Unknown error');
    if (!res.headersSent) {
      sendText(req, res, 500, '服务器内部错误');
    } else if (!res.destroyed) {
      res.destroy();
    }
  });
});

let shuttingDown = false;
function gracefulShutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  log(`收到 ${signal}，正在关闭服务器...`);
  const forceTimer = setTimeout(() => {
    server.closeAllConnections?.();
    process.exit(0);
  }, 5000);
  forceTimer.unref?.();
  server.close(() => {
    clearTimeout(forceTimer);
    process.exit(0);
  });
  server.closeIdleConnections?.();
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));

server.listen(config.port, config.host, () => {
  const address = server.address();
  const listeningPort = typeof address === 'object' && address ? address.port : config.port;
  console.log(`服务器运行在 http://${config.host}:${listeningPort}`);
  if (canonicalHash) {
    console.log('用户登录密码已设置');
  } else {
    console.log('警告: 未设置 PASSWORD 或 PASSWORD_HASH 环境变量，用户将被要求设置密码');
  }
  if (config.debug) {
    console.log('调试模式已启用');
    console.log('配置:', {
      ...config,
      password: config.password ? '******' : '',
      passwordHash: config.passwordHash ? '******' : ''
    });
  }
});
