import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import { handleApi } from './server-api/api.mjs';
import { isPrivateAddress, isValidPublicUrl, stripUrlCredentialsAndHash } from './server-api/ssrf.mjs';
import { publicLookup, combineSignal, buildDecoderChain } from './server-api/node-fetch.mjs';
import {
  DROPPED_PROXY_HEADERS,
  PROXY_CONTENT_SECURITY_POLICY,
  isActiveContentMediaType
} from './server-api/proxy-headers.mjs';
import {
  SESSION_COOKIE_NAME,
  SESSION_TTL_MS,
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

// 零依赖最小 .env 加载器：忽略注释与空行，剥离成对引号，单遍反转义避免 \\n 误转义，绝不覆盖已有 process.env 键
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
      value = value.slice(1, -1).replace(/\\([\\nrt"])/g, (_, ch) => {
        switch (ch) {
          case '\\': return '\\';
          case 'n': return '\n';
          case 'r': return '\r';
          case 't': return '\t';
          case '"': return '"';
          default: return ch;
        }
      });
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

function parseBooleanEnv(raw) {
  return ['1', 'true', 'yes', 'on'].includes(String(raw ?? '').trim().toLowerCase());
}

function parseTrustProxySetting(raw) {
  const value = String(raw ?? '').trim().toLowerCase();
  if (!value) return 'auto';
  if (['1', 'true', 'yes', 'on'].includes(value)) return 'always';
  if (['0', 'false', 'no', 'off'].includes(value)) return 'never';
  return 'auto';
}

function parseCookieSecureSetting(raw) {
  const value = String(raw ?? '').trim().toLowerCase();
  if (!value || value === 'auto') return 'auto';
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

function parseCsvList(raw, fallback = '') {
  return String(raw ?? fallback)
    .split(',')
    .map(item => item.trim().toLowerCase())
    .filter(Boolean);
}

const config = {
  host: process.env.HOST || '0.0.0.0',
  port: parseNonNegativeInt(process.env.PORT, 8080),
  password: process.env.PASSWORD || '',
  passwordHash: process.env.PASSWORD_HASH || '',
  sessionSecret: (process.env.SESSION_SECRET || '').trim(),
  corsOrigin: (process.env.CORS_ORIGIN || '').trim(),
  timeout: parsePositiveInt(process.env.REQUEST_TIMEOUT, 5000),
  proxyIdleTimeout: parsePositiveInt(process.env.PROXY_IDLE_TIMEOUT, 60_000),
  maxRetries: parseNonNegativeInt(process.env.MAX_RETRIES, 2),
  cacheMaxAge: process.env.CACHE_MAX_AGE || '1d',
  proxyRateLimit: parsePositiveInt(process.env.PROXY_RATE_LIMIT, 300),
  proxyMaxBytes: parsePositiveInt(process.env.PROXY_MAX_BYTES, 50 * 1024 * 1024),
  apiV1MaxConcurrent: parsePositiveInt(process.env.API_V1_MAX_CONCURRENT, 64),
  trustProxy: parseTrustProxySetting(process.env.TRUST_PROXY),
  cookieSecure: parseCookieSecureSetting(process.env.COOKIE_SECURE),
  stealthMode: parseBooleanEnv(process.env.STEALTH_MODE),
  userAgent: process.env.USER_AGENT || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
  debug: process.env.DEBUG === 'true'
};

const CACHE_MAX_AGE_SECONDS = parseCacheMaxAgeSeconds(config.cacheMaxAge, 86400);
const AUTH_BODY_LIMIT_BYTES = 4 * 1024;
const AUTH_BODY_TIMEOUT_MS = 5000;
const MAX_CONCURRENT_LOGINS_PER_IP = 2;
const PROBE_MAX_BYTES = 2 * 1024 * 1024;
const API_FETCH_MAX_BYTES = 12 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const FORBIDDEN_FETCH_METHODS = new Set(['TRACE', 'CONNECT', 'TRACK']);
const LOOPBACK_ADDRESSES = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const SENSITIVE_QUERY_PARAM_RE = /^(?:x[-_]?)?(?:api[-_]?key|key|token|access[-_]?token|auth|authorization|secret|password|passwd|sig|signature)$/i;
const HTML_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https: http:; media-src 'self' blob: https: http:; connect-src 'self' https: http: blob: data:; worker-src 'self' blob:; frame-ancestors 'self'; base-uri 'self'; object-src 'none'";
const STEALTH_ROOT_FILES = new Set([
  'VERSION.txt',
  'about.html',
  'manifest.json',
  'cast.html',
  'watch.html',
  'offline.html',
  'service-worker.js'
]);

const canonicalHash = await resolvePasswordHash({
  password: config.password,
  passwordHash: config.passwordHash
});

function errorText(defaultMessage, neutralMessage) {
  return config.stealthMode ? neutralMessage : defaultMessage;
}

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
  const targetSize = maxEntries > 1 ? Math.min(maxEntries - 1, Math.floor(maxEntries * 0.9)) : 0;

  function getActiveTimestamps(key, now) {
    const timestamps = buckets.get(key);
    if (!timestamps || timestamps.length === 0) return [];
    if (now - timestamps[timestamps.length - 1] >= windowMs) {
      buckets.delete(key);
      return [];
    }
    if (now - timestamps[0] < windowMs) {
      return timestamps;
    }
    const active = timestamps.filter(ts => now - ts < windowMs);
    if (active.length === 0) {
      buckets.delete(key);
      return [];
    }
    buckets.set(key, active);
    return active;
  }

  function pruneBuckets(now) {
    // 第一遍：优先清理已过期桶，避免扫描后再无谓驱逐有效记录
    for (const [key, timestamps] of buckets) {
      if (timestamps.length === 0 || now - timestamps[timestamps.length - 1] >= windowMs) {
        buckets.delete(key);
      } else if (now - timestamps[0] >= windowMs) {
        const active = timestamps.filter(ts => now - ts < windowMs);
        if (active.length === 0) buckets.delete(key);
        else buckets.set(key, active);
      }
    }

    if (buckets.size < maxEntries) {
      return;
    }

    // 第二遍：批量驱逐至 targetSize（摊还 O(1)），优先淘汰未触发锁定的 IP，保留已锁定的攻击者 IP
    for (const [key, timestamps] of buckets) {
      if (buckets.size <= targetSize) break;
      if (timestamps.length < max) {
        buckets.delete(key);
      }
    }

    // 仅当全部桶均处于锁定状态且仍超出水位时，按最旧顺序驱逐以保证内存有界
    while (buckets.size > targetSize) {
      const oldestKey = buckets.keys().next().value;
      buckets.delete(oldestKey);
    }
  }

  return {
    check(key, now = Date.now()) {
      const timestamps = getActiveTimestamps(key, now);
      const blocked = timestamps.length >= max;
      const retryAfter = blocked ? Math.max(1, Math.ceil((timestamps[0] + windowMs - now) / 1000)) : 0;
      return { blocked, count: timestamps.length, retryAfter };
    },
    record(key, now = Date.now()) {
      if (!buckets.has(key) && buckets.size >= maxEntries) {
        pruneBuckets(now);
      }
      const timestamps = getActiveTimestamps(key, now);
      timestamps.push(now);
      buckets.delete(key);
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

const inFlightLogins = new Map();
let activeApiV1Requests = 0;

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

function shouldSetSecureCookie(req) {
  if (config.cookieSecure === 'always') return true;
  if (config.cookieSecure === 'never') return false;
  return isSecureRequest(req);
}

async function hasValidSession(req) {
  if (!canonicalHash) return false;
  const cookies = parseCookies(req.headers.cookie || '');
  const token = cookies[SESSION_COOKIE_NAME];
  if (!token) return false;
  return verifySessionToken(token, canonicalHash, Date.now(), config.sessionSecret);
}

function applySecurityHeaders(req, res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (isSecureRequest(req)) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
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
    'Content-Security-Policy': HTML_CSP,
    ...headers
  });
}

function sendNotFound(req, res, headers = {}) {
  sendText(req, res, 404, errorText('页面未找到', 'Not Found'), headers);
}

function buildWeakEtag(size, mtimeMs, suffix = '') {
  const sizeHex = Math.max(0, Math.floor(Number(size) || 0)).toString(16);
  const mtimeHex = Math.max(0, Math.floor(Number(mtimeMs) || 0)).toString(16);
  return suffix ? `W/"${sizeHex}-${mtimeHex}-${suffix}"` : `W/"${sizeHex}-${mtimeHex}"`;
}

function isNotModified(req, etag, mtimeMs) {
  const ifNoneMatch = req.headers['if-none-match'];
  if (typeof ifNoneMatch === 'string' && ifNoneMatch.trim()) {
    const trimmed = ifNoneMatch.trim();
    if (trimmed === '*') return true;
    const stripWeak = tag => tag.trim().replace(/^W\//i, '');
    const target = stripWeak(etag);
    return trimmed.split(',').some(candidate => stripWeak(candidate) === target);
  }
  const ifModifiedSince = req.headers['if-modified-since'];
  if (typeof ifModifiedSince === 'string' && ifModifiedSince.trim()) {
    const sinceMs = Date.parse(ifModifiedSince);
    if (Number.isFinite(sinceMs)) {
      const fileSecMs = Math.floor(mtimeMs / 1000) * 1000;
      return fileSecMs <= sinceMs;
    }
  }
  return false;
}

function renderPage(filePath) {
  const content = fs.readFileSync(filePath, 'utf8');
  return renderEnvInjection(content, { passwordConfigured: Boolean(canonicalHash) });
}

// 启动时一次性预渲染入口 HTML，避免每次请求重复读盘与正则替换
const PRE_RENDERED_PAGES = new Map();
for (const pageName of ['index.html', 'player.html', 'diagnostics.html']) {
  const filePath = path.join(__dirname, pageName);
  try {
    const stat = fs.statSync(filePath);
    const buffer = Buffer.from(renderPage(filePath), 'utf8');
    PRE_RENDERED_PAGES.set(pageName, {
      buffer,
      etag: buildWeakEtag(buffer.length, stat.mtimeMs, canonicalHash ? '1' : '0'),
      lastModified: stat.mtime.toUTCString(),
      mtimeMs: stat.mtimeMs
    });
  } catch (error) {
    console.warn(`预渲染页面失败 (${pageName}):`, error?.message || 'Unknown error');
  }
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

function readJsonBody(req, limitBytes = AUTH_BODY_LIMIT_BYTES, timeoutMs = AUTH_BODY_TIMEOUT_MS) {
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
      clearTimeout(timer);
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

    const timer = setTimeout(() => {
      req.pause();
      fail(createHttpError(408, '请求超时'));
    }, timeoutMs);
    timer.unref?.();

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

function isValidUrl(urlString) {
  const blockedHosts = parseCsvList(process.env.BLOCKED_HOSTS, 'localhost,127.0.0.1,0.0.0.0,::1');
  // 默认不配置 IP 前缀黑名单（由 isPrivateAddress 精确拦私网），避免误伤 Cloudflare 172.64-67.*
  const blockedIpPrefixes = parseCsvList(process.env.BLOCKED_IP_PREFIXES, '');
  return isValidPublicUrl(urlString, {
    blockedHosts,
    blockedIpPrefixes
  });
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
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  for (const entry of raw.split(',')) {
    let item = entry.trim().toLowerCase();
    if (!item) continue;
    if (item === '*') return true;
    if (item.startsWith('[')) {
      const end = item.indexOf(']');
      if (end !== -1) item = item.slice(1, end);
    } else if ((item.match(/:/g) || []).length === 1) {
      item = item.slice(0, item.indexOf(':'));
    }
    item = item.replace(/\.+$/, '');
    if (!item) continue;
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

// 专用 HTTPS CONNECT 隧道 Agent：避免 agent:false 绕过 createConnection，并始终向 tls.connect 传递 host 做 IP-SAN/域名校验
class TunnelHttpsAgent extends https.Agent {
  constructor(socket, targetHost, onTlsSocket) {
    super({ keepAlive: false });
    this.tunnelSocket = socket;
    this.targetHost = targetHost;
    this.onTlsSocket = onTlsSocket;
    this.used = false;
  }

  createConnection(_options, cb) {
    if (this.used) {
      const err = new Error('代理隧道连接已使用');
      if (typeof cb === 'function') cb(err);
      return null;
    }
    this.used = true;
    const tlsSocket = tls.connect({
      socket: this.tunnelSocket,
      host: this.targetHost,
      ...(net.isIP(this.targetHost) ? {} : { servername: this.targetHost })
    });
    if (typeof this.onTlsSocket === 'function') {
      this.onTlsSocket(tlsSocket);
    }
    return tlsSocket;
  }
}

function openSingleUpstreamRequest(targetUrl, { method = 'GET', headers, timeout, signal, registerCleanup }) {
  return new Promise((resolve, reject) => {
    let cleanUrl;
    try {
      cleanUrl = stripUrlCredentialsAndHash(targetUrl);
    } catch {
      return reject(createSsrfError('无效的 URL'));
    }
    const rawHost = cleanUrl.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '');
    if (!isValidUrl(cleanUrl.href) || isPrivateAddress(rawHost)) {
      return reject(createSsrfError('不允许的地址'));
    }
    if (signal?.aborted) {
      return reject(Object.assign(new Error('请求已取消'), { name: 'AbortError', code: 'ERR_CANCELED' }));
    }

    const proxyUrl = getEnvProxyUrl(cleanUrl);
    let settled = false;
    let activeReq = null;
    let tunnelReq = null;
    let tunnelSocket = null;
    let tunnelTlsSocket = null;
    let tunnelAgent = null;

    const onHeaderTimeout = () => {
      if (activeReq && !activeReq.destroyed) {
        activeReq.destroy(Object.assign(new Error(`timeout of ${timeout}ms exceeded`), { code: 'ETIMEDOUT' }));
      }
    };

    const onTunnelTimeout = () => {
      if (tunnelReq && !tunnelReq.destroyed) {
        tunnelReq.destroy(Object.assign(new Error(`timeout of ${timeout}ms exceeded`), { code: 'ETIMEDOUT' }));
      }
    };

    const clearHeaderTimeouts = () => {
      if (activeReq) {
        activeReq.removeListener('timeout', onHeaderTimeout);
        activeReq.setTimeout(0);
        activeReq.socket?.setTimeout?.(0);
      }
      if (tunnelReq) {
        tunnelReq.removeListener('timeout', onTunnelTimeout);
        tunnelReq.setTimeout(0);
      }
      tunnelSocket?.setTimeout?.(0);
      tunnelTlsSocket?.setTimeout?.(0);
    };

    const destroyTransport = () => {
      clearHeaderTimeouts();
      if (activeReq && !activeReq.destroyed) activeReq.destroy();
      if (tunnelReq && !tunnelReq.destroyed) tunnelReq.destroy();
      if (tunnelTlsSocket && !tunnelTlsSocket.destroyed) tunnelTlsSocket.destroy();
      if (tunnelSocket && !tunnelSocket.destroyed) tunnelSocket.destroy();
      if (tunnelAgent) {
        tunnelAgent.destroy();
        tunnelAgent = null;
      }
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

    const fail = err => finish(() => {
      destroyTransport();
      reject(err);
    });

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    const attachRequestHandlers = req => {
      activeReq = req;
      if (typeof registerCleanup === 'function') {
        registerCleanup(destroyTransport);
      }
      req.setTimeout(timeout, onHeaderTimeout);
      req.on('error', fail);
    };

    const handleResponse = response => {
      // 上游响应头到达后立即撤除收头阶段超时，后续由流式空闲超时接管（背压暂停时不会误杀流）
      clearHeaderTimeouts();
      finish(() => resolve({ request: activeReq, response, destroyTransport }));
    };

    // 通过 HTTP(S)_PROXY 出站时目标由代理解析，这里仍已校验目标 URL 与每一跳重定向地址
    if (proxyUrl) {
      const proxyAuth = buildProxyAuthHeader(proxyUrl);
      const proxyTransport = proxyUrl.protocol === 'https:' ? https : http;
      const proxyPort = Number(proxyUrl.port) || (proxyUrl.protocol === 'https:' ? 443 : 80);
      const proxyHost = proxyUrl.hostname.replace(/^\[|\]$/g, '');

      if (cleanUrl.protocol === 'http:') {
        const reqHeaders = { ...headers, Host: cleanUrl.host };
        if (proxyAuth) reqHeaders['Proxy-Authorization'] = proxyAuth;
        const req = proxyTransport.request({
          protocol: proxyUrl.protocol,
          hostname: proxyHost,
          port: proxyPort,
          method,
          path: cleanUrl.href,
          headers: reqHeaders
        }, handleResponse);
        attachRequestHandlers(req);
        req.end();
        return;
      }

      // HTTPS 目标经 HTTP(S) 代理走 CONNECT 隧道
      const connectPort = Number(cleanUrl.port) || 443;
      const connectAuthority = `${cleanUrl.hostname}:${connectPort}`;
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
      if (typeof registerCleanup === 'function') {
        registerCleanup(destroyTransport);
      }
      tunnelReq.setTimeout(timeout, onTunnelTimeout);
      tunnelReq.on('error', fail);
      tunnelReq.on('connect', (connectRes, socket, head) => {
        tunnelReq.removeListener('timeout', onTunnelTimeout);
        tunnelReq.setTimeout(0);
        tunnelSocket = socket;
        socket.setTimeout?.(0);
        socket.on('error', fail);
        if (settled || signal?.aborted) {
          socket.destroy();
          return;
        }
        if (connectRes.statusCode !== 200) {
          socket.destroy();
          return fail(new Error(`代理隧道建立失败: HTTP ${connectRes.statusCode}`));
        }
        if (head && head.length > 0) {
          socket.unshift(head);
        }
        const targetHost = cleanUrl.hostname.replace(/^\[|\]$/g, '');
        tunnelAgent = new TunnelHttpsAgent(socket, targetHost, tlsSocket => {
          tunnelTlsSocket = tlsSocket;
          tlsSocket.on('error', fail);
        });
        const req = https.request({
          hostname: targetHost,
          port: connectPort,
          method,
          path: `${cleanUrl.pathname}${cleanUrl.search}`,
          headers: { ...headers, Host: cleanUrl.host },
          agent: tunnelAgent
        }, handleResponse);
        attachRequestHandlers(req);
        req.end();
      });
      tunnelReq.end();
      return;
    }

    const transport = cleanUrl.protocol === 'https:' ? https : http;
    const req = transport.request(cleanUrl, {
      method,
      headers,
      lookup: publicLookup
    }, handleResponse);
    attachRequestHandlers(req);
    req.end();
  });
}

async function fetchUpstreamWithRedirects(initialUrl, { method = 'GET', headersBuilder, timeout, signal, registerCleanup }) {
  let currentUrl;
  try {
    currentUrl = stripUrlCredentialsAndHash(initialUrl);
  } catch {
    throw createSsrfError('无效的 URL');
  }

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (!isValidUrl(currentUrl.href)) {
      throw createSsrfError(hop === 0 ? '无效的 URL' : '跳转到了不允许的地址');
    }

    const result = await openSingleUpstreamRequest(currentUrl, {
      method,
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
        nextUrl = stripUrlCredentialsAndHash(new URL(location, currentUrl));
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

function isLikelyApiUrl(urlString) {
  try {
    const pathname = new URL(urlString).pathname.toLowerCase();
    return pathname.includes('/api') || pathname.includes('provide/vod');
  } catch {
    return false;
  }
}

function buildProxyCacheControl(upstreamCacheControl, { statusCode, mediaType, probe, finalUrl }) {
  if (probe || !statusCode || statusCode < 200 || statusCode >= 400) {
    return 'no-store';
  }
  const isJsonOrApi = (
    mediaType === 'application/json' ||
    mediaType.endsWith('+json') ||
    mediaType === 'text/json' ||
    isLikelyApiUrl(finalUrl)
  );
  if (isJsonOrApi) {
    return 'no-store';
  }
  const raw = Array.isArray(upstreamCacheControl)
    ? upstreamCacheControl.join(', ')
    : String(upstreamCacheControl || '');
  const directives = raw
    .split(',')
    .map(part => part.trim())
    .filter(Boolean);
  if (directives.some(d => d.toLowerCase() === 'no-store')) {
    return 'no-store';
  }
  const safeDirectives = [];
  for (const directive of directives) {
    const lower = directive.toLowerCase();
    if (
      lower === 'public' ||
      lower === 'private' ||
      lower.startsWith('private=') ||
      lower.startsWith('s-maxage=') ||
      lower === 'proxy-revalidate'
    ) {
      continue;
    }
    safeDirectives.push(directive);
  }
  if (safeDirectives.length === 0) {
    return 'private, no-cache';
  }
  return `private, ${safeDirectives.join(', ')}`;
}

function proxyResponseHeaders(upstreamHeaders, { statusCode = 200, isCompressed = false, probe = false, finalUrl = '' } = {}) {
  const extra = parseCsvList(process.env.FILTERED_HEADERS, '');
  const headers = {};
  for (const [key, value] of Object.entries(upstreamHeaders || {})) {
    const lowerKey = key.toLowerCase();
    if (DROPPED_PROXY_HEADERS.has(lowerKey) || extra.includes(lowerKey) || value === undefined) continue;
    headers[lowerKey] = value;
  }

  const rawContentType = String(headers['content-type'] || '');
  const mediaType = rawContentType.split(';')[0].trim().toLowerCase();
  if (isActiveContentMediaType(rawContentType)) {
    headers['content-type'] = 'text/plain; charset=utf-8';
  }

  if (!isCompressed && statusCode === 206 && upstreamHeaders?.['content-length'] !== undefined) {
    headers['content-length'] = upstreamHeaders['content-length'];
  }

  headers['cache-control'] = buildProxyCacheControl(upstreamHeaders?.['cache-control'], {
    statusCode,
    mediaType,
    probe,
    finalUrl
  });
  headers['x-content-type-options'] = 'nosniff';
  headers['content-security-policy'] = PROXY_CONTENT_SECURITY_POLICY;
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
  const { response: upstreamRes, destroyTransport, statusCode, finalUrl } = upstream;
  const { stream: activeStream, decoders, codings, unsupported } = buildDecoderChain(
    upstreamRes,
    upstreamRes.headers?.['content-encoding']
  );
  const isCompressed = codings.length > 0;
  const maxBytes = probe ? Math.min(config.proxyMaxBytes, PROBE_MAX_BYTES) : config.proxyMaxBytes;

  let finished = false;
  let headersWritten = false;
  let exceeded = false;
  let streamedBytes = 0;
  let pausedForBackpressure = false;
  let idleTimer = null;

  const clearIdleTimer = () => {
    if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  };

  const destroyAll = () => {
    clearIdleTimer();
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
      sendText(req, res, 502, errorText('不支持的内容编码', 'Bad Gateway'), { 'Cache-Control': 'no-store' });
    } else if (!res.destroyed) {
      res.destroy();
    }
    return;
  }

  const declaredLength = Number(upstreamRes.headers?.['content-length']);
  if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
    finished = true;
    controller.abort();
    destroyAll();
    if (!res.headersSent) {
      sendText(req, res, 413, errorText('响应内容超过大小限制', 'Payload Too Large'), { 'Cache-Control': 'no-store' });
    } else if (!res.destroyed) {
      res.destroy();
    }
    return;
  }

  const headers = proxyResponseHeaders(upstreamRes.headers, {
    statusCode,
    isCompressed,
    probe,
    finalUrl
  });

  const writeResponseHeaders = () => {
    if (headersWritten || res.headersSent) return;
    headersWritten = true;
    for (const [key, value] of Object.entries(headers)) {
      res.setHeader(key, value);
    }
    // 写入上游净化后的响应头后再重申本站安全头，杜绝上游覆写 HSTS/Referrer/Permissions/XFO
    applySecurityHeaders(req, res);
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
      sendText(req, res, 413, errorText('响应内容超过大小限制', 'Payload Too Large'), { 'Cache-Control': 'no-store' });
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
      sendText(req, res, 502, errorText('上游响应流中断', 'Bad Gateway'), { 'Cache-Control': 'no-store' });
    } else if (!res.destroyed) {
      res.destroy();
    }
  };

  const armIdleTimer = () => {
    clearIdleTimer();
    if (finished || exceeded || pausedForBackpressure || isDisconnected() || controller.signal.aborted) {
      return;
    }
    idleTimer = setTimeout(() => {
      if (finished || exceeded || pausedForBackpressure) return;
      handleStreamError();
    }, config.proxyIdleTimeout);
    idleTimer.unref?.();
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
    pausedForBackpressure = false;
    if (!finished && !exceeded && !isDisconnected() && !controller.signal.aborted) {
      armIdleTimer();
      activeStream.resume();
    }
  };

  if (activeStream !== upstreamRes) {
    upstreamRes.on('data', () => {
      if (!pausedForBackpressure) {
        armIdleTimer();
      }
    });
  }

  armIdleTimer();

  activeStream.on('data', chunk => {
    if (finished || isDisconnected() || controller.signal.aborted) {
      destroyAll();
      return;
    }
    streamedBytes += chunk.length;
    if (streamedBytes > maxBytes) {
      handleExceed();
      return;
    }
    writeResponseHeaders();
    if (!res.write(chunk)) {
      pausedForBackpressure = true;
      clearIdleTimer();
      activeStream.pause();
      res.once('drain', onDrain);
    } else {
      armIdleTimer();
    }
  });

  activeStream.on('end', () => {
    if (finished || exceeded || isDisconnected()) {
      destroyAll();
      return;
    }
    finished = true;
    res.removeListener('drain', onDrain);
    writeResponseHeaders();
    res.end();
    destroyAll();
  });
}

// 点播 API 取资源站数据用：拒绝内网地址与跳转，12 MiB 上限，仅在调用方显式传入时携带 Referer
async function fetchText(url, { timeout, accept = '*/*', referer, signal: externalSignal } = {}) {
  const effectiveTimeout = parsePositiveInt(timeout, config.timeout);
  const { signal, cleanup: cleanupSignal } = combineSignal(effectiveTimeout, externalSignal);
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

    const { stream, decoders, unsupported } = buildDecoderChain(response, response.headers?.['content-encoding']);
    if (unsupported) {
      response.destroy();
      destroyTransport();
      throw new Error('不支持的内容编码');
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

      const onAbort = () => fail(signal?.reason || new Error('请求已取消'));
      const fail = err => {
        if (settled) return;
        settled = true;
        signal?.removeEventListener('abort', onAbort);
        destroyAll();
        reject(err);
      };

      signal?.addEventListener('abort', onAbort, { once: true });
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
        signal?.removeEventListener('abort', onAbort);
        destroyAll();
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

// 严格静态资源白名单：仅允许显式公开的目录与根文件，拒绝路径穿越、点文件、尾随斜杠及服务端源码/配置。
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
      sendNotFound(req, res);
      return;
    }
  } catch {
    sendNotFound(req, res);
    return;
  }

  const etag = buildWeakEtag(stat.size, stat.mtimeMs);
  const lastModified = stat.mtime.toUTCString();
  const isHtml = path.extname(realFile).toLowerCase() === '.html';

  res.setHeader('Cache-Control', cacheControl);
  res.setHeader('ETag', etag);
  res.setHeader('Last-Modified', lastModified);
  if (isHtml) {
    res.setHeader('Content-Security-Policy', HTML_CSP);
  }

  if (!cacheControl.includes('no-store') && isNotModified(req, etag, stat.mtimeMs)) {
    res.statusCode = 304;
    res.end();
    return;
  }

  res.setHeader('Content-Type', getContentType(realFile));
  res.setHeader('Content-Length', String(stat.size));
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
      sendNotFound(req, res);
    } else if (!res.destroyed) {
      res.destroy();
    }
  });
  stream.pipe(res);
}

async function tryServeAllowlistedStatic(req, res, rawPathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return false;

  let decodedPath;
  try {
    decodedPath = decodeURIComponent(rawPathname);
  } catch {
    sendNotFound(req, res);
    return true;
  }

  if (!decodedPath || decodedPath.includes('\0') || decodedPath.includes('\\')) {
    sendNotFound(req, res);
    return true;
  }

  // 拒绝尾随斜杠文件路径（如 /js/config.js/）与重复斜杠
  if (decodedPath.endsWith('/') || decodedPath.includes('//')) {
    sendNotFound(req, res);
    return true;
  }

  const segments = decodedPath.split('/').filter(Boolean);
  if (segments.length === 0) return false;

  // 拒绝任何点文件或相对路径段（. / .. / .git / .env 等）
  if (segments.some(seg => seg.startsWith('.'))) {
    sendNotFound(req, res);
    return true;
  }

  // 显式允许的根目录文件
  if (segments.length === 1 && decodedPath === `/${segments[0]}` && ALLOWED_ROOT_FILES.has(segments[0])) {
    const stealthProtected = config.stealthMode && STEALTH_ROOT_FILES.has(segments[0]);
    if (stealthProtected && !(await hasValidSession(req))) {
      sendNotFound(req, res, { 'Cache-Control': 'no-store' });
      return true;
    }

    const candidate = path.resolve(__dirname, segments[0]);
    if (path.dirname(candidate) !== __dirname) {
      sendNotFound(req, res);
      return true;
    }
    let realFile;
    try {
      const stat = fs.statSync(candidate);
      if (!stat.isFile()) {
        sendNotFound(req, res);
        return true;
      }
      realFile = fs.realpathSync(candidate);
    } catch {
      sendNotFound(req, res);
      return true;
    }
    if (path.dirname(realFile) !== ROOT_REALPATH || !ALLOWED_ROOT_FILES.has(path.basename(realFile))) {
      sendNotFound(req, res);
      return true;
    }
    serveStaticFile(req, res, realFile, stealthProtected ? 'private, no-store' : 'no-cache');
    return true;
  }

  // 显式允许的静态子目录
  const topDir = segments[0];
  if (segments.length >= 2 && ALLOWED_STATIC_DIRS.has(topDir)) {
    const stealthProtected = config.stealthMode && topDir === 'download';
    if (stealthProtected && !(await hasValidSession(req))) {
      sendNotFound(req, res, { 'Cache-Control': 'no-store' });
      return true;
    }

    const realBase = STATIC_DIR_REALPATHS.get(topDir);
    if (!realBase) {
      sendNotFound(req, res);
      return true;
    }
    const subPath = segments.slice(1).join('/');
    const candidate = path.resolve(realBase, subPath);
    if (!candidate.startsWith(realBase + path.sep)) {
      sendNotFound(req, res);
      return true;
    }
    let realFile;
    try {
      const stat = fs.statSync(candidate);
      if (!stat.isFile()) {
        sendNotFound(req, res);
        return true;
      }
      realFile = fs.realpathSync(candidate);
    } catch {
      sendNotFound(req, res);
      return true;
    }
    if (!realFile.startsWith(realBase + path.sep)) {
      sendNotFound(req, res);
      return true;
    }
    const safeRelPath = path.relative(realBase, realFile).split(path.sep).join('/');
    if (!safeRelPath || safeRelPath.startsWith('..') || safeRelPath.split('/').some(seg => seg.startsWith('.'))) {
      sendNotFound(req, res);
      return true;
    }

    const cacheControl = stealthProtected
      ? 'private, no-store'
      : (LONG_CACHE_DIRS.has(topDir) ? `public, max-age=${CACHE_MAX_AGE_SECONDS}` : 'no-cache');
    serveStaticFile(req, res, realFile, cacheControl);
    return true;
  }

  return false;
}

async function handleProxyRoute(req, res, rawPathname, searchParams) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    sendText(req, res, 405, errorText('不支持的请求方法', 'Method Not Allowed'), { Allow: 'GET, HEAD' });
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
        error: errorText('代理访问未授权：请先登录', 'Unauthorized')
      }, { 'Cache-Control': 'no-store' });
      return;
    }

    // 单 IP 代理频率限制
    const clientIp = getClientIp(req);
    const rateState = proxyRateLimiter.consume(clientIp);
    if (rateState.blocked) {
      sendJson(req, res, 429, {
        success: false,
        error: errorText('代理请求过于频繁，请稍后再试', 'Too Many Requests')
      }, {
        'Cache-Control': 'no-store',
        'Retry-After': String(rateState.retryAfter)
      });
      return;
    }

    const encodedUrl = rawPathname.slice('/proxy/'.length);
    if (!encodedUrl || encodedUrl.includes('/')) {
      sendNotFound(req, res);
      return;
    }

    let targetUrl;
    try {
      targetUrl = decodeURIComponent(encodedUrl);
    } catch {
      sendText(req, res, 400, errorText('无效的 URL', 'Bad Request'), { 'Cache-Control': 'no-store' });
      return;
    }

    const probe = searchParams.get('probe') === '1';
    const range = String(req.headers.range || '');
    // 测速只读开头至多 2 MiB，与 Cloudflare 版代理一致
    if (probe) {
      const rangeEnd = /^bytes=0-(\d+)$/.exec(range);
      if (!rangeEnd || Number(rangeEnd[1]) > PROBE_MAX_BYTES - 1) {
        sendText(req, res, 400, errorText('无效的测速范围', 'Bad Request'), { 'Cache-Control': 'no-store' });
        return;
      }
    }

    if (!isValidUrl(targetUrl)) {
      sendText(req, res, 400, errorText('无效的 URL', 'Bad Request'), { 'Cache-Control': 'no-store' });
      return;
    }

    const sanitizedTargetUrl = stripUrlCredentialsAndHash(targetUrl).href;
    log(`代理请求: ${sanitizeUrlForLog(sanitizedTargetUrl)}`);

    const maxRetries = config.maxRetries;
    let retries = 0;

    const executeRequest = async () => {
      try {
        const upstream = await fetchUpstreamWithRedirects(sanitizedTargetUrl, {
          method: req.method,
          headersBuilder: currentUrl => {
            const headers = {
              'User-Agent': config.userAgent,
              Referer: getTargetReferer(currentUrl.href),
              Accept: '*/*'
            };
            // 拖动 MP4 进度与测速都依赖分段请求；携带 Range 时跳过 Accept-Encoding 防止上游压缩破坏字节范围
            if (range) {
              headers.Range = range;
            } else {
              headers['Accept-Encoding'] = 'gzip, deflate, br';
            }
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
      sendText(req, res, 400, errorText('无效的 URL', 'Bad Request'), { 'Cache-Control': 'no-store' });
      return;
    }
    console.error('代理请求错误:', error?.message || 'Unknown error');
    if (!res.headersSent) {
      sendText(req, res, 502, errorText('代理请求失败', 'Bad Gateway'), { 'Cache-Control': 'no-store' });
    }
  }
}

async function handleApiV1Route(req, res, rawTarget) {
  const configuredApiKey = String(process.env.API_KEY || '').trim();
  if (config.stealthMode && configuredApiKey.length < 16) {
    sendNotFound(req, res, { 'Cache-Control': 'no-store' });
    return;
  }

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

  const method = String(req.method || '').toUpperCase();
  if (FORBIDDEN_FETCH_METHODS.has(method)) {
    sendJson(req, res, 405, {
      error: { code: 'method_not_allowed', message: errorText('API 只读，只接受 GET', 'Method Not Allowed') }
    }, {
      ...corsHeaders,
      Allow: 'GET',
      'Cache-Control': 'no-store'
    });
    return;
  }

  if (activeApiV1Requests >= config.apiV1MaxConcurrent) {
    sendJson(req, res, 503, {
      error: { code: 'busy', message: errorText('服务繁忙，请稍后重试', 'Service Unavailable') }
    }, {
      ...corsHeaders,
      'Cache-Control': 'no-store'
    });
    return;
  }

  activeApiV1Requests++;
  const controller = new AbortController();
  const onAbort = () => {
    if (!res.writableEnded) controller.abort();
  };
  req.on('aborted', onAbort);
  res.on('close', onAbort);

  try {
    let request;
    try {
      request = new Request(new URL(rawTarget, 'http://localhost'), {
        method,
        signal: controller.signal,
        headers: {
          authorization: req.headers.authorization || '',
          'x-api-key': String(req.headers['x-api-key'] || '')
        }
      });
    } catch {
      sendJson(req, res, 405, {
        error: { code: 'method_not_allowed', message: errorText('API 只读，只接受 GET', 'Method Not Allowed') }
      }, {
        ...corsHeaders,
        Allow: 'GET',
        'Cache-Control': 'no-store'
      });
      return;
    }

    const response = await handleApi(request, {
      apiKey: configuredApiKey,
      fetchText,
      signal: controller.signal,
      stealthMode: config.stealthMode
    });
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
  } finally {
    req.removeListener('aborted', onAbort);
    res.removeListener('close', onAbort);
    activeApiV1Requests--;
  }
}

async function handleRequest(req, res) {
  applySecurityHeaders(req, res);

  const rawTarget = String(req.url || '/');
  // 拒绝协议相对路径（如 //about.html），防止 new URL 将其解析为主机名
  if (!rawTarget.startsWith('/') || rawTarget.startsWith('//')) {
    sendNotFound(req, res);
    return;
  }

  const hashIndex = rawTarget.indexOf('#');
  const withoutHash = hashIndex === -1 ? rawTarget : rawTarget.slice(0, hashIndex);
  const queryIndex = withoutHash.indexOf('?');
  const rawPathname = queryIndex === -1 ? withoutHash : withoutHash.slice(0, queryIndex);
  const rawQuery = queryIndex === -1 ? '' : withoutHash.slice(queryIndex + 1);
  const searchParams = new URLSearchParams(rawQuery);

  // 页面渲染路由：启动时预渲染，绝不注入密码或 64 位哈希
  if ((req.method === 'GET' || req.method === 'HEAD') && (
    rawPathname === '/' ||
    rawPathname === '/index.html' ||
    rawPathname === '/player.html' ||
    rawPathname === '/diagnostics.html' ||
    (rawPathname.startsWith('/s=') && rawPathname.length > 3 && !rawPathname.slice(3).includes('/'))
  )) {
    const isDiagnostics = rawPathname === '/diagnostics.html';
    const isSearchShortcut = rawPathname.startsWith('/s=');
    const stealthProtected = config.stealthMode && (isDiagnostics || isSearchShortcut);
    if (stealthProtected && !(await hasValidSession(req))) {
      sendNotFound(req, res, { 'Cache-Control': 'no-store' });
      return;
    }

    let pageName;
    switch (rawPathname) {
      case '/player.html':
        pageName = 'player.html';
        break;
      case '/diagnostics.html':
        pageName = 'diagnostics.html';
        break;
      default:
        pageName = 'index.html';
        break;
    }

    const cacheControl = stealthProtected ? 'private, no-store' : 'no-cache';
    const cached = PRE_RENDERED_PAGES.get(pageName);
    if (cached) {
      res.setHeader('Cache-Control', cacheControl);
      res.setHeader('ETag', cached.etag);
      res.setHeader('Last-Modified', cached.lastModified);
      res.setHeader('Content-Security-Policy', HTML_CSP);
      if (!stealthProtected && isNotModified(req, cached.etag, cached.mtimeMs)) {
        res.statusCode = 304;
        res.end();
        return;
      }
      sendHtml(req, res, 200, cached.buffer, {
        'Cache-Control': cacheControl,
        ETag: cached.etag,
        'Last-Modified': cached.lastModified
      });
      return;
    }

    try {
      sendHtml(req, res, 200, renderPage(path.join(__dirname, pageName)), { 'Cache-Control': cacheControl });
    } catch (error) {
      console.error('页面渲染错误:', error?.message || 'Unknown error');
      sendText(req, res, 500, errorText('读取静态页面失败', 'Internal Server Error'));
    }
    return;
  }

  // 会话鉴权接口：使用 HttpOnly Cookie，绝不向页面注入密码或哈希
  if (rawPathname === '/api/auth/status') {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(req, res, 405, { ok: false, error: errorText('不支持的请求方法', 'Method Not Allowed') }, { 'Cache-Control': 'no-store', Allow: 'GET, HEAD' });
      return;
    }
    const configured = Boolean(canonicalHash);
    const authenticated = configured ? await hasValidSession(req) : false;
    sendJson(req, res, 200, { configured, authenticated }, { 'Cache-Control': 'no-store' });
    return;
  }

  if (rawPathname === '/api/auth/login') {
    if (req.method !== 'POST') {
      sendJson(req, res, 405, { ok: false, error: errorText('不支持的请求方法', 'Method Not Allowed') }, { 'Cache-Control': 'no-store', Allow: 'POST' });
      return;
    }
    if (!canonicalHash) {
      sendJson(req, res, 503, { ok: false, error: errorText('服务器未配置访问密码', 'Service Unavailable') }, { 'Cache-Control': 'no-store' });
      return;
    }

    const clientIp = getClientIp(req);
    const limitState = loginFailureLimiter.check(clientIp);
    if (limitState.blocked) {
      sendJson(req, res, 429, { ok: false, error: errorText('登录尝试过于频繁，请稍后再试', 'Too Many Requests') }, {
        'Cache-Control': 'no-store',
        'Retry-After': String(limitState.retryAfter)
      });
      return;
    }

    const activeLogins = inFlightLogins.get(clientIp) || 0;
    if (activeLogins >= MAX_CONCURRENT_LOGINS_PER_IP) {
      sendJson(req, res, 429, { ok: false, error: errorText('登录请求过于频繁，请稍后再试', 'Too Many Requests') }, {
        'Cache-Control': 'no-store',
        'Retry-After': '1'
      });
      return;
    }

    if (!isJsonContentType(req.headers['content-type'])) {
      sendJson(req, res, 415, { ok: false, error: errorText('不支持的 Content-Type，请使用 application/json', 'Unsupported Media Type') }, {
        'Cache-Control': 'no-store'
      });
      return;
    }

    inFlightLogins.set(clientIp, activeLogins + 1);
    try {
      let body;
      try {
        body = await readJsonBody(req, AUTH_BODY_LIMIT_BYTES, AUTH_BODY_TIMEOUT_MS);
      } catch (error) {
        const status = error?.httpStatus === 413 ? 413 : (error?.httpStatus === 408 ? 408 : 400);
        const message = status === 413
          ? errorText('请求体过大', 'Payload Too Large')
          : (status === 408 ? errorText('请求超时', 'Request Timeout') : errorText('无效的请求体', 'Bad Request'));
        sendJson(req, res, status, { ok: false, error: message }, {
          'Cache-Control': 'no-store',
          ...(status === 413 || status === 408 ? { Connection: 'close' } : {})
        });
        return;
      }

      // 读完请求体后再次校验限流，关闭并发登录请求的 TOCTOU 竞争窗口
      const recheckState = loginFailureLimiter.check(clientIp);
      if (recheckState.blocked) {
        sendJson(req, res, 429, { ok: false, error: errorText('登录尝试过于频繁，请稍后再试', 'Too Many Requests') }, {
          'Cache-Control': 'no-store',
          'Retry-After': String(recheckState.retryAfter)
        });
        return;
      }

      const password = typeof body.password === 'string' ? body.password : '';
      const hash = typeof body.hash === 'string' ? body.hash : '';

      const valid = await verifyPasswordInput({ password, hash }, canonicalHash);
      if (!valid) {
        loginFailureLimiter.record(clientIp);
        sendJson(req, res, 401, { ok: false, error: errorText('密码错误', 'Unauthorized') }, { 'Cache-Control': 'no-store' });
        return;
      }

      loginFailureLimiter.reset(clientIp);
      const token = await createSessionToken(canonicalHash, Date.now(), SESSION_TTL_MS, config.sessionSecret);
      sendJson(req, res, 200, { ok: true }, {
        'Cache-Control': 'no-store',
        'Set-Cookie': buildSetCookieHeader(token, { secure: shouldSetSecureCookie(req) })
      });
    } finally {
      const remaining = (inFlightLogins.get(clientIp) || 1) - 1;
      if (remaining <= 0) inFlightLogins.delete(clientIp);
      else inFlightLogins.set(clientIp, remaining);
    }
    return;
  }

  if (rawPathname === '/api/auth/logout') {
    if (req.method !== 'POST') {
      sendJson(req, res, 405, { ok: false, error: errorText('不支持的请求方法', 'Method Not Allowed') }, { 'Cache-Control': 'no-store', Allow: 'POST' });
      return;
    }
    sendJson(req, res, 200, { ok: true }, {
      'Cache-Control': 'no-store',
      'Set-Cookie': buildClearCookieHeader({ secure: shouldSetSecureCookie(req) })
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

  if (await tryServeAllowlistedStatic(req, res, rawPathname)) {
    return;
  }

  sendNotFound(req, res);
}

const server = http.createServer((req, res) => {
  handleRequest(req, res).catch(error => {
    console.error('服务器错误:', error?.message || 'Unknown error');
    if (!res.headersSent) {
      sendText(req, res, 500, errorText('服务器内部错误', 'Internal Server Error'));
    } else if (!res.destroyed) {
      res.destroy();
    }
  });
});

// 显式拒绝 HTTP CONNECT，避免异常断开或误暴露隧道语义
server.on('connect', (_req, socket) => {
  socket.on('error', () => {});
  socket.end('HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD, POST, OPTIONS\r\nConnection: close\r\n\r\n');
});

server.requestTimeout = 30_000;
server.headersTimeout = 10_000;
server.keepAliveTimeout = 5_000;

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
    if (!config.sessionSecret) {
      console.warn('警告: 已启用密码保护但未设置 SESSION_SECRET，建议配置至少 32 位随机 SESSION_SECRET 以增强会话签名安全性');
    }
  } else {
    console.log('警告: 未设置 PASSWORD 或 PASSWORD_HASH 环境变量，用户将被要求设置密码');
  }
  if (config.debug) {
    console.log('调试模式已启用');
    console.log('配置:', {
      ...config,
      password: config.password ? '******' : '',
      passwordHash: config.passwordHash ? '******' : '',
      sessionSecret: config.sessionSecret ? '******' : ''
    });
  }
});
