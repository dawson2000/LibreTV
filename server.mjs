import path from 'path';
import express from 'express';
import axios from 'axios';
import cors from 'cors';
import { fileURLToPath } from 'url';
import fs from 'fs';
import dns from 'dns';
import { Transform } from 'stream';
import dotenv from 'dotenv';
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

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_REALPATH = fs.realpathSync(__dirname);

function parseNonNegativeInt(raw, fallback) {
  const value = Number.parseInt(String(raw ?? ''), 10);
  return Number.isInteger(value) && value >= 0 ? value : fallback;
}

function parsePositiveInt(raw, fallback) {
  const value = Number.parseInt(String(raw ?? ''), 10);
  return Number.isInteger(value) && value > 0 ? value : fallback;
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
  userAgent: process.env.USER_AGENT || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
  debug: process.env.DEBUG === 'true'
};

const canonicalHash = await resolvePasswordHash({
  password: config.password,
  passwordHash: config.passwordHash
});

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

function getClientIp(req) {
  const raw = String(req.ip || req.socket?.remoteAddress || 'unknown').trim();
  return raw.startsWith('::ffff:') ? raw.slice(7) : raw;
}

function isSecureRequest(req) {
  if (req.secure) return true;
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return proto === 'https';
}

async function hasValidSession(req) {
  if (!canonicalHash) return false;
  const cookies = parseCookies(req.headers.cookie || '');
  const token = cookies[SESSION_COOKIE_NAME];
  if (!token) return false;
  return verifySessionToken(token, canonicalHash);
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  next();
});

function renderPage(filePath) {
  const content = fs.readFileSync(filePath, 'utf8');
  return renderEnvInjection(content, { passwordConfigured: Boolean(canonicalHash) });
}

// 页面每次都向服务器确认，发版后不会拿到旧页面配新脚本
function sendPage(res, content) {
  res.setHeader('Cache-Control', 'no-cache');
  res.send(content);
}

app.get(['/', '/index.html', '/player.html', '/diagnostics.html'], (req, res) => {
  try {
    let filePath;
    switch (req.path) {
      case '/player.html':
        filePath = path.join(__dirname, 'player.html');
        break;
      case '/diagnostics.html':
        filePath = path.join(__dirname, 'diagnostics.html');
        break;
      default: // '/' 和 '/index.html'
        filePath = path.join(__dirname, 'index.html');
        break;
    }

    const content = renderPage(filePath);
    sendPage(res, content);
  } catch (error) {
    console.error('页面渲染错误:', error.message);
    res.status(500).send('读取静态页面失败');
  }
});

app.get('/s=:keyword', (req, res) => {
  try {
    const filePath = path.join(__dirname, 'index.html');
    const content = renderPage(filePath);
    sendPage(res, content);
  } catch (error) {
    console.error('搜索页面渲染错误:', error.message);
    res.status(500).send('读取静态页面失败');
  }
});

// 会话鉴权接口：使用 HttpOnly Cookie，绝不向页面注入密码或哈希
const authJsonParser = express.json({ limit: '4kb' });

app.get('/api/auth/status', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const configured = Boolean(canonicalHash);
  const authenticated = configured ? await hasValidSession(req) : false;
  res.status(200).json({ configured, authenticated });
});

app.post('/api/auth/login', authJsonParser, async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (!canonicalHash) {
    return res.status(503).json({ ok: false, error: '服务器未配置访问密码' });
  }

  const clientIp = getClientIp(req);
  const limitState = loginFailureLimiter.check(clientIp);
  if (limitState.blocked) {
    res.setHeader('Retry-After', String(limitState.retryAfter));
    return res.status(429).json({ ok: false, error: '登录尝试过于频繁，请稍后再试' });
  }

  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const password = typeof body.password === 'string' ? body.password : '';
  const hash = typeof body.hash === 'string' ? body.hash : '';

  const valid = await verifyPasswordInput({ password, hash }, canonicalHash);
  if (!valid) {
    loginFailureLimiter.record(clientIp);
    return res.status(401).json({ ok: false, error: '密码错误' });
  }

  loginFailureLimiter.reset(clientIp);
  const token = await createSessionToken(canonicalHash);
  res.setHeader('Set-Cookie', buildSetCookieHeader(token, { secure: isSecureRequest(req) }));
  return res.status(200).json({ ok: true });
});

app.post('/api/auth/logout', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Set-Cookie', buildClearCookieHeader({ secure: isSecureRequest(req) }));
  res.status(200).json({ ok: true });
});

const usesEnvProxy = Boolean(process.env.HTTPS_PROXY || process.env.https_proxy || process.env.HTTP_PROXY || process.env.http_proxy);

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

function shouldRetryProxyError(error, signal) {
  if (signal?.aborted) return false;
  if (axios.isCancel(error) || error?.code === 'ERR_CANCELED') return false;
  if (isSsrfError(error)) return false;
  if (error?.response) {
    const status = Number(error.response.status);
    return status >= 500 && status < 600;
  }
  return true;
}

function streamUpstreamResponse(upstreamResponse, { res, controller, probe, isDisconnected, registerCleanup }) {
  const upstreamStream = upstreamResponse.data;
  if (typeof registerCleanup === 'function') {
    registerCleanup(() => {
      if (upstreamStream && !upstreamStream.destroyed) upstreamStream.destroy();
    });
  }

  if (isDisconnected() || controller.signal.aborted) {
    upstreamStream?.destroy?.();
    return;
  }

  const declaredLength = Number(upstreamResponse.headers?.['content-length']);
  if (Number.isFinite(declaredLength) && declaredLength > config.proxyMaxBytes) {
    controller.abort();
    upstreamStream?.destroy?.();
    if (!res.headersSent) {
      res.status(413).set('Cache-Control', 'no-store').send('响应内容超过大小限制');
    } else {
      res.destroy();
    }
    return;
  }

  const headers = proxyResponseHeaders(upstreamResponse.headers);
  if (probe) headers['cache-control'] = 'no-store';
  res.status(upstreamResponse.status || 500);
  res.set(headers);

  if (!upstreamStream || typeof upstreamStream.pipe !== 'function') {
    res.end();
    return;
  }

  let streamedBytes = 0;
  let exceeded = false;

  const limiter = new Transform({
    transform(chunk, _encoding, callback) {
      streamedBytes += chunk.length;
      if (streamedBytes > config.proxyMaxBytes) {
        exceeded = true;
        controller.abort();
        upstreamStream.destroy();
        callback(new Error('PROXY_MAX_BYTES_EXCEEDED'));
        return;
      }
      callback(null, chunk);
    }
  });

  if (typeof registerCleanup === 'function') {
    registerCleanup(() => {
      limiter.unpipe(res);
      if (!limiter.destroyed) limiter.destroy();
    });
  }

  let handledError = false;
  const handleStreamError = () => {
    if (handledError) return;
    handledError = true;
    controller.abort();
    limiter.unpipe(res);
    if (!upstreamStream.destroyed) upstreamStream.destroy();
    if (!limiter.destroyed) limiter.destroy();
    if (exceeded) {
      if (!res.headersSent) {
        res.status(413).set('Cache-Control', 'no-store').send('响应内容超过大小限制');
      } else if (!res.destroyed) {
        res.destroy();
      }
      return;
    }
    if (!isDisconnected()) {
      if (!res.headersSent) {
        res.status(502).send('上游响应流中断');
      } else if (!res.destroyed) {
        res.destroy();
      }
    }
  };

  upstreamStream.on('error', handleStreamError);
  limiter.on('error', handleStreamError);
  res.on('error', () => {
    handledError = true;
    controller.abort();
    limiter.unpipe(res);
    if (!upstreamStream.destroyed) upstreamStream.destroy();
    if (!limiter.destroyed) limiter.destroy();
  });

  upstreamStream.pipe(limiter).pipe(res);
}

app.get('/proxy/:encodedUrl', async (req, res) => {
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
    if (!res.writableEnded) {
      abortUpstream();
    }
  };

  req.on('aborted', abortUpstream);
  res.on('close', onResClose);

  try {
    // 严格校验 HttpOnly 会话 Cookie（移除 ?auth= 查询参数鉴权）
    if (!(await hasValidSession(req))) {
      return res.status(401).set('Cache-Control', 'no-store').json({
        success: false,
        error: '代理访问未授权：请先登录'
      });
    }

    // 单 IP 代理频率限制
    const clientIp = getClientIp(req);
    const rateState = proxyRateLimiter.consume(clientIp);
    if (rateState.blocked) {
      res.setHeader('Retry-After', String(rateState.retryAfter));
      return res.status(429).set('Cache-Control', 'no-store').json({
        success: false,
        error: '代理请求过于频繁，请稍后再试'
      });
    }

    // Express 已经解码过路径参数，这里不能再解码一次，否则地址里的 %2B、%26 等会被改坏
    const targetUrl = req.params.encodedUrl;
    const probe = req.query.probe === '1';
    const range = String(req.headers.range || '');
    // 测速只读开头至多 2 MiB，与 Cloudflare 版代理一致
    if (probe) {
      const rangeEnd = /^bytes=0-(\d+)$/.exec(range);
      if (!rangeEnd || Number(rangeEnd[1]) > 2097151) {
        return res.status(400).set('Cache-Control', 'no-store').send('无效的测速范围');
      }
    }

    // 安全验证
    if (!isValidUrl(targetUrl)) {
      return res.status(400).send('无效的 URL');
    }

    log(`代理请求: ${targetUrl}`);

    const maxRetries = config.maxRetries;
    let retries = 0;

    const makeRequest = async () => {
      try {
        return await axios({
          method: 'get',
          url: targetUrl,
          responseType: 'stream',
          timeout: config.timeout,
          signal: controller.signal,
          // 通过 HTTP(S)_PROXY 出站时目标由代理解析，这里只能检查地址本身
          ...(usesEnvProxy ? {} : { lookup: safeLookup }),
          maxRedirects: 5,
          beforeRedirect: options => {
            if (options?.href && !isValidUrl(options.href)) {
              throw createSsrfError('跳转到了不允许的地址');
            }
          },
          headers: {
            'User-Agent': config.userAgent,
            'Referer': getTargetReferer(targetUrl),
            'Accept': '*/*',
            // 拖动 MP4 进度与测速都依赖分段请求
            ...(range ? { Range: range } : {})
          }
        });
      } catch (error) {
        if (retries < maxRetries && shouldRetryProxyError(error, controller.signal)) {
          error.response?.data?.destroy?.();
          retries++;
          log(`重试请求 (${retries}/${maxRetries}): ${targetUrl}`);
          return makeRequest();
        }
        throw error;
      }
    };

    const response = await makeRequest();
    streamUpstreamResponse(response, {
      res,
      controller,
      probe,
      isDisconnected: () => clientDisconnected,
      registerCleanup
    });
  } catch (error) {
    if (clientDisconnected || controller.signal.aborted || axios.isCancel(error)) {
      error?.response?.data?.destroy?.();
      return;
    }
    if (isSsrfError(error)) {
      return res.status(400).send('无效的 URL');
    }
    console.error('代理请求错误:', error.message);
    if (error.response) {
      streamUpstreamResponse(error.response, {
        res,
        controller,
        probe: false,
        isDisconnected: () => clientDisconnected,
        registerCleanup
      });
    } else if (!res.headersSent) {
      res.status(500).send(`请求失败: ${error.message}`);
    }
  }
});

// 点播 API 取资源站数据用：同样拒绝内网地址，跳转后的地址也要检查
async function fetchText(url, { timeout, accept, referer }) {
  if (!isValidUrl(url)) throw new Error('无效的 URL');
  const response = await axios({
    method: 'get',
    url,
    responseType: 'text',
    transformResponse: data => data,
    timeout,
    signal: AbortSignal.timeout(timeout),
    maxContentLength: 12 * 1024 * 1024,
    ...(usesEnvProxy ? {} : { lookup: safeLookup }),
    maxRedirects: 5,
    beforeRedirect: options => {
      if (options?.href && !isValidUrl(options.href)) {
        throw createSsrfError('跳转到了不允许的地址');
      }
    },
    headers: { 'User-Agent': config.userAgent, Accept: accept, Referer: referer || getTargetReferer(url) }
  });
  return { body: response.data, url: response.request?.res?.responseUrl || url };
}

const apiV1Cors = cors({
  origin: config.corsOrigin || '*',
  methods: ['GET', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-API-Key']
});

app.use('/api/v1', apiV1Cors, async (req, res) => {
  const request = new Request(new URL(req.originalUrl, 'http://localhost'), {
    method: req.method,
    headers: { authorization: req.headers.authorization || '', 'x-api-key': String(req.headers['x-api-key'] || '') }
  });
  const response = await handleApi(request, { apiKey: process.env.API_KEY, fetchText });
  res.status(response.status).set(Object.fromEntries(response.headers)).send(await response.text());
});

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

const STATIC_DIR_REALPATHS = new Map();
for (const dir of ALLOWED_STATIC_DIRS) {
  const fullDir = path.join(__dirname, dir);
  if (fs.existsSync(fullDir)) {
    STATIC_DIR_REALPATHS.set(dir, fs.realpathSync(fullDir));
  }
}

app.use((req, res, next) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return next();
  }

  let decodedPath;
  try {
    decodedPath = decodeURIComponent(req.path);
  } catch {
    return res.status(404).send('页面未找到');
  }

  if (!decodedPath || decodedPath.includes('\0') || decodedPath.includes('\\')) {
    return res.status(404).send('页面未找到');
  }

  const rawSegments = decodedPath.split('/');
  const segments = rawSegments.filter(Boolean);
  if (segments.length === 0) {
    return next();
  }

  // 拒绝任何点文件或相对路径段（. / .. / .git / .env 等）
  if (segments.some(seg => seg.startsWith('.'))) {
    return res.status(404).send('页面未找到');
  }

  // 显式允许的根目录文件
  if (segments.length === 1 && decodedPath === `/${segments[0]}` && ALLOWED_ROOT_FILES.has(segments[0])) {
    const candidate = path.resolve(__dirname, segments[0]);
    if (path.dirname(candidate) !== __dirname) {
      return res.status(404).send('页面未找到');
    }
    let realFile;
    try {
      const stat = fs.statSync(candidate);
      if (!stat.isFile()) return res.status(404).send('页面未找到');
      realFile = fs.realpathSync(candidate);
    } catch {
      return res.status(404).send('页面未找到');
    }
    if (path.dirname(realFile) !== ROOT_REALPATH) {
      return res.status(404).send('页面未找到');
    }
    const safeFileName = path.basename(realFile);
    if (!ALLOWED_ROOT_FILES.has(safeFileName)) {
      return res.status(404).send('页面未找到');
    }
    return res.sendFile(safeFileName, {
      root: ROOT_REALPATH,
      dotfiles: 'deny',
      cacheControl: false,
      headers: { 'Cache-Control': 'no-cache' }
    }, err => {
      if (err && !res.headersSent) {
        res.status(404).send('页面未找到');
      }
    });
  }

  // 显式允许的静态子目录
  const topDir = segments[0];
  if (segments.length >= 2 && ALLOWED_STATIC_DIRS.has(topDir)) {
    const realBase = STATIC_DIR_REALPATHS.get(topDir);
    if (!realBase) {
      return res.status(404).send('页面未找到');
    }
    const subPath = segments.slice(1).join('/');
    const candidate = path.resolve(realBase, subPath);
    if (!candidate.startsWith(realBase + path.sep)) {
      return res.status(404).send('页面未找到');
    }
    let realFile;
    try {
      const stat = fs.statSync(candidate);
      if (!stat.isFile()) return res.status(404).send('页面未找到');
      realFile = fs.realpathSync(candidate);
    } catch {
      return res.status(404).send('页面未找到');
    }
    if (!realFile.startsWith(realBase + path.sep)) {
      return res.status(404).send('页面未找到');
    }
    const safeRelPath = path.relative(realBase, realFile).split(path.sep).join('/');
    if (!safeRelPath || safeRelPath.startsWith('..') || safeRelPath.split('/').some(seg => seg.startsWith('.'))) {
      return res.status(404).send('页面未找到');
    }

    const sendOptions = LONG_CACHE_DIRS.has(topDir)
      ? { root: realBase, dotfiles: 'deny', maxAge: config.cacheMaxAge }
      : { root: realBase, dotfiles: 'deny', cacheControl: false, headers: { 'Cache-Control': 'no-cache' } };

    return res.sendFile(safeRelPath, sendOptions, err => {
      if (err && !res.headersSent) {
        res.status(404).send('页面未找到');
      }
    });
  }

  return next();
});

app.use((err, req, res, next) => {
  if (err?.type === 'entity.too.large' || err?.status === 413) {
    return res.status(413).set('Cache-Control', 'no-store').json({ ok: false, error: '请求体过大' });
  }
  if (err?.type === 'entity.parse.failed' || err?.status === 400) {
    return res.status(400).set('Cache-Control', 'no-store').json({ ok: false, error: '无效的请求体' });
  }
  console.error('服务器错误:', err?.message || 'Unknown error');
  if (!res.headersSent) {
    res.status(500).send('服务器内部错误');
  }
});

app.use((req, res) => {
  res.status(404).send('页面未找到');
});

// 启动服务器
app.listen(config.port, config.host, () => {
  console.log(`服务器运行在 http://${config.host}:${config.port}`);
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
