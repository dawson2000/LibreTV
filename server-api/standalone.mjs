// 只有点播 API 的独立服务：不含网页，不依赖 npm 包，适合放在境内服务器上。
// 境内外能连上的资源站不同，而且会变：启动后异步探测一遍，之后每半小时更新。
// 环境变量：API_KEY 必填；HOST 默认 127.0.0.1；PORT 默认 8787。
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { handleApi } from './api.mjs';
import { probeSourceTiers, useSources } from './catalog.mjs';
import { fetchText } from './node-fetch.mjs';
import { SITES } from './shared.mjs';

const adFilter = readFileSync(new URL('../js/hls-ad-filter.js', import.meta.url), 'utf8');
const MAX_CONCURRENT_REQUESTS = 64;
const FORBIDDEN_FETCH_METHODS = new Set(['CONNECT', 'TRACE', 'TRACK']);

function buildCorsHeaders(rawCorsOrigin) {
  const origin = String(rawCorsOrigin ?? '').trim() || '*';
  const headers = {
    'access-control-allow-origin': origin,
    'access-control-allow-methods': 'GET, OPTIONS',
    'access-control-allow-headers': 'Content-Type, Authorization, X-API-Key'
  };
  if (origin !== '*') {
    headers.vary = 'Origin';
  }
  return headers;
}

export function createServer({
  apiKey,
  fetcher = fetchText,
  maxConcurrent = MAX_CONCURRENT_REQUESTS,
  corsOrigin = process.env.CORS_ORIGIN ?? ''
}) {
  const corsHeaders = buildCorsHeaders(corsOrigin);
  let active = 0;
  const server = http.createServer(async (req, res) => {
    if (typeof req.url !== 'string' || !req.url.startsWith('/') || req.url.startsWith('//')) {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
      res.end('Bad Request');
      return;
    }
    let reqUrl;
    try {
      reqUrl = new URL(req.url, 'http://localhost');
    } catch {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
      res.end('Bad Request');
      return;
    }
    const { pathname } = reqUrl;
    const isApiV1 = pathname === '/api/v1' || pathname.startsWith('/api/v1/');
    const method = String(req.method || '').toUpperCase();

    if (isApiV1 && method === 'OPTIONS') {
      res.writeHead(204, {
        ...corsHeaders,
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff'
      });
      res.end();
      return;
    }

    if (active >= maxConcurrent) {
      res.writeHead(503, {
        ...(isApiV1 ? corsHeaders : {}),
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff'
      });
      res.end(JSON.stringify({ error: { code: 'busy', message: '服务繁忙，请稍后重试' } }));
      return;
    }
    active++;
    const controller = new AbortController();
    const onAborted = () => controller.abort();
    const onClose = () => {
      if (!res.writableEnded) controller.abort();
    };
    req.once('aborted', onAborted);
    res.once('close', onClose);
    try {
      let response;
      if (isApiV1) {
        if (FORBIDDEN_FETCH_METHODS.has(method)) {
          response = Response.json(
            { error: { code: 'method_not_allowed', message: 'API 只读，只接受 GET' } },
            {
              status: 405,
              headers: {
                ...corsHeaders,
                allow: 'GET',
                'cache-control': 'no-store',
                'x-content-type-options': 'nosniff'
              }
            }
          );
        } else {
          response = await handleApi(new Request(reqUrl, {
            method,
            headers: { authorization: req.headers.authorization || '', 'x-api-key': String(req.headers['x-api-key'] || '') },
            signal: controller.signal
          }), { apiKey, fetchText: fetcher, signal: controller.signal });
        }
      } else if (pathname === '/js/hls-ad-filter.js' && (method === 'GET' || method === 'HEAD')) {
        response = new Response(method === 'HEAD' ? null : adFilter, {
          headers: {
            'content-type': 'text/javascript; charset=utf-8',
            'cache-control': 'no-cache',
            'x-content-type-options': 'nosniff'
          }
        });
      } else {
        response = new Response(null, { status: 404, headers: { 'x-content-type-options': 'nosniff' } });
      }
      if (res.writableEnded || res.destroyed) return;
      const outHeaders = Object.fromEntries(response.headers);
      if (isApiV1) {
        Object.assign(outHeaders, corsHeaders);
      }
      res.writeHead(response.status, outHeaders);
      if (method === 'HEAD') res.end();
      else res.end(Buffer.from(await response.arrayBuffer()));
    } catch (error) {
      if (!controller.signal.aborted) {
        console.error('请求处理失败:', error?.message || error);
      }
      if (!res.headersSent && !res.destroyed) res.writeHead(500, { 'x-content-type-options': 'nosniff' });
      if (!res.writableEnded && !res.destroyed) res.end();
    } finally {
      req.removeListener('aborted', onAborted);
      res.removeListener('close', onClose);
      active--;
    }
  });
  const methodNotAllowedBody = JSON.stringify({ error: { code: 'method_not_allowed', message: 'API 只读，只接受 GET' } });
  server.on('connect', (_req, socket) => {
    socket.on('error', () => {});
    socket.end(
      'HTTP/1.1 405 Method Not Allowed\r\n' +
      'Allow: GET\r\n' +
      'Cache-Control: no-store\r\n' +
      'X-Content-Type-Options: nosniff\r\n' +
      'Content-Type: application/json; charset=utf-8\r\n' +
      `Content-Length: ${Buffer.byteLength(methodNotAllowedBody)}\r\n` +
      'Connection: close\r\n\r\n' +
      methodNotAllowedBody
    );
  });
  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;
  return server;
}

export async function refreshSources(fetcher = fetchText, signal) {
  const tiers = await probeSourceTiers(fetcher, signal);
  const found = [...tiers.first, ...tiers.then];
  // 一个都连不上多半是服务器自己断网，保留原来的名单
  if (tiers.first.length) useSources(tiers.first, tiers.then);
  return found;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { API_KEY = '', HOST = '127.0.0.1', PORT = '8787' } = process.env;
  if (API_KEY.trim().length < 16) {
    console.error('请设置 API_KEY（至少 16 位）');
    process.exit(1);
  }
  const port = Number(PORT);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    console.error('PORT 必须为 1 到 65535 之间的整数（0 为系统分配临时端口）');
    process.exit(1);
  }
  let last = null;
  let refreshTimer = null;
  let activeProbe = null;
  let closing = false;
  const scheduleRefresh = delayMs => {
    if (closing) return;
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(refresh, delayMs);
    refreshTimer.unref?.();
  };
  const refresh = async () => {
    if (closing) return;
    let delayMs = 60 * 1000;
    const probeController = new AbortController();
    activeProbe = probeController;
    try {
      const tiers = await probeSourceTiers(fetchText, probeController.signal);
      if (closing || probeController.signal.aborted) return;
      const found = [...tiers.first, ...tiers.then];
      if (tiers.first.length) useSources(tiers.first, tiers.then);
      const text = found.length
        ? `能用的资源站（主 ${tiers.first.length} / 备用 ${tiers.then.length}）：${found.map(code => SITES[code].name).join('、')}`
        : '所有资源站都连不上，检查服务器网络';
      const key = `${[...tiers.first].sort().join()}|${[...tiers.then].sort().join()}`;
      if (key !== last) console.log(text);
      last = key;
      if (found.length) delayMs = 30 * 60 * 1000;
    } catch (error) {
      if (!closing && !probeController.signal.aborted) {
        console.error('探测资源站失败:', error?.message || error);
      }
    } finally {
      if (activeProbe === probeController) activeProbe = null;
      scheduleRefresh(delayMs);
    }
  };
  const server = createServer({ apiKey: API_KEY, corsOrigin: process.env.CORS_ORIGIN ?? '' }).listen(port, HOST, () => {
    const addr = server.address();
    const boundPort = addr && typeof addr === 'object' ? addr.port : port;
    console.log(`点播 API 运行在 http://${HOST}:${boundPort}/api/v1`);
  });
  void refresh();
  const shutdown = () => {
    if (closing) return;
    closing = true;
    clearTimeout(refreshTimer);
    activeProbe?.abort();
    server.closeIdleConnections?.();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref?.();
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
}
