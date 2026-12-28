// 只有点播 API 的独立服务：不含网页，不依赖 npm 包，适合放在境内服务器上。
// 境内外能连上的资源站不同，而且会变：启动时探测一遍，之后每半小时更新。
// 环境变量：API_KEY 必填；HOST 默认 127.0.0.1；PORT 默认 8787。
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { handleApi } from './api.mjs';
import { probeSourceTiers, useSources } from './catalog.mjs';
import { fetchText } from './node-fetch.mjs';
import { SITES } from './shared.mjs';

const adFilter = readFileSync(new URL('../js/hls-ad-filter.js', import.meta.url), 'utf8');

export function createServer({ apiKey, fetcher = fetchText }) {
  return http.createServer(async (req, res) => {
    try {
      const { pathname } = new URL(req.url, 'http://localhost');
      let response;
      if (pathname === '/api/v1' || pathname.startsWith('/api/v1/')) {
        response = await handleApi(new Request(new URL(req.url, 'http://localhost'), {
          method: req.method,
          headers: { authorization: req.headers.authorization || '', 'x-api-key': String(req.headers['x-api-key'] || '') }
        }), { apiKey, fetchText: fetcher });
      } else if (pathname === '/js/hls-ad-filter.js' && req.method === 'GET') {
        response = new Response(adFilter, { headers: { 'content-type': 'text/javascript; charset=utf-8' } });
      } else response = new Response(null, { status: 404 });
      res.writeHead(response.status, Object.fromEntries(response.headers));
      res.end(Buffer.from(await response.arrayBuffer()));
    } catch (error) {
      console.error('请求处理失败:', error.message);
      if (!res.headersSent) res.writeHead(400);
      res.end();
    }
  });
}

export async function refreshSources(fetcher = fetchText) {
  const tiers = await probeSourceTiers(fetcher);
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
  let last = null;
  let refreshTimer = null;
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
    try {
      const tiers = await probeSourceTiers(fetchText);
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
      console.error('探测资源站失败:', error?.message || error);
    } finally {
      scheduleRefresh(delayMs);
    }
  };
  await refresh();
  const server = createServer({ apiKey: API_KEY }).listen(Number(PORT), HOST, () => console.log(`点播 API 运行在 http://${HOST}:${PORT}/api/v1`));
  const shutdown = () => {
    if (closing) return;
    closing = true;
    clearTimeout(refreshTimer);
    server.closeIdleConnections?.();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref?.();
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
}
