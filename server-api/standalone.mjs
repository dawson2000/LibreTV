// 只有点播 API 的独立服务：不含网页，不依赖 npm 包，适合放在境内服务器上。
// 境内连不上多数资源站的搜索接口，却能访问它们的视频 CDN，所以：
//   搜索、详情 → 经 RELAY_URL（部署在海外的 LibreTV）查询；播放列表、去广告 → 本机直接取。
// 环境变量：API_KEY 必填；RELAY_URL、RELAY_KEY 可选，不填就直连资源站；HOST 默认 127.0.0.1；PORT 默认 8787。
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { handleApi } from './api.mjs';
import { parseSourceUrl } from './catalog.mjs';
import { fetchText } from './node-fetch.mjs';

const adFilter = readFileSync(new URL('../js/hls-ad-filter.js', import.meta.url), 'utf8');

export function createFetch({ relayUrl = '', relayKey = '', direct = fetchText }) {
  if (!relayUrl) return direct;
  const base = new URL(relayUrl).origin;
  let warned = 0;
  return async (url, options) => {
    const query = parseSourceUrl(url);
    if (!query) return direct(url, options);
    try {
      return await direct(`${base}/api/v1/source?${new URLSearchParams(query)}`, {
        ...options, timeout: options.timeout + 2000, headers: { Authorization: `Bearer ${relayKey}` }, allowPrivate: true
      });
    } catch (error) {
      if (Date.now() - warned > 60000) {
        warned = Date.now();
        console.warn(`经中转查询失败：${error.message}${error.status === 401 ? '（RELAY_KEY 与中转站的 API_KEY 不一致）' : error.status === 503 ? '（中转站没有设置 API_KEY）' : ''}`);
      }
      throw error;
    }
  };
}

export function createServer({ apiKey, relayUrl, relayKey, direct }) {
  const fetcher = createFetch({ relayUrl, relayKey, direct });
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

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { API_KEY = '', RELAY_URL = '', RELAY_KEY = '', HOST = '127.0.0.1', PORT = '8787' } = process.env;
  if (API_KEY.trim().length < 16) {
    console.error('请设置 API_KEY（至少 16 位）');
    process.exit(1);
  }
  createServer({ apiKey: API_KEY, relayUrl: RELAY_URL, relayKey: RELAY_KEY }).listen(Number(PORT), HOST, () =>
    console.log(`点播 API 运行在 http://${HOST}:${PORT}/api/v1${RELAY_URL ? `，经 ${new URL(RELAY_URL).origin} 查询资源站` : ''}`));
}
