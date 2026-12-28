// 只有点播 API 的独立服务：不含网页，不依赖 npm 包，适合放在境内服务器上。
// 境内外能连上的资源站不同，而且会变：启动时探测一遍，之后每半小时更新。
// 环境变量：API_KEY 必填；HOST 默认 127.0.0.1；PORT 默认 8787。
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { handleApi } from './api.mjs';
import { probeSources, useSources } from './catalog.mjs';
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
  const found = await probeSources(fetcher);
  // 一个都连不上多半是服务器自己断网，保留原来的名单
  if (found.length) useSources(found);
  return found;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { API_KEY = '', HOST = '127.0.0.1', PORT = '8787' } = process.env;
  if (API_KEY.trim().length < 16) {
    console.error('请设置 API_KEY（至少 16 位）');
    process.exit(1);
  }
  let last = null;
  const refresh = async () => {
    const found = await refreshSources();
    const text = found.length ? `能用的资源站（${found.length} 个）：${found.map(code => SITES[code].name).join('、')}` : '所有资源站都连不上，检查服务器网络';
    const key = [...found].sort().join();
    if (key !== last) console.log(text);
    last = key;
    setTimeout(refresh, found.length ? 30 * 60 * 1000 : 60 * 1000);
  };
  await refresh();
  createServer({ apiKey: API_KEY }).listen(Number(PORT), HOST, () => console.log(`点播 API 运行在 http://${HOST}:${PORT}/api/v1`));
}
