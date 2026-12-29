// 零依赖跨运行时代理响应头净化模块：不使用 node:* 内置模块，兼容 Node 20+ 与 Cloudflare Workers。

// 代理返回的内容出现在本站域名下：必须剥离上游可能污染本站源状态、覆写安全头或破坏分块传输的响应头。
export const DROPPED_PROXY_HEADER_LIST = Object.freeze([
  // 源状态与浏览器行为控制
  'set-cookie',
  'service-worker-allowed',
  'clear-site-data',
  'refresh',
  'link',
  'www-authenticate',
  // 安全策略与隔离头（由 LibreTV 自行强制下发，禁止上游覆写或注入上报策略）
  'content-security-policy',
  'content-security-policy-report-only',
  'x-frame-options',
  'strict-transport-security',
  'referrer-policy',
  'permissions-policy',
  'cross-origin-opener-policy',
  'cross-origin-embedder-policy',
  'cross-origin-resource-policy',
  'nel',
  'report-to',
  'reporting-endpoints',
  // 跨域与缓存控制（由代理按站点策略重算）
  'access-control-allow-origin',
  'access-control-allow-credentials',
  'cache-control',
  'pragma',
  'expires',
  // 传输编码与逐跳（hop-by-hop）头
  'content-length',
  'content-encoding',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'upgrade',
  'te',
  'trailer',
  'trailers',
  'proxy-authenticate',
  'proxy-authorization'
]);

export const DROPPED_PROXY_HEADERS = new Set(DROPPED_PROXY_HEADER_LIST);

export const HSTS_HEADER = 'max-age=31536000; includeSubDomains';
export const PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=()';
export const PROXY_CONTENT_SECURITY_POLICY = "sandbox; default-src 'none'";
export const ACTIVE_CONTENT_MEDIA_TYPE_RE = /(?:html|xml|javascript|ecmascript)/i;
export const NO_STORE_CONTENT_TYPE_RE = /json|xml|text\/event-stream/i;

export function getMediaType(contentType) {
  return String(contentType || '').split(';')[0].trim().toLowerCase();
}

export function isActiveContentMediaType(contentType) {
  const mediaType = getMediaType(contentType);
  return ACTIVE_CONTENT_MEDIA_TYPE_RE.test(mediaType) && mediaType !== 'image/svg+xml';
}

export function isNoStoreContentType(contentType) {
  return NO_STORE_CONTENT_TYPE_RE.test(getMediaType(contentType));
}

export function normalizePrivateCacheControl(value, fallback = 'private, no-cache') {
  const raw = Array.isArray(value) ? value.join(', ') : String(value || '').trim();
  if (!raw) return fallback;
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
    return fallback;
  }
  return `private, ${safeDirectives.join(', ')}`;
}

export function getTargetReferer(targetUrl) {
  const target = targetUrl instanceof URL ? targetUrl : new URL(targetUrl);
  if (target.hostname.endsWith('doubanio.com')) {
    return 'https://movie.douban.com/';
  }
  return `${target.origin}/`;
}
