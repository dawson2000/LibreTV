// functions/proxy/[[path]].js
import {
    SESSION_COOKIE_NAME,
    parseCookies,
    resolvePasswordHash,
    verifySessionToken
} from '../../server-api/auth.mjs';

// --- 配置 (从 Cloudflare 环境变量读取) ---
// CACHE_TTL (例如 86400)
// MAX_RECURSION (例如 5)
// USER_AGENTS_JSON (例如 ["UA1", "UA2"]) - JSON 字符串数组
// DEBUG (例如 false 或 true)
// PASSWORD / PASSWORD_HASH - 鉴权凭据（通过 HttpOnly 会话 Cookie 验证）
// --- 配置结束 ---

const MEDIA_FILE_EXTENSIONS = [
    '.mp4', '.webm', '.mkv', '.avi', '.mov', '.wmv', '.flv', '.f4v', '.m4v', '.m4s', '.3gp', '.3g2', '.ts', '.mts', '.m2ts',
    '.key',
    '.mp3', '.wav', '.ogg', '.aac', '.m4a', '.flac', '.wma', '.alac', '.aiff', '.opus',
    '.jpg', '.jpeg', '.png', '.gif', '.webp', '.bmp', '.tiff', '.svg', '.avif', '.heic'
];
const MEDIA_CONTENT_TYPES = ['video/', 'audio/', 'image/', 'application/octet-stream'];
const FETCH_TIMEOUT_MS = 15000;
const MAX_REDIRECTS = 5;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

// 代理返回的内容出现在本站域名下：上游网页或脚本不能在这里运行，也不能写 Cookie、注册 Service Worker。
const ACTIVE_CONTENT = /html|xml|javascript|ecmascript/i;
const DROPPED_HEADERS = [
    'set-cookie',
    'service-worker-allowed',
    'clear-site-data',
    'refresh',
    'link',
    'content-security-policy',
    'x-frame-options',
    'access-control-allow-origin',
    'access-control-allow-credentials'
];

function parseIpv4Octets(hostname) {
    const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(hostname);
    if (!match) return null;
    const octets = match.slice(1).map(Number);
    if (octets.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    return octets;
}

function isPrivateIpv4Octets(octets) {
    const [a, b, c] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 0 && c === 0) return true;
    if (a === 192 && b === 168) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 240) return true;
    return false;
}

function expandIpv6Groups(rawHost) {
    let host = rawHost.toLowerCase().split('%')[0];
    if (!host.includes(':')) return null;

    // 处理 IPv4-embedded IPv6 尾段（例如 ::ffff:127.0.0.1）
    const lastColon = host.lastIndexOf(':');
    const tail = host.slice(lastColon + 1);
    if (tail.includes('.')) {
        const octets = parseIpv4Octets(tail);
        if (!octets) return null;
        const hi = ((octets[0] << 8) | octets[1]).toString(16);
        const lo = ((octets[2] << 8) | octets[3]).toString(16);
        host = `${host.slice(0, lastColon + 1)}${hi}:${lo}`;
    }

    const parts = host.split('::');
    if (parts.length > 2) return null;
    const left = parts[0] ? parts[0].split(':') : [];
    const right = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
    const missing = parts.length === 2 ? 8 - (left.length + right.length) : 0;
    if (missing < 0 || (parts.length === 1 && left.length !== 8)) return null;

    const full = [...left, ...Array(missing).fill('0'), ...right];
    if (full.length !== 8) return null;
    const groups = full.map(part => {
        if (!/^[0-9a-f]{1,4}$/.test(part)) return NaN;
        return parseInt(part, 16);
    });
    return groups.some(Number.isNaN) ? null : groups;
}

function isBlockedTargetUrl(urlStr) {
    let parsed;
    try {
        parsed = new URL(urlStr);
    } catch {
        return true;
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return true;
    }

    let hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
    if (hostname.startsWith('[') && hostname.endsWith(']')) {
        hostname = hostname.slice(1, -1);
    }
    hostname = hostname.split('%')[0];

    if (!hostname || hostname === 'localhost' || hostname.endsWith('.localhost')) {
        return true;
    }

    const ipv4 = parseIpv4Octets(hostname);
    if (ipv4) {
        return isPrivateIpv4Octets(ipv4);
    }

    if (hostname.includes(':')) {
        const groups = expandIpv6Groups(hostname);
        if (!groups) return true;
        const isIpv4Compatible = groups.slice(0, 6).every(g => g === 0);
        const isUniqueLocal = (groups[0] & 0xfe00) === 0xfc00;
        const isLinkLocal = (groups[0] & 0xffc0) === 0xfe80;
        const isSiteLocal = (groups[0] & 0xffc0) === 0xfec0;
        const isMulticast = (groups[0] & 0xff00) === 0xff00;
        const isIpv4Mapped = groups.slice(0, 5).every(g => g === 0) && groups[5] === 0xffff;
        const isIpv4Translated = groups.slice(0, 4).every(g => g === 0) && groups[4] === 0xffff && groups[5] === 0;
        const isNat64 = groups[0] === 0x0064 && groups[1] === 0xff9b && groups.slice(2, 6).every(g => g === 0);
        const isNat64Local = groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0x0001;
        const is6to4Private = groups[0] === 0x2002 && isPrivateIpv4Octets([
            (groups[1] >> 8) & 0xff,
            groups[1] & 0xff,
            (groups[2] >> 8) & 0xff,
            groups[2] & 0xff
        ]);
        if (
            isIpv4Compatible || isUniqueLocal || isLinkLocal || isSiteLocal || isMulticast ||
            isIpv4Mapped || isIpv4Translated || isNat64 || isNat64Local || is6to4Private
        ) {
            return true;
        }
    }

    return false;
}

function isM3u8Url(targetUrl) {
    try {
        return new URL(targetUrl).pathname.toLowerCase().endsWith('.m3u8');
    } catch {
        const lower = String(targetUrl || '').toLowerCase();
        return lower.endsWith('.m3u8') || lower.includes('.m3u8?');
    }
}

async function validateAuth(request, env) {
    const canonicalHash = await resolvePasswordHash({
        password: env.PASSWORD || '',
        passwordHash: env.PASSWORD_HASH || ''
    });
    if (!canonicalHash) {
        console.error('服务器未设置 PASSWORD 或 PASSWORD_HASH 环境变量，代理访问被拒绝');
        return false;
    }

    const cookies = parseCookies(request.headers.get('Cookie') || '');
    const token = cookies[SESSION_COOKIE_NAME] || '';
    if (!token) {
        return false;
    }
    return await verifySessionToken(token, canonicalHash);
}

/**
 * 主要的 Pages Function 处理函数
 * 拦截发往 /proxy/* 的请求
 */
export async function onRequest(context) {
    const { request, env, waitUntil } = context;
    const url = new URL(request.url);

    // 仅允许有效 HttpOnly 会话 Cookie 访问代理
    const isValidAuth = await validateAuth(request, env);
    if (!isValidAuth) {
        return new Response(JSON.stringify({
            success: false,
            error: '代理访问未授权：请先登录验证会话'
        }), {
            status: 401,
            headers: {
                'Content-Type': 'application/json',
                'Cache-Control': 'no-store'
            }
        });
    }

    const DEBUG_ENABLED = (env.DEBUG === 'true');
    const CACHE_TTL = parseInt(env.CACHE_TTL || '86400', 10);
    const MAX_RECURSION = parseInt(env.MAX_RECURSION || '5', 10);
    let USER_AGENTS = [
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
    ];
    try {
        const agentsJson = env.USER_AGENTS_JSON;
        if (agentsJson) {
            const parsedAgents = JSON.parse(agentsJson);
            if (Array.isArray(parsedAgents) && parsedAgents.length > 0) {
                USER_AGENTS = parsedAgents;
            } else {
                logDebug('环境变量 USER_AGENTS_JSON 格式无效或为空，使用默认值');
            }
        }
    } catch (e) {
        logDebug(`解析环境变量 USER_AGENTS_JSON 失败: ${e.message}，使用默认值`);
    }

    function logDebug(message) {
        if (DEBUG_ENABLED) {
            console.log(`[Proxy Func] ${message}`);
        }
    }

    function getTargetUrlFromPath(pathname) {
        const encodedUrl = pathname.replace(/^\/proxy\//, '');
        if (!encodedUrl) return null;
        try {
            let decodedUrl = decodeURIComponent(encodedUrl);
            if (!decodedUrl.match(/^https?:\/\//i)) {
                if (encodedUrl.match(/^https?:\/\//i)) {
                    decodedUrl = encodedUrl;
                    logDebug(`Warning: Path was not encoded but looks like URL: ${decodedUrl}`);
                } else {
                    logDebug(`无效的目标URL格式 (解码后): ${decodedUrl}`);
                    return null;
                }
            }
            return decodedUrl;
        } catch (e) {
            logDebug(`解码目标URL时出错: ${encodedUrl} - ${e.message}`);
            return null;
        }
    }

    function hardenProxyHeaders(headers) {
        DROPPED_HEADERS.forEach(name => headers.delete(name));
        const contentType = headers.get('content-type') || '';
        if (ACTIVE_CONTENT.test(contentType) && !/svg/i.test(contentType)) {
            headers.set('content-type', 'text/plain; charset=utf-8');
        }
        headers.set('X-Content-Type-Options', 'nosniff');
        headers.set('Content-Security-Policy', "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'");
        return headers;
    }

    function createResponse(body, status = 200, headers = {}) {
        const responseHeaders = hardenProxyHeaders(new Headers(headers));
        if (request.method === 'OPTIONS') {
            return new Response(null, { status: 204, headers: responseHeaders });
        }
        return new Response(body, { status, headers: responseHeaders });
    }

    function createM3u8Response(content) {
        return createResponse(content, 200, {
            'Content-Type': 'application/vnd.apple.mpegurl',
            'Cache-Control': `public, max-age=${CACHE_TTL}`
        });
    }

    function getRandomUserAgent() {
        return USER_AGENTS[Math.floor(Math.random() * USER_AGENTS.length)];
    }

    function getTargetReferer(targetUrl) {
        const target = new URL(targetUrl);
        if (target.hostname.endsWith('doubanio.com')) {
            return 'https://movie.douban.com/';
        }
        return target.origin + '/';
    }

    function getBaseUrl(urlStr) {
        try {
            const parsedUrl = new URL(urlStr);
            if (!parsedUrl.pathname || parsedUrl.pathname === '/') {
                return `${parsedUrl.origin}/`;
            }
            const pathParts = parsedUrl.pathname.split('/');
            pathParts.pop();
            return `${parsedUrl.origin}${pathParts.join('/')}/`;
        } catch (e) {
            logDebug(`获取 BaseUrl 时出错: ${urlStr} - ${e.message}`);
            const lastSlashIndex = urlStr.lastIndexOf('/');
            return lastSlashIndex > urlStr.indexOf('://') + 2 ? urlStr.substring(0, lastSlashIndex + 1) : urlStr + '/';
        }
    }

    function resolveUrl(baseUrl, relativeUrl) {
        if (relativeUrl.match(/^https?:\/\//i)) {
            return relativeUrl;
        }
        try {
            return new URL(relativeUrl, baseUrl).toString();
        } catch (e) {
            logDebug(`解析 URL 失败: baseUrl=${baseUrl}, relativeUrl=${relativeUrl}, error=${e.message}`);
            if (relativeUrl.startsWith('/')) {
                const urlObj = new URL(baseUrl);
                return `${urlObj.origin}${relativeUrl}`;
            }
            return `${baseUrl.replace(/\/[^/]*$/, '/')}${relativeUrl}`;
        }
    }

    function rewriteUrlToProxy(targetUrl) {
        return `/proxy/${encodeURIComponent(targetUrl)}`;
    }

    async function safeFetch(initialUrl, headers) {
        let currentUrl = initialUrl;
        for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
            if (isBlockedTargetUrl(currentUrl)) {
                const err = new Error('禁止访问私有或本地网络地址');
                err.status = 403;
                throw err;
            }
            const response = await fetch(currentUrl, {
                headers,
                redirect: 'manual',
                signal: AbortSignal.timeout(FETCH_TIMEOUT_MS)
            });
            if (REDIRECT_STATUSES.has(response.status)) {
                const location = response.headers.get('Location');
                if (!location) {
                    return { response, finalUrl: currentUrl };
                }
                if (hop === MAX_REDIRECTS) {
                    await response.body?.cancel().catch(() => {});
                    throw new Error('重定向次数过多');
                }
                let nextUrl;
                try {
                    nextUrl = new URL(location, currentUrl).toString();
                } catch {
                    await response.body?.cancel().catch(() => {});
                    throw new Error('无效的重定向地址');
                }
                await response.body?.cancel().catch(() => {});
                currentUrl = nextUrl;
                headers.set('Referer', getTargetReferer(currentUrl));
                continue;
            }
            return { response, finalUrl: currentUrl };
        }
        throw new Error('重定向次数过多');
    }

    async function fetchContentWithType(targetUrl, rangeHeader = '') {
        const headers = new Headers({
            'User-Agent': getRandomUserAgent(),
            'Accept': '*/*',
            'Accept-Language': request.headers.get('Accept-Language') || 'zh-CN,zh;q=0.9,en;q=0.8',
            'Referer': getTargetReferer(targetUrl)
        });
        if (rangeHeader) {
            headers.set('Range', rangeHeader);
        }

        try {
            logDebug(`开始直接请求: ${targetUrl}`);
            const { response, finalUrl } = await safeFetch(targetUrl, headers);

            if (!response.ok) {
                const errorBody = await response.text().catch(() => '');
                logDebug(`请求失败: ${response.status} ${response.statusText} - ${finalUrl}`);
                throw new Error(`HTTP error ${response.status}: ${response.statusText}. URL: ${finalUrl}. Body: ${errorBody.substring(0, 150)}`);
            }

            const contentType = response.headers.get('Content-Type') || '';
            const isBinary = isMediaFile(finalUrl, contentType) && !isM3u8Content('', contentType) && !isM3u8Url(finalUrl);
            const content = isBinary ? await response.arrayBuffer() : await response.text();
            const contentLength = isBinary ? content.byteLength : content.length;
            logDebug(`请求成功: ${finalUrl}, Content-Type: ${contentType}, 内容长度: ${contentLength}`);
            return { content, contentType, responseHeaders: response.headers, isBinary, status: response.status, finalUrl };
        } catch (error) {
            if (error?.status === 403) {
                throw error;
            }
            logDebug(`请求彻底失败: ${targetUrl}: ${error.message}`);
            throw new Error(`请求目标URL失败 ${targetUrl}: ${error.message}`);
        }
    }

    function isM3u8Content(content, contentType) {
        if (contentType && (contentType.includes('application/vnd.apple.mpegurl') || contentType.includes('application/x-mpegurl') || contentType.includes('audio/mpegurl'))) {
            return true;
        }
        return content && typeof content === 'string' && content.trim().startsWith('#EXTM3U');
    }

    function isMediaFile(targetUrl, contentType) {
        if (contentType) {
            const ctLower = contentType.toLowerCase();
            for (const mediaType of MEDIA_CONTENT_TYPES) {
                if (ctLower.startsWith(mediaType)) {
                    return true;
                }
            }
        }
        let pathLower = '';
        try {
            pathLower = new URL(targetUrl).pathname.toLowerCase();
        } catch {
            pathLower = String(targetUrl || '').toLowerCase();
        }
        const urlLower = String(targetUrl || '').toLowerCase();
        for (const ext of MEDIA_FILE_EXTENSIONS) {
            if (pathLower.endsWith(ext) || urlLower.endsWith(ext) || urlLower.includes(`${ext}?`)) {
                return true;
            }
        }
        return false;
    }

    function processKeyLine(line, baseUrl) {
        return line.replace(/URI="([^"]+)"/, (match, uri) => {
            const absoluteUri = resolveUrl(baseUrl, uri);
            logDebug(`处理 KEY URI: 原始='${uri}', 绝对='${absoluteUri}'`);
            return `URI="${rewriteUrlToProxy(absoluteUri)}"`;
        });
    }

    function processMapLine(line, baseUrl) {
        return line.replace(/URI="([^"]+)"/, (match, uri) => {
            const absoluteUri = resolveUrl(baseUrl, uri);
            logDebug(`处理 MAP URI: 原始='${uri}', 绝对='${absoluteUri}'`);
            return `URI="${rewriteUrlToProxy(absoluteUri)}"`;
        });
    }

    function processMediaPlaylist(playlistUrl, content) {
        const baseUrl = getBaseUrl(playlistUrl);
        const lines = content.split('\n');
        const output = [];

        for (let i = 0; i < lines.length; i++) {
            const line = lines[i].trim();
            if (!line && i === lines.length - 1) {
                output.push(line);
                continue;
            }
            if (!line) continue;

            if (line.startsWith('#EXT-X-KEY')) {
                output.push(processKeyLine(line, baseUrl));
                continue;
            }
            if (line.startsWith('#EXT-X-MAP')) {
                output.push(processMapLine(line, baseUrl));
                continue;
            }
            if (line.startsWith('#EXTINF')) {
                output.push(line);
                continue;
            }
            if (!line.startsWith('#')) {
                const absoluteUrl = resolveUrl(baseUrl, line);
                logDebug(`重写媒体片段: 原始='${line}', 绝对='${absoluteUrl}'`);
                output.push(rewriteUrlToProxy(absoluteUrl));
                continue;
            }
            output.push(line);
        }
        return output.join('\n');
    }

    async function processM3u8Content(targetUrl, content, recursionDepth = 0, env) {
        if (content.includes('#EXT-X-STREAM-INF') || content.includes('#EXT-X-MEDIA:')) {
            logDebug(`检测到主播放列表: ${targetUrl}`);
            return await processMasterPlaylist(targetUrl, content, recursionDepth, env);
        }
        logDebug(`检测到媒体播放列表: ${targetUrl}`);
        return processMediaPlaylist(targetUrl, content);
    }

    async function processMasterPlaylist(playlistUrl, content, recursionDepth, env) {
        if (recursionDepth > MAX_RECURSION) {
            throw new Error(`处理主列表时递归层数过多 (${MAX_RECURSION}): ${playlistUrl}`);
        }

        const baseUrl = getBaseUrl(playlistUrl);
        const lines = content.split('\n');
        let highestBandwidth = -1;
        let bestVariantUrl = '';

        for (let i = 0; i < lines.length; i++) {
            if (lines[i].startsWith('#EXT-X-STREAM-INF')) {
                const bandwidthMatch = lines[i].match(/BANDWIDTH=(\d+)/);
                const currentBandwidth = bandwidthMatch ? parseInt(bandwidthMatch[1], 10) : 0;

                let variantUriLine = '';
                for (let j = i + 1; j < lines.length; j++) {
                    const line = lines[j].trim();
                    if (line && !line.startsWith('#')) {
                        variantUriLine = line;
                        i = j;
                        break;
                    }
                }

                if (variantUriLine && currentBandwidth >= highestBandwidth) {
                    highestBandwidth = currentBandwidth;
                    bestVariantUrl = resolveUrl(baseUrl, variantUriLine);
                }
            }
        }

        if (!bestVariantUrl) {
            logDebug(`主列表中未找到 BANDWIDTH 或 STREAM-INF，尝试查找第一个子列表引用: ${playlistUrl}`);
            for (let i = 0; i < lines.length; i++) {
                const line = lines[i].trim();
                if (line && !line.startsWith('#') && (line.endsWith('.m3u8') || line.includes('.m3u8?'))) {
                    bestVariantUrl = resolveUrl(baseUrl, line);
                    logDebug(`备选方案：找到第一个子列表引用: ${bestVariantUrl}`);
                    break;
                }
            }
        }

        if (!bestVariantUrl) {
            logDebug(`在主列表 ${playlistUrl} 中未找到任何有效的子播放列表 URL，按媒体列表处理原始内容。`);
            return processMediaPlaylist(playlistUrl, content);
        }

        const cacheKey = `m3u8_processed:${bestVariantUrl}`;
        let kvNamespace = null;
        try {
            kvNamespace = env.LIBRETV_PROXY_KV;
            if (!kvNamespace) throw new Error('KV 命名空间未绑定');
        } catch (e) {
            logDebug(`KV 命名空间 'LIBRETV_PROXY_KV' 访问出错或未绑定: ${e.message}`);
            kvNamespace = null;
        }

        if (kvNamespace) {
            try {
                const cachedContent = await kvNamespace.get(cacheKey);
                if (cachedContent) {
                    logDebug(`[缓存命中] 主列表的子列表: ${bestVariantUrl}`);
                    return cachedContent;
                }
            } catch (kvError) {
                logDebug(`从 KV 读取缓存失败 (${cacheKey}): ${kvError.message}`);
            }
        }

        logDebug(`选择的子列表 (带宽: ${highestBandwidth}): ${bestVariantUrl}`);
        const { content: variantContent, contentType: variantContentType, finalUrl: variantFinalUrl } = await fetchContentWithType(bestVariantUrl);

        if (!isM3u8Content(variantContent, variantContentType)) {
            logDebug(`获取到的子列表 ${variantFinalUrl} 不是 M3U8 内容 (类型: ${variantContentType})。`);
            return processMediaPlaylist(variantFinalUrl, variantContent);
        }

        const processedVariant = await processM3u8Content(variantFinalUrl, variantContent, recursionDepth + 1, env);

        if (kvNamespace) {
            try {
                waitUntil(kvNamespace.put(cacheKey, processedVariant, { expirationTtl: CACHE_TTL }));
                logDebug(`已将处理后的子列表写入缓存: ${bestVariantUrl}`);
            } catch (kvError) {
                logDebug(`向 KV 写入缓存失败 (${cacheKey}): ${kvError.message}`);
            }
        }

        return processedVariant;
    }

    try {
        const targetUrl = getTargetUrlFromPath(url.pathname);

        if (!targetUrl) {
            logDebug(`无效的代理请求路径: ${url.pathname}`);
            return createResponse('无效的代理请求。路径应为 /proxy/<经过编码的URL>', 400);
        }

        if (isBlockedTargetUrl(targetUrl)) {
            return createResponse('禁止访问私有或本地网络地址', 403, { 'Cache-Control': 'no-store' });
        }

        // 测速探针最多读取 2 MiB，不进入常规缓存，流式透传上游响应。
        if (url.searchParams.get('probe') === '1') {
            const range = request.headers.get('Range') || '';
            const rangeEnd = /^bytes=0-(\d+)$/.exec(range);
            if (!rangeEnd || Number(rangeEnd[1]) > 2097151) {
                return createResponse('无效的测速范围', 400, { 'Cache-Control': 'no-store' });
            }
            const probeHeaders = new Headers({
                'User-Agent': getRandomUserAgent(),
                'Accept': '*/*',
                'Referer': getTargetReferer(targetUrl),
                'Range': range
            });
            const { response: upstream } = await safeFetch(targetUrl, probeHeaders);
            const responseHeaders = new Headers({
                'Content-Type': upstream.headers.get('Content-Type') || 'application/octet-stream',
                'Cache-Control': 'no-store'
            });
            const contentRange = upstream.headers.get('Content-Range');
            if (contentRange) responseHeaders.set('Content-Range', contentRange);
            return createResponse(upstream.body, upstream.status, responseHeaders);
        }

        const rangeHeader = request.headers.get('Range') || '';
        logDebug(`收到代理请求: ${targetUrl}`);

        const cacheKey = `proxy_raw:${targetUrl}`;
        let kvNamespace = null;
        if (!rangeHeader) {
            try {
                kvNamespace = env.LIBRETV_PROXY_KV;
                if (!kvNamespace) throw new Error('KV 命名空间未绑定');
            } catch (e) {
                logDebug(`KV 命名空间 'LIBRETV_PROXY_KV' 访问出错或未绑定: ${e.message}`);
                kvNamespace = null;
            }
        }

        if (!rangeHeader && kvNamespace) {
            try {
                const cachedDataJson = await kvNamespace.get(cacheKey);
                if (cachedDataJson) {
                    logDebug(`[缓存命中] 原始内容: ${targetUrl}`);
                    const cachedData = JSON.parse(cachedDataJson);
                    const content = cachedData.body;
                    let headers = {};
                    try { headers = JSON.parse(cachedData.headers); } catch {}
                    const contentType = headers['content-type'] || headers['Content-Type'] || '';

                    if (isM3u8Content(content, contentType)) {
                        const processedM3u8 = await processM3u8Content(targetUrl, content, 0, env);
                        return createM3u8Response(processedM3u8);
                    }
                    return createResponse(content, 200, new Headers(headers));
                }
            } catch (kvError) {
                logDebug(`从 KV 读取或解析缓存失败 (${cacheKey}): ${kvError.message}`);
            }
        }

        const { content, contentType, responseHeaders, isBinary, status, finalUrl } = await fetchContentWithType(targetUrl, rangeHeader);

        if (!rangeHeader && status === 200 && !isBinary && kvNamespace) {
            try {
                const headersToCache = {};
                responseHeaders.forEach((value, key) => { headersToCache[key.toLowerCase()] = value; });
                const cacheValue = { body: content, headers: JSON.stringify(headersToCache) };
                waitUntil(kvNamespace.put(cacheKey, JSON.stringify(cacheValue), { expirationTtl: CACHE_TTL }));
                logDebug(`已将原始内容写入缓存: ${targetUrl}`);
            } catch (kvError) {
                logDebug(`向 KV 写入缓存失败 (${cacheKey}): ${kvError.message}`);
            }
        }

        if (!isBinary && !rangeHeader && isM3u8Content(content, contentType)) {
            logDebug(`内容是 M3U8，开始处理: ${finalUrl}`);
            const processedM3u8 = await processM3u8Content(finalUrl, content, 0, env);
            return createM3u8Response(processedM3u8);
        }

        logDebug(`内容不是 M3U8 (类型: ${contentType})，直接返回: ${finalUrl}`);
        const finalHeaders = new Headers(responseHeaders);
        finalHeaders.set('Cache-Control', status === 206 || rangeHeader ? 'no-store' : `public, max-age=${CACHE_TTL}`);
        finalHeaders.delete('Content-Encoding');
        finalHeaders.delete('Content-Length');
        return createResponse(content, status, finalHeaders);
    } catch (error) {
        if (error?.status === 403) {
            return createResponse(error.message || '禁止访问私有或本地网络地址', 403, { 'Cache-Control': 'no-store' });
        }
        logDebug(`处理代理请求时发生严重错误: ${error.message}`);
        return createResponse(`代理处理错误: ${error.message}`, 500);
    }
}

export async function onOptions() {
    return new Response(null, { status: 204 });
}
