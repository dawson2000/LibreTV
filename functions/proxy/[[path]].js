// functions/proxy/[[path]].js
import {
    SESSION_COOKIE_NAME,
    parseCookies,
    resolvePasswordHash,
    sha256Hex,
    verifySessionToken
} from '../../server-api/auth.mjs';
import { isValidPublicUrl, stripUrlCredentialsAndHash } from '../../server-api/ssrf.mjs';

// --- 配置 (从 Cloudflare 环境变量读取) ---
// CACHE_TTL (例如 86400，最小值 60)
// MAX_RECURSION (例如 5)
// USER_AGENTS_JSON (例如 ["UA1", "UA2"]) - JSON 字符串数组
// DEBUG (例如 false 或 true)
// PASSWORD / PASSWORD_HASH - 鉴权凭据（通过 HttpOnly 会话 Cookie 验证）
// SESSION_SECRET - 可选会话签名密钥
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
const PROBE_MAX_BYTES = 2 * 1024 * 1024;
const MAX_TEXT_BYTES = 2 * 1024 * 1024;
const MAX_KV_BYTES = 2 * 1024 * 1024;
const MIN_CACHE_TTL = 60;
const DEFAULT_CACHE_TTL = 86400;
const HSTS_HEADER = 'max-age=31536000; includeSubDomains';
const PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=()';
const PROXY_CSP = "sandbox; default-src 'none'";
const ENCODER = new TextEncoder();

// 代理返回的内容出现在本站域名下：上游网页或脚本不能在这里运行，也不能写 Cookie、注册 Service Worker。
const ACTIVE_CONTENT = /html|xml|javascript|ecmascript/i;
const NO_STORE_CONTENT = /json|xml|text\/event-stream/i;
const DROPPED_HEADERS = [
    'set-cookie',
    'service-worker-allowed',
    'clear-site-data',
    'refresh',
    'link',
    'content-security-policy',
    'content-security-policy-report-only',
    'x-frame-options',
    'access-control-allow-origin',
    'access-control-allow-credentials',
    'strict-transport-security',
    'www-authenticate',
    'nel',
    'report-to',
    'reporting-endpoints',
    'referrer-policy',
    'permissions-policy',
    'cross-origin-opener-policy',
    'cross-origin-embedder-policy',
    'cross-origin-resource-policy',
    'upgrade',
    'te',
    'trailer',
    'trailers',
    'proxy-authenticate',
    'proxy-authorization',
    'connection',
    'keep-alive',
    'transfer-encoding',
    'pragma',
    'expires'
];

function isHttpsRequest(request) {
    if (!request) return false;
    let isHttpsUrl = false;
    try {
        isHttpsUrl = new URL(request.url).protocol === 'https:';
    } catch {}
    const forwardedProto = (request.headers?.get('X-Forwarded-Proto') || '').split(',').at(-1).trim().toLowerCase();
    return isHttpsUrl || forwardedProto === 'https';
}

function applyProxySecurityHeaders(headers, request) {
    headers.set('X-Content-Type-Options', 'nosniff');
    headers.set('Referrer-Policy', 'no-referrer');
    headers.set('Permissions-Policy', PERMISSIONS_POLICY);
    headers.set('Content-Security-Policy', PROXY_CSP);
    if (isHttpsRequest(request)) {
        headers.set('Strict-Transport-Security', HSTS_HEADER);
    }
}

function isWithinKvLimit(text) {
    return typeof text === 'string' && ENCODER.encode(text).byteLength <= MAX_KV_BYTES;
}

function isUncacheableInKv(upstreamHeaders, contentType) {
    if (isNoStoreContentType(contentType)) return true;
    const cacheControl = upstreamHeaders?.get?.('cache-control') || '';
    return /\b(?:no-store|private)\b/i.test(cacheControl);
}

function isBlockedTargetUrl(urlStr) {
    return !isValidPublicUrl(urlStr);
}

function isM3u8Url(targetUrl) {
    try {
        return new URL(targetUrl).pathname.toLowerCase().endsWith('.m3u8');
    } catch {
        const lower = String(targetUrl || '').toLowerCase();
        return lower.endsWith('.m3u8') || lower.includes('.m3u8?');
    }
}

function getMediaType(contentType) {
    return String(contentType || '').split(';')[0].trim().toLowerCase();
}

function isNoStoreContentType(contentType) {
    return NO_STORE_CONTENT.test(getMediaType(contentType));
}

function normalizePrivateCacheControl(value, fallback) {
    const raw = String(value || '').trim();
    if (!raw) return fallback;
    if (/\bno-store\b/i.test(raw)) return 'no-store';
    const cleaned = raw
        .replace(/\bpublic\b/gi, 'private')
        .replace(/\bs-maxage\s*=\s*\d+/gi, '')
        .split(',')
        .map(part => part.trim())
        .filter(Boolean);
    if (!cleaned.some(part => /^private$/i.test(part))) {
        cleaned.unshift('private');
    }
    return cleaned.join(', ') || fallback;
}

function createHeaderFetchSignal(timeoutMs, outerSignal) {
    const controller = new AbortController();
    const timer = timeoutMs
        ? setTimeout(() => {
            controller.abort(new DOMException('TimeoutError', 'TimeoutError'));
        }, timeoutMs)
        : null;
    const onOuterAbort = () => {
        controller.abort(outerSignal.reason);
    };
    if (outerSignal) {
        if (outerSignal.aborted) {
            onOuterAbort();
        } else {
            outerSignal.addEventListener('abort', onOuterAbort, { once: true });
        }
    }
    const clearHeaderTimeout = () => {
        if (timer !== null) {
            clearTimeout(timer);
        }
    };
    const cleanup = () => {
        clearHeaderTimeout();
        if (outerSignal) {
            outerSignal.removeEventListener('abort', onOuterAbort);
        }
    };
    return { signal: controller.signal, clearHeaderTimeout, cleanup };
}

async function readTextWithLimit(response, maxBytes) {
    const declaredLength = Number(response.headers.get('content-length'));
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
        await response.body?.cancel?.('response too large').catch(() => {});
        const err = new Error('上游响应超过大小限制');
        err.status = 413;
        throw err;
    }
    if (!response.body || typeof response.body.getReader !== 'function') {
        const text = await response.text();
        if (ENCODER.encode(text).byteLength > maxBytes) {
            const err = new Error('上游响应超过大小限制');
            err.status = 413;
            throw err;
        }
        return text;
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let total = 0;
    let text = '';
    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            total += value.byteLength;
            if (total > maxBytes) {
                await reader.cancel('response too large').catch(() => {});
                const err = new Error('上游响应超过大小限制');
                err.status = 413;
                throw err;
            }
            text += decoder.decode(value, { stream: true });
        }
        text += decoder.decode();
        return text;
    } finally {
        reader.releaseLock();
    }
}

function limitStreamBytes(body, maxBytes) {
    if (!body || typeof body.getReader !== 'function') return body;
    const reader = body.getReader();
    let sent = 0;
    return new ReadableStream({
        async pull(controller) {
            try {
                const { done, value } = await reader.read();
                if (done) {
                    controller.close();
                    return;
                }
                const remaining = maxBytes - sent;
                if (remaining <= 0) {
                    await reader.cancel('probe limit exceeded').catch(() => {});
                    controller.close();
                    return;
                }
                if (value.byteLength > remaining) {
                    controller.enqueue(value.subarray(0, remaining));
                    sent += remaining;
                    await reader.cancel('probe limit exceeded').catch(() => {});
                    controller.close();
                    return;
                }
                sent += value.byteLength;
                controller.enqueue(value);
            } catch (error) {
                controller.error(error);
            }
        },
        cancel(reason) {
            return reader.cancel(reason);
        }
    });
}

async function kvCacheKey(prefix, targetUrl) {
    return `${prefix}:${await sha256Hex(targetUrl)}`;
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
    const sessionSecret = typeof env.SESSION_SECRET === 'string' ? env.SESSION_SECRET.trim() : '';
    return await verifySessionToken(token, canonicalHash, Date.now(), sessionSecret);
}

export async function onRequestOptions(context) {
    const headers = new Headers({
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'Permissions-Policy': PERMISSIONS_POLICY
    });
    if (isHttpsRequest(context?.request)) {
        headers.set('Strict-Transport-Security', HSTS_HEADER);
    }
    return new Response(null, { status: 204, headers });
}

// Compatibility alias for existing unit test import (test/security-auth.test.mjs).
export const onOptions = onRequestOptions;

/**
 * 主要的 Pages Function 处理函数
 * 拦截发往 /proxy/* 的请求
 */
export async function onRequest(context) {
    const { request, env = {}, waitUntil } = context;
    const url = new URL(request.url);
    const isHead = request.method === 'HEAD';

    if (request.method === 'OPTIONS') {
        return onRequestOptions(context);
    }
    if (request.method !== 'GET' && !isHead) {
        const headers = new Headers({
            'Content-Type': 'text/plain; charset=utf-8',
            'Cache-Control': 'no-store',
            'Allow': 'GET, HEAD, OPTIONS'
        });
        applyProxySecurityHeaders(headers, request);
        return new Response('Method Not Allowed', { status: 405, headers });
    }

    // 仅允许有效 HttpOnly 会话 Cookie 访问代理
    const isValidAuth = await validateAuth(request, env);
    if (!isValidAuth) {
        const headers = new Headers({
            'Content-Type': 'application/json',
            'Cache-Control': 'no-store'
        });
        applyProxySecurityHeaders(headers, request);
        return new Response(isHead ? null : JSON.stringify({
            success: false,
            error: '代理访问未授权：请先登录验证会话'
        }), {
            status: 401,
            headers
        });
    }

    const DEBUG_ENABLED = (env.DEBUG === 'true');
    const rawCacheTtl = parseInt(env.CACHE_TTL || String(DEFAULT_CACHE_TTL), 10);
    const CACHE_TTL = Number.isFinite(rawCacheTtl) && rawCacheTtl >= MIN_CACHE_TTL ? rawCacheTtl : DEFAULT_CACHE_TTL;
    const rawMaxRecursion = parseInt(env.MAX_RECURSION || '5', 10);
    const MAX_RECURSION = Number.isFinite(rawMaxRecursion) && rawMaxRecursion >= 0 ? rawMaxRecursion : 5;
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

    function scheduleCacheWrite(promise, label) {
        const guarded = Promise.resolve(promise).catch(kvError => {
            logDebug(`向 KV 写入缓存失败 (${label}): ${kvError.message}`);
        });
        if (typeof waitUntil === 'function') {
            waitUntil(guarded);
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
            return stripUrlCredentialsAndHash(decodedUrl).href;
        } catch (e) {
            logDebug(`解码目标URL时出错: ${encodedUrl} - ${e.message}`);
            return null;
        }
    }

    function hardenProxyHeaders(headers, status = 200) {
        DROPPED_HEADERS.forEach(name => headers.delete(name));
        const mediaType = getMediaType(headers.get('content-type') || '');
        if (ACTIVE_CONTENT.test(mediaType) && mediaType !== 'image/svg+xml') {
            headers.set('content-type', 'text/plain; charset=utf-8');
        }
        if (status >= 400 || isNoStoreContentType(headers.get('content-type') || '')) {
            headers.set('Cache-Control', 'no-store');
        } else if (headers.has('cache-control')) {
            headers.set('Cache-Control', normalizePrivateCacheControl(headers.get('cache-control'), 'no-store'));
        }
        applyProxySecurityHeaders(headers, request);
        return headers;
    }

    function createResponse(body, status = 200, headers = {}) {
        const responseHeaders = hardenProxyHeaders(new Headers(headers), status);
        if (isHead) {
            if (body && typeof body.cancel === 'function') {
                body.cancel().catch(() => {});
            }
            return new Response(null, { status, headers: responseHeaders });
        }
        return new Response(body, { status, headers: responseHeaders });
    }

    function createM3u8Response(content) {
        return createResponse(content, 200, {
            'Content-Type': 'application/vnd.apple.mpegurl',
            'Cache-Control': `private, max-age=${CACHE_TTL}`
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

    async function safeFetch(initialUrl, headers, method = 'GET') {
        let currentUrl;
        try {
            currentUrl = stripUrlCredentialsAndHash(initialUrl).href;
        } catch {
            const err = new Error('无效的目标 URL');
            err.status = 400;
            throw err;
        }
        for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
            if (isBlockedTargetUrl(currentUrl)) {
                const err = new Error('禁止访问私有或本地网络地址');
                err.status = 403;
                throw err;
            }
            const { signal, clearHeaderTimeout, cleanup } = createHeaderFetchSignal(FETCH_TIMEOUT_MS, request.signal);
            let response;
            try {
                response = await fetch(currentUrl, {
                    method,
                    headers,
                    redirect: 'manual',
                    signal
                });
                // Clear header timeout immediately once response headers arrive so active media streams never get killed at 15s.
                clearHeaderTimeout();
            } catch (error) {
                cleanup();
                throw error;
            }
            if (REDIRECT_STATUSES.has(response.status)) {
                const location = response.headers.get('Location');
                if (!location) {
                    return { response, finalUrl: currentUrl, cleanup };
                }
                cleanup();
                if (hop === MAX_REDIRECTS) {
                    await response.body?.cancel().catch(() => {});
                    const err = new Error('重定向次数过多');
                    err.status = 502;
                    throw err;
                }
                let nextUrl;
                try {
                    nextUrl = stripUrlCredentialsAndHash(new URL(location, currentUrl)).href;
                } catch {
                    await response.body?.cancel().catch(() => {});
                    const err = new Error('无效的重定向地址');
                    err.status = 502;
                    throw err;
                }
                await response.body?.cancel().catch(() => {});
                currentUrl = nextUrl;
                headers.set('Referer', getTargetReferer(currentUrl));
                continue;
            }
            return { response, finalUrl: currentUrl, cleanup };
        }
        const err = new Error('重定向次数过多');
        err.status = 502;
        throw err;
    }

    async function fetchContentWithType(targetUrl, rangeHeader = '', method = 'GET') {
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
            const { response, finalUrl, cleanup } = await safeFetch(targetUrl, headers, method);

            if (!response.ok) {
                cleanup();
                await response.body?.cancel().catch(() => {});
                logDebug(`请求失败: ${response.status} ${response.statusText} - ${finalUrl}`);
                const err = new Error(`上游返回 HTTP ${response.status}`);
                err.status = 502;
                throw err;
            }

            const contentType = response.headers.get('Content-Type') || '';
            if (method === 'HEAD') {
                cleanup();
                await response.body?.cancel().catch(() => {});
                logDebug(`HEAD 请求成功: ${finalUrl}, Content-Type: ${contentType}`);
                return { content: null, contentType, responseHeaders: response.headers, isBinary: true, streamDirectly: true, status: response.status, finalUrl };
            }

            const isBinary = isMediaFile(finalUrl, contentType) && !isM3u8Content('', contentType) && !isM3u8Url(finalUrl);
            // 二进制媒体和 Range 请求直接流式透传 response.body，避免 128 MB Worker OOM。
            const streamDirectly = isBinary || Boolean(rangeHeader);
            let content;
            if (streamDirectly) {
                content = response.body;
            } else {
                try {
                    content = await readTextWithLimit(response, MAX_TEXT_BYTES);
                } finally {
                    cleanup();
                }
            }
            logDebug(`请求成功: ${finalUrl}, Content-Type: ${contentType}, stream=${streamDirectly}`);
            return { content, contentType, responseHeaders: response.headers, isBinary, streamDirectly, status: response.status, finalUrl };
        } catch (error) {
            if (error?.status === 403 || error?.status === 413 || error?.status === 502) {
                throw error;
            }
            logDebug(`请求彻底失败: ${targetUrl}: ${error.message}`);
            const err = new Error('上游资源请求失败');
            err.status = 502;
            throw err;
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
            const ctLower = getMediaType(contentType);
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

    function rewriteUriAttribute(line, baseUrl, label) {
        return line.replace(/URI="([^"]+)"/gi, (match, uri) => {
            if (/^data:/i.test(uri.trim())) return match;
            const absoluteUri = resolveUrl(baseUrl, uri);
            logDebug(`处理 ${label} URI: 原始='${uri}', 绝对='${absoluteUri}'`);
            return `URI="${rewriteUrlToProxy(absoluteUri)}"`;
        });
    }

    function processKeyLine(line, baseUrl) {
        return rewriteUriAttribute(line, baseUrl, 'KEY');
    }

    function processMapLine(line, baseUrl) {
        return rewriteUriAttribute(line, baseUrl, 'MAP');
    }

    function processMediaPlaylist(playlistUrl, content) {
        const baseUrl = getBaseUrl(playlistUrl);
        const lines = content.split(/\r?\n/);
        const output = [];

        for (let i = 0; i < lines.length; i++) {
            const line = lines[i].trim();
            if (!line && i === lines.length - 1) {
                output.push(line);
                continue;
            }
            if (!line) continue;

            const upper = line.toUpperCase();
            if (upper.startsWith('#EXT-X-KEY')) {
                output.push(processKeyLine(line, baseUrl));
                continue;
            }
            if (upper.startsWith('#EXT-X-MAP')) {
                output.push(processMapLine(line, baseUrl));
                continue;
            }
            if (upper.startsWith('#EXTINF')) {
                output.push(line);
                continue;
            }
            if (line.startsWith('#')) {
                output.push(rewriteUriAttribute(line, baseUrl, 'TAG'));
                continue;
            }
            const absoluteUrl = resolveUrl(baseUrl, line);
            logDebug(`重写媒体片段: 原始='${line}', 绝对='${absoluteUrl}'`);
            output.push(rewriteUrlToProxy(absoluteUrl));
        }
        return output.join('\n');
    }

    async function processM3u8Content(targetUrl, content, recursionDepth = 0, env) {
        if (/#EXT-X-STREAM-INF/i.test(content) || /#EXT-X-MEDIA:/i.test(content)) {
            logDebug(`检测到主播放列表: ${targetUrl}`);
            return await processMasterPlaylist(targetUrl, content, recursionDepth, env);
        }
        logDebug(`检测到媒体播放列表: ${targetUrl}`);
        return processMediaPlaylist(targetUrl, content);
    }

    async function processMasterPlaylist(playlistUrl, content, recursionDepth, env) {
        if (recursionDepth > MAX_RECURSION) {
            throw new Error(`处理主列表时递归层数过多 (${MAX_RECURSION})`);
        }

        // 存在独立音轨/字幕轨道时保留主列表结构，逐行重写 URI= 与变体地址，避免丢音轨/字幕。
        if (/#EXT-X-MEDIA:/i.test(content)) {
            logDebug(`主列表含 #EXT-X-MEDIA 轨道，保留主列表并重写 URI: ${playlistUrl}`);
            return processMediaPlaylist(playlistUrl, content);
        }

        const baseUrl = getBaseUrl(playlistUrl);
        const lines = content.split(/\r?\n/);
        let highestBandwidth = -1;
        let bestVariantUrl = '';

        for (let i = 0; i < lines.length; i++) {
            if (/^#EXT-X-STREAM-INF/i.test(lines[i].trim())) {
                const bandwidthMatch = lines[i].match(/BANDWIDTH=(\d+)/i);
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

        const cacheKey = await kvCacheKey('m3u8_processed', bestVariantUrl);
        const kvNamespace = env.LIBRETV_PROXY_KV || null;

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
        const {
            content: variantContent,
            contentType: variantContentType,
            responseHeaders: variantResponseHeaders,
            isBinary: variantIsBinary,
            streamDirectly: variantStreamed,
            finalUrl: variantFinalUrl
        } = await fetchContentWithType(bestVariantUrl);

        if (variantIsBinary || variantStreamed || typeof variantContent !== 'string') {
            await variantContent?.cancel?.().catch(() => {});
            logDebug(`子列表 ${variantFinalUrl} 返回二进制内容，回退重写主列表。`);
            return processMediaPlaylist(playlistUrl, content);
        }

        if (!isM3u8Content(variantContent, variantContentType)) {
            logDebug(`获取到的子列表 ${variantFinalUrl} 不是 M3U8 内容 (类型: ${variantContentType})。`);
            return processMediaPlaylist(variantFinalUrl, variantContent);
        }

        const processedVariant = await processM3u8Content(variantFinalUrl, variantContent, recursionDepth + 1, env);

        if (kvNamespace && !isUncacheableInKv(variantResponseHeaders, variantContentType) && isWithinKvLimit(processedVariant)) {
            scheduleCacheWrite(
                kvNamespace.put(cacheKey, processedVariant, { expirationTtl: CACHE_TTL }),
                cacheKey
            );
            logDebug(`已将处理后的子列表写入缓存: ${bestVariantUrl}`);
        }

        return processedVariant;
    }

    try {
        const targetUrl = getTargetUrlFromPath(url.pathname);

        if (!targetUrl) {
            logDebug(`无效的代理请求路径: ${url.pathname}`);
            return createResponse('无效的代理请求。路径应为 /proxy/<经过编码的URL>', 400, { 'Cache-Control': 'no-store' });
        }

        if (isBlockedTargetUrl(targetUrl)) {
            return createResponse('禁止访问私有或本地网络地址', 403, { 'Cache-Control': 'no-store' });
        }

        // 测速探针最多读取 2 MiB，不进入常规缓存，流式硬限字节数透传上游响应。
        if (url.searchParams.get('probe') === '1') {
            const range = request.headers.get('Range') || '';
            const rangeEnd = /^bytes=0-(\d+)$/.exec(range);
            if (!rangeEnd || Number(rangeEnd[1]) >= PROBE_MAX_BYTES) {
                return createResponse('无效的测速范围', 400, { 'Cache-Control': 'no-store' });
            }
            const probeHeaders = new Headers({
                'User-Agent': getRandomUserAgent(),
                'Accept': '*/*',
                'Referer': getTargetReferer(targetUrl),
                'Range': range
            });
            const { response: upstream, cleanup } = await safeFetch(targetUrl, probeHeaders, isHead ? 'HEAD' : 'GET');
            const responseHeaders = new Headers({
                'Content-Type': upstream.headers.get('Content-Type') || 'application/octet-stream',
                'Cache-Control': 'no-store'
            });
            const contentRange = upstream.headers.get('Content-Range');
            if (contentRange) responseHeaders.set('Content-Range', contentRange);
            if (isHead) {
                cleanup();
                await upstream.body?.cancel?.().catch(() => {});
                return createResponse(null, upstream.status, responseHeaders);
            }
            const cappedBody = limitStreamBytes(upstream.body, PROBE_MAX_BYTES);
            return createResponse(cappedBody, upstream.status, responseHeaders);
        }

        const rangeHeader = request.headers.get('Range') || '';
        logDebug(`收到代理请求: ${targetUrl}`);

        const cacheKey = await kvCacheKey('proxy_raw', targetUrl);
        const kvNamespace = !rangeHeader && !isHead ? (env.LIBRETV_PROXY_KV || null) : null;

        if (kvNamespace) {
            try {
                const cachedDataJson = await kvNamespace.get(cacheKey);
                if (cachedDataJson) {
                    logDebug(`[缓存命中] 原始内容: ${targetUrl}`);
                    const cachedData = JSON.parse(cachedDataJson);
                    const content = cachedData.body;
                    const cachedFinalUrl = cachedData.finalUrl || targetUrl;
                    let headers = {};
                    try { headers = JSON.parse(cachedData.headers); } catch {}
                    const contentType = headers['content-type'] || headers['Content-Type'] || '';

                    if (isM3u8Content(content, contentType)) {
                        const processedM3u8 = await processM3u8Content(cachedFinalUrl, content, 0, env);
                        return createM3u8Response(processedM3u8);
                    }
                    const cachedHeaders = new Headers(headers);
                    cachedHeaders.delete('content-encoding');
                    cachedHeaders.delete('content-length');
                    cachedHeaders.set(
                        'Cache-Control',
                        isNoStoreContentType(contentType) ? 'no-store' : `private, max-age=${CACHE_TTL}`
                    );
                    return createResponse(content, 200, cachedHeaders);
                }
            } catch (kvError) {
                logDebug(`从 KV 读取或解析缓存失败 (${cacheKey}): ${kvError.message}`);
            }
        }

        const { content, contentType, responseHeaders, isBinary, streamDirectly, status, finalUrl } = await fetchContentWithType(targetUrl, rangeHeader, isHead ? 'HEAD' : 'GET');

        if (!isHead && !rangeHeader && status === 200 && !isBinary && kvNamespace && !isUncacheableInKv(responseHeaders, contentType)) {
            const headersToCache = {};
            const droppedSet = new Set([...DROPPED_HEADERS, 'content-encoding', 'content-length']);
            responseHeaders.forEach((value, key) => {
                const lowerKey = key.toLowerCase();
                if (!droppedSet.has(lowerKey)) {
                    headersToCache[lowerKey] = value;
                }
            });
            const serialized = JSON.stringify({ body: content, finalUrl, headers: JSON.stringify(headersToCache) });
            if (isWithinKvLimit(serialized)) {
                scheduleCacheWrite(
                    kvNamespace.put(cacheKey, serialized, { expirationTtl: CACHE_TTL }),
                    cacheKey
                );
                logDebug(`已将原始内容写入缓存: ${targetUrl}`);
            } else {
                logDebug(`响应体超过 KV 缓存上限，跳过写入: ${targetUrl}`);
            }
        }

        if (!isHead && !isBinary && !streamDirectly && !rangeHeader && isM3u8Content(content, contentType)) {
            logDebug(`内容是 M3U8，开始处理: ${finalUrl}`);
            const processedM3u8 = await processM3u8Content(finalUrl, content, 0, env);
            return createM3u8Response(processedM3u8);
        }

        logDebug(`内容不是 M3U8 (类型: ${contentType})，直接返回: ${finalUrl}`);
        const finalHeaders = new Headers(responseHeaders);
        const shouldNoStore = status !== 200 || Boolean(rangeHeader) || isNoStoreContentType(contentType);
        finalHeaders.set('Cache-Control', shouldNoStore ? 'no-store' : `private, max-age=${CACHE_TTL}`);
        const hasEncoding = finalHeaders.has('content-encoding');
        finalHeaders.delete('Content-Encoding');
        if (!streamDirectly || hasEncoding) {
            finalHeaders.delete('Content-Length');
        }
        return createResponse(content, status, finalHeaders);
    } catch (error) {
        if (error?.status === 403) {
            return createResponse('禁止访问私有或本地网络地址', 403, { 'Cache-Control': 'no-store' });
        }
        if (error?.status === 413) {
            return createResponse('响应内容超过大小限制', 413, { 'Cache-Control': 'no-store' });
        }
        if (error?.status === 502) {
            logDebug(`代理上游请求失败: ${error.message}`);
            return createResponse('上游资源请求失败', 502, { 'Cache-Control': 'no-store' });
        }
        logDebug(`处理代理请求时发生严重错误: ${error.message}`);
        return createResponse('代理处理错误', 500, { 'Cache-Control': 'no-store' });
    }
}
