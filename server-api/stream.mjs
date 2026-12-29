// 播放列表：挑清晰度、去广告、把相对地址改成完整地址。
import { HlsAdFilter } from './shared.mjs';

const TIMEOUT = 4000;
const ALLOWED_URI_PROTOCOLS = new Set(['http:', 'https:']);
const isUri = line => line && !line.startsWith('#');

function hasDisallowedScheme(uri) {
  const cleaned = String(uri || '').replace(/[\u0000-\u0020]+/g, '');
  const match = /^([a-z][a-z0-9+.-]*):/i.exec(cleaned);
  if (!match) return false;
  return !ALLOWED_URI_PROTOCOLS.has(`${match[1].toLowerCase()}:`);
}

function resolveHttpUrl(uri, baseUrl) {
  if (hasDisallowedScheme(uri)) {
    return { href: null, disallowed: true };
  }
  try {
    const parsed = new URL(uri, baseUrl);
    if (!ALLOWED_URI_PROTOCOLS.has(parsed.protocol)) {
      return { href: null, disallowed: true };
    }
    return { href: parsed.href, disallowed: false };
  } catch {
    return { href: null, disallowed: false };
  }
}

function tryResolveUrl(uri, baseUrl) {
  return resolveHttpUrl(uri, baseUrl).href;
}

function variantsOf(body, baseUrl) {
  const lines = body.split(/\r?\n/).map(line => line.trim());
  const variants = [];
  lines.forEach((line, i) => {
    if (!line.startsWith('#EXT-X-STREAM-INF')) return;
    const uri = lines.slice(i + 1).find(isUri);
    if (!uri) return;
    const url = tryResolveUrl(uri, baseUrl);
    if (!url) return;
    variants.push({
      url,
      height: Number(/[:,]RESOLUTION=\d+x(\d+)/i.exec(line)?.[1]) || null,
      bandwidth: Number(/[:,]BANDWIDTH=(\d+)/i.exec(line)?.[1]) || 0
    });
  });
  return variants;
}

// 优先从带 RESOLUTION 的变体里选：不超过 maxHeight 的里面最清晰的；全都超过就取最低的；均无分辨率时按带宽降序
export function pickVariant(variants, maxHeight) {
  if (!Array.isArray(variants) || !variants.length) return undefined;
  const byQuality = (a, b) => (b.height || 0) - (a.height || 0) || (b.bandwidth || 0) - (a.bandwidth || 0);
  const withResolution = variants.filter(variant => Number(variant?.height) > 0).sort(byQuality);
  if (withResolution.length) {
    if (!maxHeight) return withResolution[0];
    return withResolution.find(variant => variant.height <= maxHeight) || withResolution.at(-1);
  }
  return [...variants].sort(byQuality)[0];
}

export function absolutize(body, baseUrl) {
  const output = [];
  for (const raw of body.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) {
      output.push(line);
      continue;
    }
    if (isUri(line)) {
      const resolved = resolveHttpUrl(line, baseUrl);
      if (resolved.disallowed) {
        while (output.length && /^#(?:EXTINF|EXT-X-BYTERANGE|EXT-X-STREAM-INF)\b/i.test(output[output.length - 1])) {
          output.pop();
        }
        continue;
      }
      output.push(resolved.href ?? line);
      continue;
    }
    let dropLine = false;
    const rewritten = line.replace(/URI="([^"]+)"/gi, (all, uri) => {
      const compact = uri.replace(/[\u0000-\u0020]+/g, '');
      if (/^data:/i.test(compact)) return all;
      const resolved = resolveHttpUrl(uri, baseUrl);
      if (resolved.disallowed) {
        dropLine = true;
        return '';
      }
      return resolved.href ? `URI="${resolved.href}"` : all;
    });
    if (!dropLine) {
      output.push(rewritten);
    }
  }
  return output.join('\n');
}

export async function loadPlaylist(url, maxHeight, fetchText, signal) {
  const get = async target => {
    const result = await fetchText(target, { timeout: TIMEOUT, accept: '*/*', ...(signal ? { signal } : {}) });
    if (!/^\s*#EXTM3U/.test(result.body.replace(/^\uFEFF/, ''))) throw new Error('返回的不是播放列表');
    return { body: result.body.replace(/^\uFEFF/, ''), url: result.url || target };
  };
  let current = await get(url);
  let height = null;
  for (let depth = 0; depth < 3; depth++) {
    const variants = variantsOf(current.body, current.url);
    if (!variants.length) break;
    // 音轨、字幕单独成列表的，只取一条子列表会没有声音，原样交给播放器
    if (/#EXT-X-MEDIA:/.test(current.body)) {
      return { content: absolutize(current.body, current.url), height: pickVariant(variants, maxHeight).height, seconds: null, adSeconds: 0 };
    }
    const variant = pickVariant(variants, maxHeight);
    height = variant.height || height;
    current = await get(variant.url);
  }
  const filtered = HlsAdFilter.filterPlaylist(current.body, current.url);
  const content = absolutize(filtered.content, current.url);
  const seconds = [...content.matchAll(/#EXTINF:([\d.]+)/g)].reduce((sum, match) => sum + Number(match[1]), 0);
  if (!(seconds > 0)) throw new Error('播放列表里没有视频');
  return { content, height, seconds: Math.round(seconds), adSeconds: Math.round(filtered.removedSeconds) };
}
