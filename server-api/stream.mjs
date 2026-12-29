// 播放列表：挑清晰度、去广告、把相对地址改成完整地址。
import { HlsAdFilter } from './shared.mjs';

const TIMEOUT = 4000;
const isUri = line => line && !line.startsWith('#');

function variantsOf(body, baseUrl) {
  const lines = body.split(/\r?\n/).map(line => line.trim());
  const variants = [];
  lines.forEach((line, i) => {
    if (!line.startsWith('#EXT-X-STREAM-INF')) return;
    const uri = lines.slice(i + 1).find(isUri);
    if (!uri) return;
    let url;
    try {
      url = new URL(uri, baseUrl).href;
    } catch {
      return;
    }
    variants.push({
      url,
      height: Number(/RESOLUTION=\d+x(\d+)/i.exec(line)?.[1]) || null,
      bandwidth: Number(/[:,]BANDWIDTH=(\d+)/i.exec(line)?.[1]) || 0
    });
  });
  return variants;
}

// 不超过 maxHeight 的里面最清晰的；全都超过就取最低的
export function pickVariant(variants, maxHeight) {
  const best = [...variants].sort((a, b) => (b.height || 0) - (a.height || 0) || b.bandwidth - a.bandwidth);
  if (!maxHeight) return best[0];
  return best.find(variant => !variant.height || variant.height <= maxHeight) || best.at(-1);
}

function tryResolveUrl(uri, baseUrl) {
  try {
    return new URL(uri, baseUrl).href;
  } catch {
    return null;
  }
}

export function absolutize(body, baseUrl) {
  return body.split(/\r?\n/).map(raw => {
    const line = raw.trim();
    if (!line) return line;
    if (isUri(line)) return tryResolveUrl(line, baseUrl) ?? line;
    return line.replace(/URI="([^"]+)"/gi, (all, uri) => {
      if (/^data:/i.test(uri.trim())) return all;
      const resolved = tryResolveUrl(uri, baseUrl);
      return resolved ? `URI="${resolved}"` : all;
    });
  }).join('\n');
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
  const seconds = [...filtered.content.matchAll(/#EXTINF:([\d.]+)/g)].reduce((sum, match) => sum + Number(match[1]), 0);
  if (!(seconds > 0)) throw new Error('播放列表里没有视频');
  return { content: absolutize(filtered.content, current.url), height, seconds: Math.round(seconds), adSeconds: Math.round(filtered.removedSeconds) };
}
