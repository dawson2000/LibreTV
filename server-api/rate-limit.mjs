// 零依赖跨运行时滑窗限流模块：不使用 node:* 内置模块，兼容 Node 20+ 与 Cloudflare Workers。

export function pruneWindow(timestamps, windowMs, now = Date.now()) {
  if (!Array.isArray(timestamps) || timestamps.length === 0) return [];
  const cutoff = now - windowMs;
  if (timestamps.every(ts => typeof ts === 'number' && Number.isFinite(ts) && ts > cutoff)) {
    return timestamps;
  }
  return timestamps.filter(ts => typeof ts === 'number' && Number.isFinite(ts) && ts > cutoff);
}

export function getRetryAfterSeconds(timestamps, windowMs, now = Date.now()) {
  const oldest = Array.isArray(timestamps) && timestamps.length > 0 ? timestamps[0] : now;
  return Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
}

export function createRateLimiter({ windowMs, max, maxEntries = 10000 }) {
  const buckets = new Map();
  const targetSize = maxEntries > 1 ? Math.min(maxEntries - 1, Math.floor(maxEntries * 0.9)) : 0;

  function getActiveTimestamps(key, now) {
    const timestamps = buckets.get(key);
    if (!timestamps || timestamps.length === 0) return [];
    if (now - timestamps[timestamps.length - 1] >= windowMs) {
      buckets.delete(key);
      return [];
    }
    if (now - timestamps[0] < windowMs) {
      return timestamps;
    }
    const active = pruneWindow(timestamps, windowMs, now);
    if (active.length === 0) {
      buckets.delete(key);
      return [];
    }
    buckets.set(key, active);
    return active;
  }

  function pruneBuckets(now) {
    // 第一遍：优先清理已过期桶，避免扫描后再无谓驱逐有效记录
    for (const [key, timestamps] of buckets) {
      if (timestamps.length === 0 || now - timestamps[timestamps.length - 1] >= windowMs) {
        buckets.delete(key);
      } else if (now - timestamps[0] >= windowMs) {
        const active = pruneWindow(timestamps, windowMs, now);
        if (active.length === 0) buckets.delete(key);
        else buckets.set(key, active);
      }
    }

    if (buckets.size < maxEntries) {
      return;
    }

    // 第二遍：批量驱逐至 targetSize（摊还 O(1)），优先淘汰未触发锁定的低频 IP，保留已锁定的攻击者 IP
    for (const [key, timestamps] of buckets) {
      if (buckets.size <= targetSize) break;
      if (timestamps.length < max) {
        buckets.delete(key);
      }
    }

    // 仅当全部桶均处于锁定状态且仍超出水位时，按最旧顺序驱逐以保证内存有界
    while (buckets.size > targetSize) {
      const oldestKey = buckets.keys().next().value;
      buckets.delete(oldestKey);
    }
  }

  function formatState(timestamps, now) {
    const blocked = timestamps.length >= max;
    const retryAfter = blocked ? getRetryAfterSeconds(timestamps, windowMs, now) : 0;
    return { blocked, count: timestamps.length, retryAfter, timestamps };
  }

  return {
    check(key, now = Date.now()) {
      const timestamps = getActiveTimestamps(key, now);
      return formatState(timestamps, now);
    },
    sync(key, timestamps, now = Date.now()) {
      const fresh = pruneWindow(timestamps, windowMs, now);
      if (fresh.length === 0) {
        buckets.delete(key);
        return formatState([], now);
      }
      if (!buckets.has(key) && buckets.size >= maxEntries) {
        pruneBuckets(now);
      }
      const stored = [...fresh];
      buckets.delete(key);
      buckets.set(key, stored);
      return formatState(stored, now);
    },
    record(key, now = Date.now(), { seedTimestamps, cap = false } = {}) {
      if (!buckets.has(key) && buckets.size >= maxEntries) {
        pruneBuckets(now);
      }
      const live = getActiveTimestamps(key, now);
      const seeded = seedTimestamps ? pruneWindow(seedTimestamps, windowMs, now) : [];
      const base = live.length >= seeded.length ? [...live] : [...seeded];
      base.push(now);
      const stored = cap ? base.slice(-max) : base;
      buckets.delete(key);
      buckets.set(key, stored);
      return formatState(stored, now);
    },
    consume(key, now = Date.now()) {
      const state = this.check(key, now);
      if (state.blocked) return state;
      const recorded = this.record(key, now);
      return { blocked: false, count: recorded.count, retryAfter: 0, timestamps: recorded.timestamps };
    },
    reset(key) {
      buckets.delete(key);
    }
  };
}
