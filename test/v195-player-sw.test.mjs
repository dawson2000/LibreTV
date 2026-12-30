import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';

const rootDir = path.resolve(import.meta.dirname, '..');
const read = file => readFile(path.join(rootDir, file), 'utf8');

test('v1.9.5 #126.11 service-worker slims precache, tolerates single install failure, and avoids cross-version JS/CSS fallback', async () => {
  const versionTxt = (await read('VERSION.txt')).trim();
  const swSource = await read('service-worker.js');
  assert.match(swSource, new RegExp(`^const APP_VERSION = '${versionTxt}';`, 'm'));

  const listeners = new Map();
  const stores = new Map();
  const getStore = name => {
    if (!stores.has(name)) stores.set(name, new Map());
    return stores.get(name);
  };
  const added = [];
  let failOnce = '/image/logo-black.png';
  let skipWaitingCalled = false;
  let fetchHandler = async () => { throw new Error('offline'); };

  const caches = {
    async open(name) {
      const store = getStore(name);
      return {
        async addAll(urls) {
          for (const url of urls) {
            if (url === failOnce) throw new Error(`transient 500 for ${url}`);
          }
          for (const url of urls) {
            added.push(url);
            store.set(url, new Response(`cached:${url}`, { status: 200 }));
          }
        },
        async add(url) {
          if (url === failOnce) {
            failOnce = '';
            throw new Error(`failed ${url}`);
          }
          added.push(url);
          store.set(url, new Response(`cached:${url}`, { status: 200 }));
        },
        async match(key) {
          const k = typeof key === 'string' ? key : key.url;
          const hit = store.get(k) || store.get(new URL(k, 'https://tv.example').pathname);
          return hit ? hit.clone() : undefined;
        },
        async put(key, response) {
          const k = typeof key === 'string' ? key : key.url;
          store.set(k, response.clone());
        }
      };
    },
    async keys() { return [...stores.keys()]; },
    async delete(name) { return stores.delete(name); }
  };

  const sandbox = {
    URL,
    Set,
    Response,
    caches,
    console,
    fetch: (req) => fetchHandler(req),
    self: {
      location: { origin: 'https://tv.example' },
      addEventListener(type, fn) { listeners.set(type, fn); },
      skipWaiting() { skipWaitingCalled = true; },
      clients: { claim() {} }
    }
  };
  vm.runInNewContext(swSource, sandbox);

  // APP_SHELL_ASSETS only contains the 6 offline + static brand assets
  const precacheList = swSource.match(/const APP_SHELL_ASSETS = \[([\s\S]*?)\];/)?.[1] || '';
  assert.doesNotMatch(precacheList, /\/js\/|\/css\//);
  assert.match(precacheList, /OFFLINE_URL/);
  for (const asset of ['/manifest.json', '/image/logo.png', '/image/logo-black.png', '/image/icon-192.png', '/image/icon-512-maskable.png']) {
    assert.ok(precacheList.includes(`'${asset}'`), `missing precache asset ${asset}`);
  }

  // Install survives a single failing asset and still caches /offline.html
  let installPromise;
  listeners.get('install')({ waitUntil: p => { installPromise = p; } });
  await installPromise;
  assert.equal(skipWaitingCalled, true);
  const shellStore = getStore(`libretv-shell-${versionTxt}`);
  assert.ok(shellStore.has('/offline.html'));
  assert.ok(shellStore.has('/manifest.json'));
  assert.ok(shellStore.has('/image/icon-192.png'));

  const dispatchFetch = (url, mode = 'cors') => {
    let responsePromise;
    listeners.get('fetch')({
      request: { url, method: 'GET', mode, destination: '' },
      respondWith: p => { responsePromise = p; }
    });
    return responsePromise;
  };

  // Seed a stale cached JS/CSS entry in APP_SHELL_CACHE to prove networkFirst never falls back to it
  shellStore.set('https://tv.example/js/player.js', new Response('stale-js', { status: 200 }));
  shellStore.set('https://tv.example/css/player.css', new Response('stale-css', { status: 200 }));

  const jsRes = await dispatchFetch('https://tv.example/js/player.js');
  assert.equal(jsRes.type, 'error', 'failed versioned JS must not silently fall back to cached copy');
  const cssRes = await dispatchFetch('https://tv.example/css/player.css');
  assert.equal(cssRes.type, 'error', 'failed versioned CSS must not silently fall back to cached copy');

  // Online fetch for versioned JS must NOT write into SW cache
  shellStore.delete('https://tv.example/js/player.js');
  fetchHandler = async () => new Response('fresh-js', { status: 200, headers: { 'Content-Type': 'application/javascript' } });
  const freshJs = await dispatchFetch('https://tv.example/js/player.js');
  assert.equal(await freshJs.text(), 'fresh-js');
  assert.equal(shellStore.has('https://tv.example/js/player.js'), false);

  // Offline navigation falls back to /offline.html
  fetchHandler = async () => { throw new Error('offline'); };
  for (const page of ['https://tv.example/player.html', 'https://tv.example/about.html']) {
    const navRes = await dispatchFetch(page, 'navigate');
    assert.equal(await navRes.text(), 'cached:/offline.html');
  }

  // Non-versioned static manifest.json still falls back to APP_SHELL_CACHE offline
  const manifestRes = await dispatchFetch('https://tv.example/manifest.json');
  assert.equal(await manifestRes.text(), 'cached:/manifest.json');
});

test('v1.9.5 #126.3 watch.js avoids double-decoding returnUrl/back and normalizes back param', async () => {
  const watchSource = await read('js/watch.js');

  async function runWatch(search, referrer = '') {
    let replacedUrl = '';
    let metaContent = '';
    const storage = new Map();
    const sandbox = {
      URL,
      URLSearchParams,
      window: {
        location: { origin: 'https://tv.example', search, replace(url) { replacedUrl = url; } }
      },
      document: {
        referrer,
        querySelector() {
          return { set content(v) { metaContent = v; }, get content() { return metaContent; } };
        }
      },
      localStorage: {
        getItem: k => storage.get(k) ?? null,
        setItem: (k, v) => storage.set(k, String(v))
      }
    };
    vm.runInNewContext(watchSource, sandbox);
    return { replacedUrl: new URL(replacedUrl), storage };
  }

  // Single-encoded query containing %26, %2F, and literal % (%25)
  const single = await runWatch('?title=Demo&returnUrl=' + encodeURIComponent('/?s=a%26b&path=x%2Fy&p=100%'));
  assert.equal(single.replacedUrl.searchParams.get('returnUrl'), 'https://tv.example/?s=a%26b&path=x%2Fy&p=100%');
  assert.equal(single.replacedUrl.searchParams.has('back'), false);

  // Double-encoded https%3A... returnUrl
  const doubleAbs = await runWatch('?returnUrl=' + encodeURIComponent(encodeURIComponent('https://tv.example/s=matrix?a=1&b=2')));
  assert.equal(doubleAbs.replacedUrl.searchParams.get('returnUrl'), 'https://tv.example/s=matrix?a=1&b=2');

  // Double-encoded %2F... back param is normalized into returnUrl and deleted
  const doubleBack = await runWatch('?back=' + encodeURIComponent(encodeURIComponent('/?s=foo&bar=baz')));
  assert.equal(doubleBack.replacedUrl.searchParams.get('returnUrl'), 'https://tv.example/?s=foo&bar=baz');
  assert.equal(doubleBack.replacedUrl.searchParams.has('back'), false);

  // Malformed double-encoded prefix safely resets to '/'
  const malformed = await runWatch('?back=' + encodeURIComponent('%2F%E0%A4%A'));
  assert.equal(malformed.replacedUrl.searchParams.get('returnUrl'), 'https://tv.example/');
  assert.equal(malformed.replacedUrl.searchParams.has('back'), false);

  // Cross-origin back param is rejected to '/'
  const external = await runWatch('?back=' + encodeURIComponent('https://evil.example/phish'));
  assert.equal(external.replacedUrl.searchParams.get('returnUrl'), '/');
});

test('v1.9.5 #126.7 & #126.12 dead lock controls and unused player artifacts are removed', async () => {
  const [playerHtml, playerJs, playerCss] = await Promise.all([
    read('player.html'),
    read('js/player.js'),
    read('css/player.css')
  ]);

  assert.doesNotMatch(playerHtml, /lockToggle|lockIcon|toggleControlsLock/);
  assert.doesNotMatch(playerJs, /\bcontrolsLocked\b|\btoggleControlsLock\b|\bcurrentPlayingId\b|\bcurrentPlayingSource\b|\bcloseEmbeddedPlayback\b|player-loading-container/);
  assert.doesNotMatch(playerCss, /\.player-loading-container\b/);
});

test('v1.9.5 #126.8 video-enhance checkPerformance skips redundant DPR step-down on DPR=1 devices', async () => {
  const enhanceSource = await read('js/video-enhance.js');

  async function runDropScenario(dpr) {
    let intervalFn = null;
    let frameIndex = 0;
    const notifications = [];
    const gl = {
      VERTEX_SHADER: 1,
      FRAGMENT_SHADER: 2,
      COMPILE_STATUS: 3,
      LINK_STATUS: 4,
      ARRAY_BUFFER: 5,
      STATIC_DRAW: 6,
      FLOAT: 7,
      TEXTURE_2D: 8,
      LINEAR: 9,
      NEAREST: 10,
      TEXTURE_MIN_FILTER: 11,
      TEXTURE_MAG_FILTER: 12,
      TEXTURE_WRAP_S: 13,
      TEXTURE_WRAP_T: 14,
      CLAMP_TO_EDGE: 15,
      RGBA8: 16,
      RGBA: 17,
      UNSIGNED_BYTE: 18,
      FRAMEBUFFER: 19,
      COLOR_ATTACHMENT0: 20,
      TRIANGLES: 21,
      createShader: () => ({}),
      shaderSource() {},
      compileShader() {},
      getShaderParameter: () => true,
      getShaderInfoLog: () => '',
      deleteShader() {},
      createProgram: () => ({}),
      attachShader() {},
      bindAttribLocation() {},
      linkProgram() {},
      getProgramParameter: () => true,
      getProgramInfoLog: () => '',
      deleteProgram() {},
      getUniformLocation: () => ({}),
      createBuffer: () => ({}),
      bindBuffer() {},
      bufferData() {},
      enableVertexAttribArray() {},
      vertexAttribPointer() {},
      createTexture: () => ({}),
      bindTexture() {},
      texParameteri() {},
      texImage2D() {},
      texSubImage2D() {},
      createFramebuffer: () => ({}),
      bindFramebuffer() {},
      framebufferTexture2D() {},
      viewport() {},
      useProgram() {},
      activeTexture() {},
      uniform1i() {},
      uniform1f() {},
      uniform2f() {},
      drawArrays() {},
      readPixels() {},
      getExtension: () => null
    };
    const makeCanvas = () => ({
      className: '',
      style: {},
      width: 0,
      height: 0,
      hidden: true,
      setAttribute() {},
      addEventListener() {},
      remove() {},
      replaceWith() {},
      getContext: type => type === 'webgl2' ? gl : null
    });
    const host = {
      clientWidth: 1280,
      clientHeight: 720,
      classList: { toggle() {}, remove() {} }
    };
    const video = {
      videoWidth: 1280,
      videoHeight: 720,
      readyState: 4,
      paused: false,
      style: {},
      after() {},
      addEventListener() {},
      removeEventListener() {},
      getVideoPlaybackQuality() {
        frameIndex += 1;
        return { totalVideoFrames: frameIndex * 60, droppedVideoFrames: frameIndex * 30 };
      }
    };
    const sandbox = {
      window: { devicePixelRatio: dpr, addEventListener() {}, removeEventListener() {} },
      document: { createElement: () => makeCanvas() },
      localStorage: { getItem: () => null, setItem() {} },
      console,
      performance: { now: () => 1000 },
      requestAnimationFrame: () => 1,
      cancelAnimationFrame() {},
      setInterval: fn => { intervalFn = fn; return 7; },
      clearInterval() { intervalFn = null; }
    };
    vm.runInNewContext(enhanceSource, sandbox);
    const enhancer = sandbox.window.VideoEnhance.create({
      host,
      video,
      notify: msg => notifications.push(msg)
    });
    enhancer.setMode('standard', { remember: false });
    // First tick records baseline quality, second tick sees 30/60 dropped frames
    intervalFn();
    intervalFn();
    const afterFirstDrop = enhancer.mode;
    if (enhancer.mode !== 'off') intervalFn();
    const afterSecondDrop = enhancer.mode;
    return { afterFirstDrop, afterSecondDrop, notifications };
  }

  const dpr1 = await runDropScenario(1);
  assert.equal(dpr1.afterFirstDrop, 'off', 'DPR=1 must disable immediately without wasting 4s lowering maxDpr');
  assert.deepEqual(dpr1.notifications, ['设备性能不足，已关闭画质增强']);

  const dpr2 = await runDropScenario(2);
  assert.equal(dpr2.afterFirstDrop, 'standard', 'DPR=2 steps maxDpr down to 1 first');
  assert.equal(dpr2.afterSecondDrop, 'off', 'DPR=2 disables on the next dropped-frame window');
});

test('v1.9.5 #126.12 SourceUtils unification, rank() single-read, probePlayableUrl validation & disabledSourceIds', async () => {
  const [configSrc, healthSrc, speedSrc, enhSrc, adSrc, recSrc] = await Promise.all([
    read('js/config.js'),
    read('js/source-health.js'),
    read('js/source-speed.js'),
    read('js/player-enhancements.js'),
    read('js/hls-ad-filter.js'),
    read('js/player-recommendations.js')
  ]);

  const storage = new Map();
  const readCounts = new Map();
  let fetchImpl = async () => new Response('#EXTM3U\n#EXTINF:6,\nseg.ts\n', {
    status: 200,
    headers: { 'Content-Type': 'application/vnd.apple.mpegurl' }
  });

  const sandbox = {
    URL,
    URLSearchParams,
    AbortController,
    DOMException,
    TextDecoder,
    performance,
    setTimeout,
    clearTimeout,
    console,
    navigator: { onLine: true, connection: {} },
    location: { origin: 'https://tv.example', search: '' },
    document: { readyState: 'loading', addEventListener() {}, getElementById: () => null, querySelectorAll: () => [] },
    localStorage: {
      getItem(k) {
        readCounts.set(k, (readCounts.get(k) || 0) + 1);
        return storage.get(k) ?? null;
      },
      setItem: (k, v) => storage.set(k, String(v))
    },
    fetch: (url, opts) => fetchImpl(url, opts),
    searchByAPIAndKeyWord: async () => [{ vod_id: '1', vod_name: 'Demo' }],
    handleApiRequest: async () => JSON.stringify({ code: 200, episodes: ['https://cdn.example/master.m3u8'] })
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(configSrc, sandbox);
  sandbox.window.API_SITES = Object.fromEntries(Array.from({ length: 8 }, (_, i) => [`s${i}`, { name: `S${i}`, api: `https://s${i}.example/api` }]));
  vm.runInContext(healthSrc, sandbox);

  // SourceUtils exports parseProxyUrl & linkSignals alongside existing config.js helpers
  assert.equal(typeof sandbox.window.SourceUtils.mapWithConcurrency, 'function');
  assert.equal(typeof sandbox.window.SourceUtils.parseProxyUrl, 'function');
  assert.equal(typeof sandbox.window.SourceUtils.linkSignals, 'function');

  // parseProxyUrl edge cases
  assert.equal(
    sandbox.window.SourceUtils.parseProxyUrl('/proxy/https%3A%2F%2Fcdn.example%2Fv.m3u8%3Fk%3D1').targetUrl,
    'https://cdn.example/v.m3u8?k=1'
  );
  assert.equal(
    sandbox.window.SourceUtils.parseProxyUrl('https://other.example/proxy/https%3A%2F%2Fcdn.example%2Fv.m3u8'),
    null
  );
  assert.equal(sandbox.window.SourceUtils.parseProxyUrl('/proxy/'), null);
  assert.equal(sandbox.window.SourceUtils.parseProxyUrl('/proxy/%E0%A4%A'), null);

  // Consumers delegate to window.SourceUtils when present
  let parseCalls = 0;
  let linkCalls = 0;
  const origParse = sandbox.window.SourceUtils.parseProxyUrl;
  const origLink = sandbox.window.SourceUtils.linkSignals;
  sandbox.window.SourceUtils.parseProxyUrl = (...args) => { parseCalls++; return origParse(...args); };
  sandbox.window.SourceUtils.linkSignals = (...args) => { linkCalls++; return origLink(...args); };

  vm.runInContext(speedSrc, sandbox);
  vm.runInContext(enhSrc, sandbox);
  vm.runInContext(adSrc, sandbox);
  vm.runInContext(recSrc, sandbox);

  sandbox.window.PlayerUrlUtils.parseProxyUrl('/proxy/https%3A%2F%2Fcdn.example%2Fa.m3u8');
  assert.equal(parseCalls, 1);

  const g = sandbox.window.SourceSpeed.linkSignals(null, 500);
  g.dispose();
  assert.equal(linkCalls, 1);

  sandbox.window.HlsAdFilter.filterPlaylist(
    '#EXTM3U\n#EXTINF:6,\n/proxy/https%3A%2F%2Fcdn.example%2F01.ts\n#EXT-X-DISCONTINUITY\n#EXTINF:6,\n/proxy/https%3A%2F%2Fad.example%2F02.ts\n'
  );
  assert.ok(parseCalls >= 3, 'hls-ad-filter should delegate proxy unwrapping to SourceUtils.parseProxyUrl');

  // Restore originals and verify linkSignals abort/timeout behavior
  sandbox.window.SourceUtils.parseProxyUrl = origParse;
  sandbox.window.SourceUtils.linkSignals = origLink;
  const outer = new AbortController();
  const linked = sandbox.window.SourceUtils.linkSignals(outer.signal, 5000);
  outer.abort();
  assert.equal(linked.signal.aborted, true);
  assert.equal(linked.timedOut(), false);
  linked.dispose();

  // Standalone source-speed.js rejects malformed /proxy/%ZZ without throwing URIError
  const standaloneSpeedSandbox = {
    window: { ProxyAuth: { addAuthToProxyUrl: async url => url } },
    URL, AbortController, DOMException, TextDecoder, performance, setTimeout, clearTimeout,
    fetch: async () => new Response('#EXTM3U\n#EXTINF:6,\n/proxy/%ZZ\n', {
      status: 200,
      headers: { 'Content-Type': 'application/vnd.apple.mpegurl' }
    })
  };
  vm.runInNewContext(speedSrc, standaloneSpeedSandbox);
  await assert.rejects(
    () => standaloneSpeedSandbox.window.SourceSpeed.probeEpisodeUrl('https://cdn.example/bad.m3u8'),
    /播放链接无效/
  );

  // rank() reads history and benchmark localStorage entries once each across 8 sources
  storage.set('sourceHealthHistoryV1', JSON.stringify({
    s0: [{ day: '2026-12-30', status: 'ok', latencyMs: 100 }],
    s3: [{ day: '2026-12-30', status: 'ok', latencyMs: 20 }]
  }));
  storage.set('sourceBenchmarkV1', JSON.stringify({
    results: { s3: { ok: true, kbps: 4000 }, s0: { ok: true, kbps: 500 } }
  }));
  readCounts.clear();
  const ranked = sandbox.window.SourceAutopilot.rank(['s0', 's1', 's2', 's3', 's4', 's5', 's6', 's7']);
  assert.equal(ranked[0], 's3');
  assert.equal(readCounts.get('sourceHealthHistoryV1'), 1);
  assert.equal(readCounts.get('sourceBenchmarkV1'), 1);

  // probePlayableUrl rejects HTML/JSON error pages, invalid m3u8, non-media mp4; accepts valid m3u8/mp4
  const probeStatus = async (res, sourceId = 's0') => {
    fetchImpl = async () => res;
    const report = await sandbox.window.probeSourceHealth(sourceId);
    return report.playableOk;
  };
  assert.equal(await probeStatus(new Response('<html>err</html>', { status: 200, headers: { 'Content-Type': 'text/html' } })), false);
  assert.equal(await probeStatus(new Response('{"error":1}', { status: 200, headers: { 'Content-Type': 'application/json' } })), false);
  assert.equal(await probeStatus(new Response('<!doctype html><html>err</html>', { status: 200, headers: { 'Content-Type': 'text/plain' } })), false);
  assert.equal(await probeStatus(new Response('not a playlist', { status: 200, headers: { 'Content-Type': 'application/vnd.apple.mpegurl' } })), false);
  assert.equal(await probeStatus(new Response('\uFEFF  #EXTM3U\n#EXTINF:6,\nseg.ts\n', { status: 200, headers: { 'Content-Type': 'text/plain' } })), true);

  sandbox.handleApiRequest = async () => JSON.stringify({ code: 200, episodes: ['https://cdn.example/video.mp4'] });
  assert.equal(await probeStatus(new Response('plain error', { status: 200, headers: { 'Content-Type': 'text/plain' } })), false);
  assert.equal(await probeStatus(new Response(new Uint8Array([0, 0, 0, 24]), { status: 200, headers: { 'Content-Type': 'video/mp4' } })), true);

  // disabledSourceIds compatibility field remains []
  const report = await sandbox.window.runSourceHealthCheck(['s0']);
  assert.deepEqual(Array.from(report.disabledSourceIds), []);

  // player-recommendations.js prefers SourceUtils.linkSignals over SourceSpeed.linkSignals
  assert.match(recSrc, /window\.SourceUtils\?\.linkSignals \|\| window\.SourceSpeed\?\.linkSignals/);
});
