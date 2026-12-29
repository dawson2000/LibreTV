const APP_VERSION = '202612291335';
const APP_SHELL_CACHE = `libretv-shell-${APP_VERSION}`;
const OFFLINE_URL = '/offline.html';

const DYNAMIC_HTML_PATHS = new Set([
  '/',
  '/index.html',
  '/player.html',
  '/diagnostics.html'
]);

const APP_SHELL_ASSETS = [
  '/cast.html',
  '/watch.html',
  '/about.html',
  OFFLINE_URL,
  '/manifest.json',
  '/css/modals.css',
  '/css/styles.css',
  '/css/index.css',
  '/css/player.css',
  '/css/watch.css',
  '/css/theme.css',
  '/css/tailwind.css',
  '/js/config.js',
  '/js/source-speed.js',
  '/js/quick-play.js',
  '/js/source-availability.js',
  '/js/source-autopilot.js',
  '/js/source-hosts.js',
  '/js/experience.js',
  '/js/player-recommendations.js',
  '/js/mobile-fullscreen.js',
  '/js/episode-context.js',
  '/js/modal-accessibility.js',
  '/js/customer_site.js',
  '/js/ui.js',
  '/js/api.js',
  '/js/douban-filter.js',
  '/js/douban.js',
  '/js/password.js',
  '/js/search.js',
  '/js/search-filter.js',
  '/js/config-manager.js',
  '/js/source-health.js',
  '/js/onboarding.js',
  '/js/app.js',
  '/js/player-errors.js',
  '/js/hls-ad-filter.js',
  '/js/player-enhancements.js',
  '/js/player-stats.js',
  '/js/player-download.js',
  '/js/video-enhance.js',
  '/js/danmaku.js',
  '/js/danmaku-panel.js',
  '/js/player.js',
  '/js/cast-receiver.js',
  '/js/diagnostics.js',
  '/js/watch.js',
  '/js/index-page.js',
  '/js/version-check.js',
  '/js/pwa-register.js',
  '/js/ios-install.js',
  '/js/app-cast.js',
  '/js/source-benchmark.js',
  '/js/tv-mode.js',
  '/js/android-app.js',
  '/libs/sha256.min.js',
  '/libs/hls.min.js',
  '/libs/artplayer.min.js',
  '/libs/artplayer-plugin-danmuku.js',
  '/libs/mux-mp4.min.js',
  '/image/logo.png',
  '/image/logo-black.png',
  '/image/icon-192.png',
  '/image/icon-512-maskable.png'
];

// Optional precache assets whose absence must not block SW installation.
const OPTIONAL_SHELL_ASSETS = new Set([
  '/libs/mux-mp4.min.js'
]);

function isNetworkOnlyRequest(request) {
  const url = new URL(request.url);
  const pathname = url.pathname.toLowerCase();

  return (
    pathname === '/version.txt' ||
    pathname.startsWith('/api/') ||
    pathname.startsWith('/proxy/') ||
    pathname.startsWith('/download/') ||
    pathname.includes('/api.php/') ||
    pathname.endsWith('.m3u8') ||
    pathname.endsWith('.ts') ||
    pathname.endsWith('.m4s') ||
    pathname.endsWith('.mp4') ||
    pathname.endsWith('.webm') ||
    request.destination === 'video' ||
    request.destination === 'audio'
  );
}

// Pages carrying server-injected window.__ENV__ flags must never be served stale from cache.
function isDynamicEnvRequest(request) {
  const pathname = new URL(request.url).pathname.toLowerCase();
  return DYNAMIC_HTML_PATHS.has(pathname) || pathname.startsWith('/s=');
}

// Static HTML pages are cached under their path alone without query strings so parameters are
// not recorded in cache keys. Dynamic __ENV__ HTML routes (/, /index.html, /player.html,
// /diagnostics.html, /s=*) are always network-first with offline.html fallback so injected
// runtime flags are never served stale.
function cacheKeyFor(request) {
  if (request.mode !== 'navigate') return request;
  const url = new URL(request.url);
  return url.origin + url.pathname;
}

async function networkFirst(request) {
  const cache = await caches.open(APP_SHELL_CACHE);
  const key = cacheKeyFor(request);
  const skipCache = isDynamicEnvRequest(request);

  try {
    const response = await fetch(request);
    if (!skipCache && response && response.ok && response.type === 'basic' && !response.redirected) {
      cache.put(key, response.clone()).catch(() => {});
    }
    return response;
  } catch (error) {
    if (!skipCache) {
      const cached = await cache.match(key);
      if (cached) return cached;
    }
    if (request.mode === 'navigate') {
      return (await cache.match(OFFLINE_URL)) || Response.error();
    }
    return Response.error();
  }
}

// Third-party libraries and images are versioned by APP_SHELL_CACHE (APP_VERSION),
// so serve them pure cache-first instead of re-fetching on every request.
// App scripts and styles go network-first: a cached copy from an older release
// must never be combined with freshly fetched HTML.
function isLongLivedAsset(request) {
  const url = new URL(request.url);
  return url.origin === self.location.origin &&
    (url.pathname.startsWith('/libs/') || url.pathname.startsWith('/image/'));
}

async function cacheFirst(request) {
  const cache = await caches.open(APP_SHELL_CACHE);
  const cached = await cache.match(request);
  if (cached) {
    return cached;
  }

  try {
    const response = await fetch(request);
    if (response && response.ok && response.type === 'basic') {
      cache.put(request, response.clone()).catch(() => {});
    }
    return response;
  } catch (error) {
    return Response.error();
  }
}

self.addEventListener('install', event => {
  const coreAssets = APP_SHELL_ASSETS.filter(asset => !OPTIONAL_SHELL_ASSETS.has(asset));
  const optionalAssets = APP_SHELL_ASSETS.filter(asset => OPTIONAL_SHELL_ASSETS.has(asset));
  event.waitUntil(
    caches.open(APP_SHELL_CACHE)
      .then(async cache => {
        await cache.addAll(coreAssets);
        await Promise.allSettled(optionalAssets.map(asset => cache.add(asset)));
      })
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(cacheNames => Promise.all(
        cacheNames
          .filter(cacheName => cacheName.startsWith('libretv-shell-') && cacheName !== APP_SHELL_CACHE)
          .map(cacheName => caches.delete(cacheName))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', event => {
  if (event.request.method !== 'GET' || isNetworkOnlyRequest(event.request)) {
    return;
  }

  // Third-party requests (posters, CDNs) are not part of the app shell.
  if (new URL(event.request.url).origin !== self.location.origin) {
    return;
  }

  if (event.request.mode === 'navigate' || !isLongLivedAsset(event.request)) {
    event.respondWith(networkFirst(event.request));
    return;
  }

  event.respondWith(cacheFirst(event.request));
});
