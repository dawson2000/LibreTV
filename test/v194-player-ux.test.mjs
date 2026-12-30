import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFile } from 'node:fs/promises';

const read = path => readFile(new URL(`../${path}`, import.meta.url), 'utf8');

function makeStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    getItem: key => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => map.set(key, String(value)),
    removeItem: key => map.delete(key),
    map
  };
}

function makeClassList(initial = []) {
  const set = new Set(initial);
  return {
    add: (...names) => names.forEach(n => set.add(n)),
    remove: (...names) => names.forEach(n => set.delete(n)),
    contains: name => set.has(name),
    get values() { return [...set]; }
  };
}

function makeFakeTimers() {
  let nextId = 1;
  let now = 0;
  const timers = new Map();
  return {
    get now() { return now; },
    setTimeout(fn, ms = 0) {
      const id = nextId++;
      timers.set(id, { id, fn, at: now + Math.max(0, ms) });
      return id;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
    advance(ms) {
      const target = now + ms;
      while (true) {
        let earliest = null;
        for (const entry of timers.values()) {
          if (entry.at <= target && (!earliest || entry.at < earliest.at || (entry.at === earliest.at && entry.id < earliest.id))) {
            earliest = entry;
          }
        }
        if (!earliest) break;
        timers.delete(earliest.id);
        now = earliest.at;
        earliest.fn();
      }
      now = target;
    }
  };
}

function makeFakeElement(tag = 'div') {
  const listeners = new Map();
  const children = [];
  const el = {
    tagName: tag.toUpperCase(),
    className: '',
    innerHTML: '',
    textContent: '',
    style: {},
    dataset: {},
    hidden: false,
    src: '',
    currentTime: 0,
    readyState: 0,
    seeking: false,
    parentNode: null,
    classList: makeClassList(),
    children,
    addEventListener(type, fn, opts) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push({ fn, once: Boolean(opts?.once) });
    },
    removeEventListener(type, fn) {
      if (!listeners.has(type)) return;
      listeners.set(type, listeners.get(type).filter(entry => entry.fn !== fn));
    },
    listenerCount(type) {
      return (listeners.get(type) || []).length;
    },
    dispatch(type, event = {}) {
      const list = [...(listeners.get(type) || [])];
      for (const entry of list) {
        if (entry.once) el.removeEventListener(type, entry.fn);
        entry.fn({ target: el, ...event });
      }
    },
    appendChild(child) {
      child.parentNode = el;
      children.push(child);
      return child;
    },
    insertBefore(child, ref) {
      child.parentNode = el;
      const idx = ref ? children.indexOf(ref) : -1;
      if (idx >= 0) children.splice(idx, 0, child);
      else children.push(child);
      return child;
    },
    remove() {
      if (el.parentNode) {
        const idx = el.parentNode.children.indexOf(el);
        if (idx >= 0) el.parentNode.children.splice(idx, 1);
        el.parentNode = null;
      }
    },
    removeAttribute(attr) {
      if (attr === 'src') el.src = '';
    },
    load() {},
    setAttribute(name, val) { el[name] = val; },
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 400, height: 220 }),
    querySelector(selector) {
      if (selector === '.progress-preview-time') return el._timeEl || null;
      if (selector === '.progress-preview-fallback') return el._fallbackEl || null;
      if (selector === '.cast-bar-text') return el._textEl || null;
      if (selector === '.cast-panel-status') return (el._panelStatus ||= makeFakeElement('p'));
      if (selector === '.cast-panel-list') return (el._panelList ||= makeFakeElement('div'));
      if (selector === '.cast-panel-retry') return (el._panelRetry ||= makeFakeElement('button'));
      return null;
    },
    closest() { return null; }
  };
  Object.defineProperty(el, 'className', {
    get: () => el.classList.values.join(' '),
    set: val => {
      for (const old of [...el.classList.values]) el.classList.remove(old);
      String(val || '').split(/\s+/).filter(Boolean).forEach(cls => el.classList.add(cls));
    }
  });
  return el;
}

// ---------------------------------------------------------------------------
// 1. [UX #126.9] js/player.js progress preview debounce, single binding,
//    main-video readiness/buffering guard, loadeddata gate & failure fallback
// ---------------------------------------------------------------------------
test('v1.9.4 player progress preview removes duplicate mousemove, debounces 200ms, respects buffering, and degrades cleanly on failure', async () => {
  const [playerSrc, cssSrc] = await Promise.all([read('js/player.js'), read('css/player.css')]);

  const start = playerSrc.indexOf('function getProgressPreviewTime(');
  const end = playerSrc.indexOf('\n// 初始化页面内容', start);
  assert.ok(start > 0 && end > start, 'preview section must exist in js/player.js');
  const previewCode = playerSrc.slice(start, end);

  assert.match(cssSrc, /\.progress-preview\.is-time-only\s*\{/);
  assert.match(cssSrc, /\.progress-preview\.is-time-only\s+\.progress-preview-fallback\s*\{\s*display:\s*none;/);

  const timers = makeFakeTimers();
  const progressBar = makeFakeElement('div');
  const playerEl = makeFakeElement('div');
  const mainVideo = makeFakeElement('video');
  mainVideo.duration = 120;
  mainVideo.readyState = 4;

  const hlsInstances = [];
  class FakeHls {
    static isSupported() { return true; }
    static DefaultConfig = { loader: function DefaultLoader() {} };
    static Events = { ERROR: 'hlsError' };
    constructor(config) {
      this.config = config;
      this.handlers = new Map();
      this.destroyed = false;
      this.loadedUrl = '';
      hlsInstances.push(this);
    }
    on(event, fn) {
      if (!this.handlers.has(event)) this.handlers.set(event, []);
      this.handlers.get(event).push(fn);
    }
    emit(event, data) {
      for (const fn of this.handlers.get(event) || []) fn(event, data);
    }
    loadSource(url) { this.loadedUrl = url; }
    attachMedia(video) { this.video = video; }
    destroy() { this.destroyed = true; }
  }

  let createdPreviewVideo = null;
  let createdPreviewEl = null;
  const documentMock = {
    querySelector: sel => (sel === '#player .art-control-progress' ? progressBar : null),
    getElementById: id => (id === 'player' ? playerEl : null),
    createElement(tag) {
      const el = makeFakeElement(tag);
      if (tag === 'div') {
        el._timeEl = makeFakeElement('div');
        el._fallbackEl = makeFakeElement('div');
        createdPreviewEl = el;
      } else if (tag === 'video') {
        createdPreviewVideo = el;
      }
      return el;
    }
  };

  const sandbox = {
    console,
    Math,
    Number,
    document: documentMock,
    navigator: { connection: { saveData: false } },
    setTimeout: timers.setTimeout,
    clearTimeout: timers.clearTimeout,
    Hls: FakeHls,
    art: { video: mainVideo, duration: 120, isRotate: false, template: { $player: playerEl } },
    currentVideoUrl: 'https://cdn.example/video.m3u8',
    adFilteringEnabled: false,
    previewVideo: null,
    previewHls: null,
    progressPreviewEl: null,
    progressPreviewCleanup: null,
    progressPreviewSeekTimer: null,
    progressPreviewStartTimer: null,
    progressPreviewDestroyTimer: null,
    progressPreviewVideoCleanup: null,
    progressPreviewFailedUrl: '',
    isM3u8StreamUrl: url => String(url).includes('.m3u8'),
    createPreviewHlsLoader: () => null,
    formatTime: sec => `00:${String(Math.floor(sec)).padStart(2, '0')}`
  };
  vm.createContext(sandbox);
  vm.runInContext(previewCode, sandbox);

  sandbox.setupProgressPreview();

  // No duplicate mousemove binding
  assert.equal(progressBar.listenerCount('pointermove'), 1);
  assert.equal(progressBar.listenerCount('mousemove'), 0);

  // Quick hover + leave before 200ms never starts preview Hls
  progressBar.dispatch('pointermove', { clientX: 100 });
  assert.equal(createdPreviewEl.classList.contains('show'), true);
  assert.equal(createdPreviewEl.classList.contains('is-time-only'), true);
  assert.equal(createdPreviewEl._timeEl.textContent, '00:30');
  timers.advance(150);
  assert.equal(hlsInstances.length, 0);
  progressBar.dispatch('pointerleave');
  timers.advance(500);
  assert.equal(hlsInstances.length, 0);

  // Main video not ready or buffering blocks preview Hls start
  mainVideo.readyState = 1;
  progressBar.dispatch('pointermove', { clientX: 200 });
  timers.advance(250);
  assert.equal(hlsInstances.length, 0, 'must not spawn preview Hls while main video readyState < 2');

  mainVideo.readyState = 4;
  mainVideo.dispatch('waiting');
  progressBar.dispatch('pointermove', { clientX: 200 });
  timers.advance(250);
  assert.equal(hlsInstances.length, 0, 'must not spawn preview Hls while main video is buffering');

  // Once main video resumes and hover persists >= 200ms, create preview Hls without premature .has-video
  mainVideo.dispatch('playing');
  progressBar.dispatch('pointermove', { clientX: 200 });
  timers.advance(199);
  assert.equal(hlsInstances.length, 0);
  timers.advance(1);
  assert.equal(hlsInstances.length, 1);
  assert.equal(createdPreviewEl.classList.contains('has-video'), false, 'must wait for loadeddata before adding .has-video');
  assert.equal(createdPreviewEl.classList.contains('is-time-only'), false);

  // loadeddata reveals video frame
  createdPreviewVideo.dispatch('loadeddata');
  assert.equal(createdPreviewEl.classList.contains('has-video'), true);

  // Fatal HLS error destroys preview Hls immediately and degrades to pure time bubble without retrying same URL
  const firstHls = hlsInstances[0];
  firstHls.emit(FakeHls.Events.ERROR, { fatal: true });
  assert.equal(firstHls.destroyed, true);
  assert.equal(sandbox.previewHls, null);
  assert.equal(sandbox.previewVideo, null);
  assert.equal(createdPreviewEl.classList.contains('has-video'), false);
  assert.equal(createdPreviewEl.classList.contains('is-time-only'), true);

  progressBar.dispatch('pointermove', { clientX: 240 });
  timers.advance(300);
  assert.equal(hlsInstances.length, 1, 'must not recreate failed preview Hls for same URL');
  assert.equal(createdPreviewEl._timeEl.textContent, '00:72');

  // New episode URL resets failure state and tests <video> error degradation
  sandbox.currentVideoUrl = 'https://cdn.example/video2.mp4';
  sandbox.setupProgressPreview();
  progressBar.dispatch('pointermove', { clientX: 100 });
  timers.advance(220);
  assert.ok(createdPreviewVideo);
  assert.equal(createdPreviewEl.classList.contains('has-video'), false);
  createdPreviewVideo.dispatch('error');
  assert.equal(sandbox.previewVideo, null);
  assert.equal(createdPreviewEl.classList.contains('has-video'), false);
  assert.equal(createdPreviewEl.classList.contains('is-time-only'), true);
});

// ---------------------------------------------------------------------------
// 2a. [UX #126.10] js/source-health.js deduplicates benchmark + autopilot
// ---------------------------------------------------------------------------
test('v1.9.4 source-health scheduleAutomatic reuses benchmark results for history and skips redundant autopilot', async () => {
  const [configSrc, healthSrc] = await Promise.all([read('js/config.js'), read('js/source-health.js')]);

  async function runScenario({ initialStore = {}, responses }) {
    const storage = makeStorage(initialStore);
    const queried = [];
    const scheduled = [];
    const apiSites = {
      s1: { name: 'S1', api: 'https://s1.example/api' },
      s2: { name: 'S2', api: 'https://s2.example/api' },
      s3: { name: 'S3', api: 'https://s3.example/api' }
    };
    const sandbox = {
      console,
      URL,
      Date,
      performance: { now: () => Date.now() },
      localStorage: storage,
      navigator: { onLine: true, connection: { saveData: true } },
      document: {
        readyState: 'complete',
        addEventListener() {},
        getElementById: id => (id === 'apiCheckboxes' ? {} : null),
        querySelectorAll: () => []
      },
      setTimeout: (fn, ms) => {
        if (ms === 8000) {
          scheduled.push(fn);
          return scheduled.length;
        }
        return setTimeout(fn, ms);
      },
      clearTimeout,
      AbortController,
      getApiSearchContext: id => (apiSites[id] ? { apiBaseUrl: apiSites[id].api } : null),
      fetchVodApiJson: async url => {
        queried.push(decodeURIComponent(url));
        const host = new URL(url).hostname.split('.')[0];
        return responses(host, decodeURIComponent(url));
      }
    };
    sandbox.window = sandbox;
    vm.createContext(sandbox);
    vm.runInContext(configSrc, sandbox);
    sandbox.window.API_SITES = apiSites;
    sandbox.window.DEFAULT_SELECTED_APIS = ['s1', 's2'];
    vm.runInContext(healthSrc, sandbox);

    assert.equal(scheduled.length, 1);
    scheduled[0]();
    await new Promise(resolve => setTimeout(resolve, 60));
    return { storage, queried };
  }

  // Case A: First-run benchmark completes -> history populated, redundant 阿凡达 autopilot skipped
  const firstRun = await runScenario({
    responses: host => {
      if (host === 's3') return { msg: '暂时不支持搜索', list: [] };
      return { list: [{ vod_id: '1', vod_play_url: '第1集$https://cdn.example/1.m3u8' }] };
    }
  });
  assert.equal(firstRun.queried.some(u => u.includes('阿凡达')), false, 'must skip redundant autopilot after benchmark');
  const firstHistory = JSON.parse(firstRun.storage.getItem('sourceHealthHistoryV1'));
  assert.equal(firstHistory.s1.at(-1).status, 'ok');
  assert.equal(firstHistory.s3.at(-1).status, 'forbidden');
  assert.ok(JSON.parse(firstRun.storage.getItem('sourceAutopilotV1')).lastRunAt > 0);

  // Case B: Recent benchmark (< 7 days) -> no benchmark runs, autopilot runs normally with 阿凡达
  const recentOnly = await runScenario({
    initialStore: {
      sourceBenchmarkV1: JSON.stringify({ at: Date.now() - 60_000, results: {} })
    },
    responses: () => ({ list: [{ vod_id: '1', vod_play_url: '第1集$https://cdn.example/1.m3u8' }] })
  });
  assert.equal(recentOnly.queried.some(u => u.includes('阿凡达')), true, 'autopilot must still run when benchmark is skipped');
  assert.equal(JSON.parse(recentOnly.storage.getItem('sourceHealthHistoryV1')).s1.at(-1).status, 'ok');

  // Case C: Outage benchmark falls back without marking healthy history
  const outageRun = await runScenario({
    responses: () => null
  });
  assert.equal(outageRun.queried.some(u => u.includes('阿凡达')), true, 'outage benchmark must not suppress autopilot fallback');
  assert.equal(outageRun.storage.getItem('sourceHealthHistoryV1'), null);
});

// ---------------------------------------------------------------------------
// 2b. [UX #126.10] js/source-availability.js ranks, caps at 6, and aborts
// ---------------------------------------------------------------------------
test('v1.9.4 source-availability ranks via SourceAutopilot, caps per-card probes at 6, and supports AbortSignal/clearQueue', async () => {
  const [configSrc, availSrc] = await Promise.all([read('js/config.js'), read('js/source-availability.js')]);
  const ids = Array.from({ length: 10 }, (_, i) => `s${i}`);
  const storage = makeStorage({ selectedAPIs: JSON.stringify(ids) });
  const calls = [];
  const signalsSeen = [];
  const listeners = new Map();

  let fetchImpl = async (url, _headers, signal) => {
    const id = new URL(url).hostname.split('.')[0];
    calls.push(id);
    signalsSeen.push(signal);
    return { list: [] };
  };

  const sandbox = {
    console,
    URL,
    AbortController,
    setTimeout,
    clearTimeout,
    localStorage: storage,
    document: { addEventListener() {} },
    window: {
      localStorage: storage,
      addEventListener: (ev, fn) => listeners.set(ev, fn)
    }
  };
  vm.createContext(sandbox);
  vm.runInContext(configSrc, sandbox);
  sandbox.window.DEFAULT_SELECTED_APIS = ids;
  sandbox.window.API_SITES = Object.fromEntries(ids.map(id => [id, { api: `https://${id}.example` }]));
  sandbox.window.getApiSearchContext = id => ({ apiBaseUrl: `https://${id}.example` });
  sandbox.window.SourceAutopilot = {
    rank: list => [...list].reverse() // s9, s8, s7, s6, s5, s4, ...
  };
  sandbox.window.fetchVodApiJson = (...args) => fetchImpl(...args);
  vm.runInContext(availSrc, sandbox);

  const api = sandbox.window.SourceAvailability;
  const missing = await api.check({ title: '冷门片', year: '2026', kind: 'movie' });
  assert.equal(missing, false);
  assert.deepEqual(calls, ['s9', 's8', 's7', 's6', 's5', 's4'], 'must probe ranked order and cap at 6 sources');

  // External AbortController stops in-flight check and prevents caching
  calls.length = 0;
  signalsSeen.length = 0;
  const controller = new AbortController();
  fetchImpl = async (url, _headers, signal) => {
    const id = new URL(url).hostname.split('.')[0];
    calls.push(id);
    signalsSeen.push(signal);
    return new Promise((_resolve, reject) => {
      signal?.addEventListener('abort', () => {
        const err = new Error('aborted');
        err.name = 'AbortError';
        reject(err);
      }, { once: true });
    });
  };
  const startedAbort = Date.now();
  const abortedPromise = api.check({ title: '中止测试片', year: '2026', kind: 'movie', controller });
  await new Promise(resolve => setTimeout(resolve, 15));
  controller.abort();
  assert.equal(await abortedPromise, null);
  assert.ok(Date.now() - startedAbort < 1000, 'external AbortController must abort immediately without waiting for timeout');
  assert.equal(signalsSeen[0]?.aborted, true);
  assert.deepEqual(calls, ['s9']);

  // clearQueue() / pagehide aborts in-flight requests and queued items
  calls.length = 0;
  signalsSeen.length = 0;
  const startedClear = Date.now();
  const p1 = api.check({ title: '队列片1', year: '2026', kind: 'movie' });
  const p2 = api.check({ title: '队列片2', year: '2026', kind: 'movie' });
  await new Promise(resolve => setTimeout(resolve, 15));
  listeners.get('pagehide')?.();
  assert.deepEqual(await Promise.all([p1, p2]), [null, null]);
  assert.ok(Date.now() - startedClear < 1000, 'pagehide/clearQueue must abort immediately without waiting for timeout');
  assert.equal(signalsSeen.every(s => s?.aborted), true);
  assert.equal(storage.getItem('sourceAvailabilityV1')?.includes('队列片1'), false);
});

// ---------------------------------------------------------------------------
// 3. [Bug #125.3a/b] js/app-cast.js local stop fallback, follow serialization
//    and protected same-origin /proxy/ warning
// ---------------------------------------------------------------------------
test('v1.9.4 app-cast forces local disconnect on stop error/timeout, serializes follow(), and warns on protected /proxy/', async () => {
  const castSrc = await read('js/app-cast.js');

  function loadCast({ controlImpl, passwordProtected = false } = {}) {
    const timers = makeFakeTimers();
    const toasts = [];
    const controls = [];
    const anchor = makeFakeElement('div');
    const body = makeFakeElement('body');
    body.appendChild(anchor);
    const sandbox = {
      console,
      URL,
      setTimeout: timers.setTimeout,
      clearTimeout: timers.clearTimeout,
      document: {
        body,
        getElementById: id => (id === 'playerContainer' ? anchor : null),
        createElement: tag => makeFakeElement(tag)
      },
      window: {
        location: { origin: 'https://tv.example', href: 'https://tv.example/player.html' },
        isPasswordProtected: () => passwordProtected,
        showToast: (msg, type) => toasts.push({ msg, type }),
        LibreTVApp: {
          discover() {},
          control(deviceId, action, url, title, seconds) {
            controls.push({ deviceId, action, url, title, seconds });
            controlImpl?.(deviceId, action, url, title, seconds);
          }
        }
      }
    };
    sandbox.window.window = sandbox.window;
    vm.createContext(sandbox);
    vm.runInContext(castSrc, sandbox);
    return { cast: sandbox.window.LibreTVCast, timers, toasts, controls, body };
  }

  // 3a) Stop failure forces local disconnect and shows required message
  const failEnv = loadCast();
  failEnv.cast.open({ url: 'https://cdn.example/ep1.m3u8', title: '第1集' });
  failEnv.cast.onDevices({ devices: [{ id: 'tv1', name: '客厅电视' }] });
  // Trigger castTo via panel click
  const panel = failEnv.body.children.find(el => el.classList.contains('cast-panel-backdrop'));
  const deviceBtn = { dataset: { index: '0' } };
  panel.dispatch('click', { target: { closest: sel => (sel === '.cast-device' ? deviceBtn : null) } });
  assert.equal(failEnv.cast.active, true);
  failEnv.cast.onResult({ action: 'play', ok: true });

  failEnv.cast.stop();
  failEnv.cast.onResult({ action: 'stop', ok: false, error: 'connection refused' });
  assert.equal(failEnv.cast.active, false);
  assert.ok(failEnv.toasts.some(t => t.msg.includes('电视未响应，已在本地断开投屏')));
  assert.equal(failEnv.body.children.some(el => el.classList.contains('cast-bar')), false);

  // 3b) Stop timeout forces local disconnect when TV never calls back
  const timeoutEnv = loadCast();
  timeoutEnv.cast.open({ url: 'https://cdn.example/ep1.m3u8', title: '第1集' });
  timeoutEnv.cast.onDevices({ devices: [{ id: 'tv1', name: '客厅电视' }] });
  const timeoutPanel = timeoutEnv.body.children.find(el => el.classList.contains('cast-panel-backdrop'));
  timeoutPanel.dispatch('click', { target: { closest: sel => (sel === '.cast-device' ? deviceBtn : null) } });
  timeoutEnv.cast.onResult({ action: 'play', ok: true });

  timeoutEnv.cast.stop();
  assert.equal(timeoutEnv.cast.active, true);
  timeoutEnv.timers.advance(5000);
  assert.equal(timeoutEnv.cast.active, false);
  assert.ok(timeoutEnv.toasts.some(t => t.msg.includes('电视未响应，已在本地断开投屏')));

  // 3c) follow() queues and coalesces concurrent episode switches
  const followEnv = loadCast();
  followEnv.cast.open({ url: 'https://cdn.example/ep1.m3u8', title: '第1集' });
  followEnv.cast.onDevices({ devices: [{ id: 'tv1', name: '客厅电视' }] });
  const followPanel = followEnv.body.children.find(el => el.classList.contains('cast-panel-backdrop'));
  followPanel.dispatch('click', { target: { closest: sel => (sel === '.cast-device' ? deviceBtn : null) } });
  followEnv.cast.onResult({ action: 'play', ok: true });

  followEnv.cast.follow({ url: 'https://cdn.example/ep2.m3u8', title: '第2集' });
  followEnv.cast.follow({ url: 'https://cdn.example/ep3.m3u8', title: '第3集' });
  followEnv.cast.follow({ url: 'https://cdn.example/ep4.m3u8', title: '第4集' });
  assert.deepEqual(followEnv.controls.map(c => c.title), ['第1集', '第2集'], 'concurrent follow must wait for in-flight play');

  followEnv.cast.onResult({ action: 'play', ok: true });
  assert.deepEqual(followEnv.controls.map(c => c.title), ['第1集', '第2集', '第4集'], 'must skip ep3 and drain latest ep4');

  // 3d) Protected same-origin /proxy/ URL emits explicit warning
  const proxyEnv = loadCast({ passwordProtected: true });
  proxyEnv.cast.open({ url: '/proxy/https%3A%2F%2Fcdn.example%2Fvideo.m3u8', title: '代理剧' });
  proxyEnv.cast.onDevices({ devices: [{ id: 'tv1', name: '客厅电视' }] });
  const proxyPanel = proxyEnv.body.children.find(el => el.classList.contains('cast-panel-backdrop'));
  proxyPanel.dispatch('click', { target: { closest: sel => (sel === '.cast-device' ? deviceBtn : null) } });
  assert.ok(proxyEnv.toasts.some(t => t.msg.includes('/proxy/') && t.msg.includes('Cookie')));
});

// ---------------------------------------------------------------------------
// 4. [Bug #126.6] js/cast-receiver.js defers seek to loadedmetadata and
//    performs bounded fatal HLS recovery
// ---------------------------------------------------------------------------
test('v1.9.4 cast-receiver defers seek until loadedmetadata and retries fatal HLS network/media errors', async () => {
  const [enhSrc, castSrc] = await Promise.all([read('js/player-enhancements.js'), read('js/cast-receiver.js')]);

  function loadReceiver({ search, readyState = 0, duration = NaN }) {
    const timers = makeFakeTimers();
    const statusEl = { textContent: '' };
    const titleEl = { textContent: '' };
    const videoEl = makeFakeElement('video');
    videoEl.readyState = readyState;
    videoEl.duration = duration;
    videoEl.play = () => Promise.resolve();
    const hlsInstances = [];

    class FakeHls {
      static isSupported() { return true; }
      static Events = {
        MANIFEST_PARSED: 'manifestParsed',
        ERROR: 'error',
        FRAG_LOADED: 'fragLoaded'
      };
      static ErrorTypes = {
        NETWORK_ERROR: 'networkError',
        MEDIA_ERROR: 'mediaError'
      };
      constructor() {
        this.handlers = new Map();
        this.startLoadCalls = 0;
        this.recoverCalls = 0;
        this.swapCalls = 0;
        hlsInstances.push(this);
      }
      on(ev, fn) {
        if (!this.handlers.has(ev)) this.handlers.set(ev, []);
        this.handlers.get(ev).push(fn);
      }
      emit(ev, data) {
        for (const fn of this.handlers.get(ev) || []) fn(ev, data);
      }
      loadSource(url) { this.url = url; }
      attachMedia(v) { this.video = v; }
      startLoad() { this.startLoadCalls++; }
      recoverMediaError() { this.recoverCalls++; }
      swapAudioCodec() { this.swapCalls++; }
      destroy() { this.destroyed = true; }
    }

    const loc = { origin: 'https://tv.example', search };
    const sandbox = {
      URL,
      URLSearchParams,
      console,
      Date: { now: () => timers.now },
      setTimeout: timers.setTimeout,
      clearTimeout: timers.clearTimeout,
      Hls: FakeHls,
      location: loc,
      document: {
        title: '',
        addEventListener() {},
        getElementById: id => (id === 'castVideo' ? videoEl : id === 'castStatus' ? statusEl : id === 'castTitle' ? titleEl : null)
      },
      window: { location: loc, addEventListener() {} }
    };
    vm.createContext(sandbox);
    vm.runInContext(enhSrc, sandbox);
    vm.runInContext(castSrc, sandbox);
    sandbox.window.initCastReceiver();
    return { videoEl, statusEl, hls: hlsInstances[0], timers, FakeHls };
  }

  // Case A: readyState === 0 at MANIFEST_PARSED -> defer seek until loadedmetadata clamps against real duration
  const deferred = loadReceiver({
    search: `?url=${encodeURIComponent('https://cdn.example/stream.m3u8')}&position=120`,
    readyState: 0,
    duration: NaN
  });
  deferred.hls.emit(deferred.FakeHls.Events.MANIFEST_PARSED);
  assert.equal(deferred.videoEl.currentTime, 0, 'must not seek before loadedmetadata when readyState < 1');
  deferred.videoEl.duration = 100;
  deferred.videoEl.readyState = 1;
  deferred.videoEl.dispatch('loadedmetadata');
  assert.equal(deferred.videoEl.currentTime, 98, 'must clamp initial position to duration - 2 on loadedmetadata');

  // Case B: readyState >= 1 at MANIFEST_PARSED -> seek immediately once
  const ready = loadReceiver({
    search: `?url=${encodeURIComponent('https://cdn.example/stream.m3u8')}&position=45`,
    readyState: 1,
    duration: 100
  });
  ready.hls.emit(ready.FakeHls.Events.MANIFEST_PARSED);
  assert.equal(ready.videoEl.currentTime, 45);

  // Case C: bounded fatal NETWORK_ERROR recovery (2 retries then error), and 404 gives up immediately
  const net = loadReceiver({
    search: `?url=${encodeURIComponent('https://cdn.example/stream.m3u8')}`
  });
  net.hls.emit(net.FakeHls.Events.ERROR, { fatal: true, type: 'networkError' });
  assert.match(net.statusEl.textContent, /恢复/);
  net.timers.advance(1000);
  assert.equal(net.hls.startLoadCalls, 1);
  net.hls.emit(net.FakeHls.Events.ERROR, { fatal: true, type: 'networkError' });
  net.timers.advance(2000);
  assert.equal(net.hls.startLoadCalls, 2);
  net.hls.emit(net.FakeHls.Events.ERROR, { fatal: true, type: 'networkError' });
  assert.match(net.statusEl.textContent, /投屏播放失败/);

  const notFound = loadReceiver({
    search: `?url=${encodeURIComponent('https://cdn.example/stream.m3u8')}`
  });
  notFound.hls.emit(notFound.FakeHls.Events.ERROR, { fatal: true, type: 'networkError', response: { code: 404 } });
  notFound.timers.advance(5000);
  assert.equal(notFound.hls.startLoadCalls, 0);
  assert.match(notFound.statusEl.textContent, /投屏播放失败/);

  // Case D: bounded fatal MEDIA_ERROR recovery (recover -> swapAudioCodec+recover -> fail)
  const media = loadReceiver({
    search: `?url=${encodeURIComponent('https://cdn.example/stream.m3u8')}`
  });
  media.hls.emit(media.FakeHls.Events.ERROR, { fatal: true, type: 'mediaError' });
  assert.equal(media.hls.recoverCalls, 1);
  assert.equal(media.hls.swapCalls, 0);
  media.timers.advance(500);
  media.hls.emit(media.FakeHls.Events.ERROR, { fatal: true, type: 'mediaError' });
  assert.equal(media.hls.swapCalls, 1);
  assert.equal(media.hls.recoverCalls, 2);
  media.hls.emit(media.FakeHls.Events.ERROR, { fatal: true, type: 'mediaError' });
  assert.match(media.statusEl.textContent, /投屏播放失败/);
});
