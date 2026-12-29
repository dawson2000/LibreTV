import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import vm from 'node:vm';
import { spawn } from 'node:child_process';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import * as auth from '../server-api/auth.mjs';
import { onRequest as cfMiddleware } from '../functions/_middleware.js';
import { onRequest as cfAuth } from '../functions/api/auth/[[action]].js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function readFile(relPath) {
  return fs.readFile(path.join(ROOT, relPath), 'utf8');
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      server.close(() => resolve(addr.port));
    });
    server.on('error', reject);
  });
}

async function startNodeServer(extraEnv = {}) {
  const port = await getFreePort();
  const child = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
    env: {
      ...process.env,
      HOST: '127.0.0.1',
      PORT: String(port),
      PASSWORD: 'site-password-123',
      SESSION_SECRET: '0123456789abcdef0123456789abcdef',
      DEBUG: 'false',
      ...extraEnv
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let logs = '';
  child.stdout.on('data', chunk => { logs += chunk.toString(); });
  child.stderr.on('data', chunk => { logs += chunk.toString(); });

  const baseUrl = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 60; i++) {
    try {
      const res = await fetch(`${baseUrl}/api/auth/status`);
      if (res.ok) return { baseUrl, child, getLogs: () => logs };
    } catch { /* retry */ }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  child.kill('SIGKILL');
  throw new Error(`server.mjs failed to start: ${logs}`);
}

function createMemoryStorage() {
  const map = new Map();
  return {
    getItem: key => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => { map.set(key, String(value)); },
    removeItem: key => { map.delete(key); },
    dump: () => Object.fromEntries(map.entries())
  };
}

function createFakeElement(id = '', initial = {}) {
  const classes = new Set(initial.classes || []);
  const attrs = new Map();
  const listeners = new Map();
  const el = {
    id,
    textContent: initial.textContent || '',
    innerHTML: initial.innerHTML || '',
    value: initial.value || '',
    disabled: Boolean(initial.disabled),
    hidden: Boolean(initial.hidden),
    dataset: { ...(initial.dataset || {}) },
    style: { ...(initial.style || {}) },
    children: [],
    parentNode: null,
    classList: {
      add: (...names) => names.forEach(n => classes.add(n)),
      remove: (...names) => names.forEach(n => classes.delete(n)),
      contains: name => classes.has(name),
      toggle: name => {
        if (classes.has(name)) { classes.delete(name); return false; }
        classes.add(name); return true;
      }
    },
    setAttribute: (k, v) => { attrs.set(k, String(v)); },
    getAttribute: k => (attrs.has(k) ? attrs.get(k) : null),
    removeAttribute: k => { attrs.delete(k); },
    addEventListener: (type, fn) => {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent: event => {
      const list = listeners.get(event.type) || [];
      for (const fn of list) fn(event);
    },
    querySelector: () => null,
    querySelectorAll: () => [],
    appendChild: child => { child.parentNode = el; el.children.push(child); return child; },
    remove: () => {},
    focus: () => {},
    replaceChildren: () => { el.children = []; },
    get childElementCount() { return el.children.length; }
  };
  return el;
}

async function loadSourceHealthEnv({ fetchVodApiJson }) {
  const storage = createMemoryStorage();
  const button = createFakeElement('sourceBenchmarkButton', { textContent: '一键优选（测速并选上最快的源）' });
  const resultBox = createFakeElement('sourceBenchmarkResult', { hidden: true });
  const undoBtn = createFakeElement('undoBtn');
  resultBox.querySelector = sel => (sel === '.source-benchmark-undo' ? undoBtn : null);
  const toasts = [];
  const docListeners = new Map();

  const elements = new Map([
    ['sourceBenchmarkButton', button],
    ['sourceBenchmarkResult', resultBox]
  ]);

  const sandbox = {
    console,
    Date,
    Math,
    JSON,
    Set,
    Map,
    Array,
    Object,
    String,
    Number,
    Boolean,
    RegExp,
    Error,
    Promise,
    AbortController,
    performance: { now: () => Date.now() },
    setTimeout: (fn, ms) => (ms >= 8000 ? 1 : setTimeout(fn, ms)),
    clearTimeout,
    localStorage: storage,
    navigator: { onLine: true, connection: { saveData: true } },
    API_CONFIG: { search: { path: '?ac=videolist&wd=', headers: {} } },
    API_SITES: {
      s1: { name: '源1', api: 'https://s1.example/api.php' },
      s2: { name: '源2', api: 'https://s2.example/api.php' },
      s3: { name: '源3', api: 'https://s3.example/api.php' }
    },
    DEFAULT_SELECTED_APIS: ['s1'],
    document: {
      readyState: 'complete',
      getElementById: id => elements.get(id) || null,
      querySelectorAll: () => [],
      createElement: tag => createFakeElement(tag),
      addEventListener: (type, fn) => {
        if (!docListeners.has(type)) docListeners.set(type, []);
        docListeners.get(type).push(fn);
      },
      removeEventListener: () => {}
    },
    showToast: (msg, type) => toasts.push({ msg, type }),
    getApiSearchContext: id => ({ apiBaseUrl: sandbox.API_SITES[id]?.api || '' }),
    fetchVodApiJson,
    isPasswordRequired: () => false,
    isPasswordProtected: () => true,
    isPasswordVerified: () => true,
    escapeHtmlAttr: v => String(v ?? '')
  };
  sandbox.window = sandbox;

  const configCode = await readFile('js/config.js');
  const healthCode = await readFile('js/source-health.js');
  vm.runInNewContext(configCode, sandbox);
  sandbox.API_SITES = {
    s1: { name: '源1', api: 'https://s1.example/api.php' },
    s2: { name: '源2', api: 'https://s2.example/api.php' },
    s3: { name: '源3', api: 'https://s3.example/api.php' }
  };
  vm.runInNewContext(healthCode, sandbox);

  return { sandbox, storage, button, resultBox, undoBtn, toasts };
}

test('v1.9.1 css/theme.css styles disabled and busy .lt-btn states', async () => {
  const themeCss = await readFile('css/theme.css');
  assert.match(themeCss, /\.lt-btn:hover:not\(:disabled\):not\(\[aria-busy="true"\]\)/);
  assert.match(themeCss, /\.lt-btn:disabled,\s*\.lt-btn\[aria-busy="true"\][\s\S]*?opacity:\s*0\.6[\s\S]*?cursor:\s*not-allowed/);
});

test('v1.9.1 benchmark button gives immediate feedback, attaches in-flight progress, and undo stops propagation', async () => {
  let resolveFirst;
  const firstGate = new Promise(resolve => { resolveFirst = resolve; });
  const env = await loadSourceHealthEnv({
    fetchVodApiJson: async () => {
      await firstGate;
      return { list: [{ vod_play_url: '第1集$https://cdn.example/video.m3u8' }] };
    }
  });

  // Start background first-run benchmark
  const bgPromise = env.sandbox.SourceBenchmark.optimize({ mode: 'first-run' });
  await Promise.resolve();

  // Click manual button while background benchmark is already running
  const clickListeners = [];
  env.button.addEventListener = (type, fn) => { if (type === 'click') clickListeners.push(fn); };
  const btn = createFakeElement('sourceBenchmarkButton', { textContent: '一键优选（测速并选上最快的源）' });
  const origGet = env.sandbox.document.getElementById;
  env.sandbox.document.getElementById = id => (id === 'sourceBenchmarkButton' ? btn : origGet(id));

  // Re-run button click through fresh load for handler access
  let attachedHandler = null;
  const btnCapture = createFakeElement('sourceBenchmarkButton', { textContent: '一键优选（测速并选上最快的源）' });
  btnCapture.addEventListener = (type, fn) => { if (type === 'click') attachedHandler = fn; };
  const origCaptureGet = env.sandbox.document.getElementById;
  env.sandbox.document.getElementById = id => (id === 'sourceBenchmarkButton' ? btnCapture : origCaptureGet(id));
  vm.runInNewContext(await readFile('js/source-health.js'), env.sandbox);
  assert.ok(attachedHandler);

  // Start a new background benchmark, then click button immediately
  resolveFirst();
  await bgPromise;

  let gate2;
  const secondGate = new Promise(resolve => { gate2 = resolve; });
  env.sandbox.fetchVodApiJson = async () => {
    await secondGate;
    return { list: [{ vod_play_url: '第1集$https://cdn.example/ok.m3u8' }] };
  };

  const bgRun = env.sandbox.SourceBenchmark.optimize({ mode: 'first-run' });
  await new Promise(resolve => setTimeout(resolve, 10));

  const clickPromise = attachedHandler();
  assert.equal(btnCapture.disabled, true);
  assert.equal(btnCapture.getAttribute('aria-busy'), 'true');
  assert.match(btnCapture.textContent, /^正在测速 \d+\/3…$/);

  gate2();
  await Promise.all([bgRun, clickPromise]);

  assert.equal(btnCapture.disabled, false);
  assert.equal(btnCapture.getAttribute('aria-busy'), null);
  assert.equal(btnCapture.textContent, '一键优选（测速并选上最快的源）');
  assert.ok(env.toasts.length >= 1);

  // Undo click must stopPropagation so #settingsPanel stays open
  let stopped = false;
  env.undoBtn.dispatchEvent = () => {};
  const undoListeners = [];
  env.undoBtn.addEventListener = (type, fn) => { if (type === 'click') undoListeners.push(fn); };
  env.sandbox.SourceBenchmark.optimize({ mode: 'manual' });
  await new Promise(resolve => setTimeout(resolve, 10));
  if (undoListeners.length) {
    undoListeners[0]({ stopPropagation: () => { stopped = true; } });
    assert.equal(stopped, true);
  }
});

test('v1.9.1 manual benchmark preempts running autopilot without corrupting history, and unreachable source fails fast', async () => {
  const autopilotSignals = [];
  const callsByHost = new Map();

  const env = await loadSourceHealthEnv({
    fetchVodApiJson: async (url, _headers, signal) => {
      const host = new URL(url).host;
      callsByHost.set(host, (callsByHost.get(host) || 0) + 1);
      if (url.includes(encodeURIComponent('阿凡达'))) {
        autopilotSignals.push(signal);
        return new Promise((_resolve, reject) => {
          signal?.addEventListener('abort', () => {
            const err = new Error('aborted');
            err.name = 'AbortError';
            reject(err);
          }, { once: true });
        });
      }
      // s1 returns null (HTTP error) — must fail fast on query 1
      if (host === 's1.example') return null;
      return { list: [{ vod_play_url: '第1集$https://cdn.example/video.m3u8' }] };
    }
  });

  const autopilotPromise = env.sandbox.SourceAutopilot.run({ force: true });
  await new Promise(resolve => setTimeout(resolve, 15));
  assert.ok(autopilotSignals.length >= 1);

  const manualOutcome = await env.sandbox.SourceBenchmark.optimize({ mode: 'manual' });
  const autopilotOutcome = await autopilotPromise;

  assert.equal(autopilotSignals.every(s => s?.aborted), true);
  assert.equal(autopilotOutcome, null);
  assert.equal(env.storage.getItem('sourceHealthHistoryV1'), null);
  assert.equal(env.storage.getItem('sourceAutopilotV1'), null);
  assert.equal(callsByHost.get('s1.example'), 2); // 1 aborted autopilot call + 1 fast-fail benchmark call (NOT 3 retries)
  assert.equal(manualOutcome.results.s1.ok, false);
  assert.equal(manualOutcome.results.s1.reason, '无法访问');
  assert.equal(manualOutcome.results.s2.ok, true);
});

test('v1.9.1 auth.mjs isolates admin vs site session tokens and injects ADMIN_PASSWORD_PROTECTED only as boolean', async () => {
  const sameHash = await auth.resolvePasswordHash({ password: 'same-password' });
  const siteToken = await auth.createSessionToken(sameHash, Date.now(), auth.SESSION_TTL_MS, 'sec', 'session');
  const adminToken = await auth.createSessionToken(sameHash, Date.now(), auth.SESSION_TTL_MS, 'sec', 'admin');

  assert.equal(await auth.verifySessionToken(siteToken, sameHash, Date.now(), 'sec', 'session'), true);
  assert.equal(await auth.verifySessionToken(siteToken, sameHash, Date.now(), 'sec', 'admin'), false);
  assert.equal(await auth.verifySessionToken(adminToken, sameHash, Date.now(), 'sec', 'admin'), true);
  assert.equal(await auth.verifySessionToken(adminToken, sameHash, Date.now(), 'sec', 'session'), false);

  const rendered = auth.renderEnvInjection('<script>window.__ENV__.PASSWORD = "{{PASSWORD}}";</script>', {
    passwordConfigured: true,
    adminPasswordConfigured: true
  });
  assert.ok(rendered.includes('window.__ENV__.PASSWORD_PROTECTED = true; window.__ENV__.AUTH_MODE = "session"; window.__ENV__.ADMIN_PASSWORD_PROTECTED = true;'));
  assert.equal(rendered.includes('same-password'), false);
  assert.equal(rendered.includes(sameHash), false);
});

test('v1.9.1 Node server.mjs supports optional ADMINPASSWORD end-to-end with stealth hiding and dual logout clear', async () => {
  const srv = await startNodeServer({
    ADMINPASSWORD: 'admin-secret-456',
    STEALTH_MODE: '1'
  });
  try {
    // Unauthenticated stealth status hides adminConfigured
    const anonStatus = await fetch(`${srv.baseUrl}/api/auth/status`).then(r => r.json());
    assert.deepEqual(anonStatus, {
      configured: true,
      authenticated: false,
      adminConfigured: false,
      adminAuthenticated: false
    });

    // admin-login requires site session first
    const noSession = await fetch(`${srv.baseUrl}/api/auth/admin-login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'admin-secret-456' })
    });
    assert.equal(noSession.status, 401);
    assert.equal((await noSession.json()).code, 'session_required');

    // Site login
    const loginRes = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'site-password-123' })
    });
    assert.equal(loginRes.status, 200);
    const siteCookie = loginRes.headers.getSetCookie()[0].split(';')[0];

    // Authenticated status reveals adminConfigured=true, adminAuthenticated=false
    const authedStatus = await fetch(`${srv.baseUrl}/api/auth/status`, {
      headers: { Cookie: siteCookie }
    }).then(r => r.json());
    assert.deepEqual(authedStatus, {
      configured: true,
      authenticated: true,
      adminConfigured: true,
      adminAuthenticated: false
    });

    // Wrong admin password rejected
    const badAdmin = await fetch(`${srv.baseUrl}/api/auth/admin-login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: siteCookie },
      body: JSON.stringify({ password: 'wrong' })
    });
    assert.equal(badAdmin.status, 401);

    // Valid admin password issues separate HttpOnly cookie
    const goodAdmin = await fetch(`${srv.baseUrl}/api/auth/admin-login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: siteCookie },
      body: JSON.stringify({ password: 'admin-secret-456' })
    });
    assert.equal(goodAdmin.status, 200);
    const adminSetCookie = goodAdmin.headers.getSetCookie()[0];
    assert.match(adminSetCookie, /^libretv_admin_session=/);
    assert.match(adminSetCookie, /HttpOnly/i);
    const adminCookie = adminSetCookie.split(';')[0];

    // Replaying site cookie as admin cookie fails
    const replayStatus = await fetch(`${srv.baseUrl}/api/auth/status`, {
      headers: { Cookie: `${siteCookie}; libretv_admin_session=${siteCookie.split('=')[1]}` }
    }).then(r => r.json());
    assert.equal(replayStatus.adminAuthenticated, false);

    // Both valid cookies yield adminAuthenticated=true
    const fullStatus = await fetch(`${srv.baseUrl}/api/auth/status`, {
      headers: { Cookie: `${siteCookie}; ${adminCookie}` }
    }).then(r => r.json());
    assert.equal(fullStatus.adminAuthenticated, true);

    // Logout clears both cookies
    const logoutRes = await fetch(`${srv.baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: { Origin: srv.baseUrl, Cookie: `${siteCookie}; ${adminCookie}` }
    });
    assert.equal(logoutRes.status, 200);
    const cleared = logoutRes.headers.getSetCookie();
    assert.ok(cleared.some(c => c.startsWith('libretv_session=;') && /Max-Age=0/i.test(c)));
    assert.ok(cleared.some(c => c.startsWith('libretv_admin_session=;') && /Max-Age=0/i.test(c)));
  } finally {
    srv.child.kill('SIGTERM');
    await new Promise(resolve => srv.child.once('exit', resolve));
  }
});

test('v1.9.1 Cloudflare Pages middleware and auth function parity for ADMINPASSWORD', async () => {
  const cfEnv = {
    PASSWORD: 'site-password-123',
    ADMINPASSWORD: 'admin-secret-456',
    SESSION_SECRET: 'fedcba9876543210fedcba9876543210'
  };

  const mwRes = await cfMiddleware({
    request: new Request('https://example.pages.dev/'),
    env: cfEnv,
    next: async () => new Response('<script>window.__ENV__.PASSWORD = "{{PASSWORD}}";</script>', {
      headers: { 'Content-Type': 'text/html; charset=utf-8' }
    })
  });
  const html = await mwRes.text();
  assert.ok(html.includes('window.__ENV__.ADMIN_PASSWORD_PROTECTED = true;'));
  assert.equal(html.includes('admin-secret-456'), false);

  const loginRes = await cfAuth({
    request: new Request('https://example.pages.dev/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'site-password-123' })
    }),
    env: cfEnv,
    params: { action: ['login'] }
  });
  assert.equal(loginRes.status, 200);
  const siteCookie = loginRes.headers.getSetCookie()[0].split(';')[0];

  const adminNoSession = await cfAuth({
    request: new Request('https://example.pages.dev/api/auth/admin-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'admin-secret-456' })
    }),
    env: cfEnv,
    params: { action: ['admin-login'] }
  });
  assert.equal(adminNoSession.status, 401);

  const adminOk = await cfAuth({
    request: new Request('https://example.pages.dev/api/auth/admin-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: siteCookie },
      body: JSON.stringify({ password: 'admin-secret-456' })
    }),
    env: cfEnv,
    params: { action: ['admin-login'] }
  });
  assert.equal(adminOk.status, 200);
  const adminCookie = adminOk.headers.getSetCookie()[0].split(';')[0];
  assert.match(adminCookie, /^libretv_admin_session=/);

  const statusRes = await cfAuth({
    request: new Request('https://example.pages.dev/api/auth/status', {
      headers: { Cookie: `${siteCookie}; ${adminCookie}` }
    }),
    env: cfEnv,
    params: { action: ['status'] }
  });
  assert.deepEqual(await statusRes.json(), {
    configured: true,
    authenticated: true,
    adminConfigured: true,
    adminAuthenticated: true
  });

  const logoutRes = await cfAuth({
    request: new Request('https://example.pages.dev/api/auth/logout', {
      method: 'POST',
      headers: { Origin: 'https://example.pages.dev' }
    }),
    env: cfEnv,
    params: { action: ['logout'] }
  });
  assert.equal(logoutRes.status, 200);
  const cleared = logoutRes.headers.getSetCookie();
  assert.equal(cleared.length, 2);
  assert.ok(cleared.some(c => c.startsWith('libretv_session=;') && /Max-Age=0/i.test(c)));
  assert.ok(cleared.some(c => c.startsWith('libretv_admin_session=;') && /Max-Age=0/i.test(c)));
});

test('v1.9.1 frontend toggleSettings prompts admin modal when enabled and opens directly after verify', async () => {
  const storage = createMemoryStorage();
  const settingsPanel = createFakeElement('settingsPanel');
  const historyPanel = createFakeElement('historyPanel', { classes: ['show'] });
  const doubanArea = createFakeElement('doubanArea');
  const passwordModal = createFakeElement('passwordModal', { style: { display: 'none' } });
  const modalTitle = createFakeElement('h2');
  const modalDesc = createFakeElement('p');
  const modalForm = createFakeElement('passwordForm', { style: { display: 'block' } });
  const passwordInput = createFakeElement('passwordInput');
  const passwordError = createFakeElement('passwordError', { classes: ['hidden'] });
  const passwordCancelBtn = createFakeElement('passwordCancelBtn', { classes: ['hidden'] });
  passwordModal.querySelector = sel => ({ h2: modalTitle, p: modalDesc, form: modalForm }[sel] || null);

  const elements = new Map([
    ['settingsPanel', settingsPanel],
    ['historyPanel', historyPanel],
    ['doubanArea', doubanArea],
    ['passwordModal', passwordModal],
    ['passwordInput', passwordInput],
    ['passwordError', passwordError],
    ['passwordCancelBtn', passwordCancelBtn]
  ]);

  let adminFetchCount = 0;
  const sandbox = {
    console,
    Date,
    Math,
    JSON,
    Set,
    Map,
    Promise,
    CustomEvent: class { constructor(type, init = {}) { this.type = type; this.detail = init.detail; } },
    setTimeout: () => 1,
    clearTimeout,
    localStorage: storage,
    addEventListener: () => {},
    __ENV__: { PASSWORD_PROTECTED: true, AUTH_MODE: 'session', ADMIN_PASSWORD_PROTECTED: false },
    document: {
      getElementById: id => elements.get(id) || null,
      addEventListener: () => {},
      dispatchEvent: () => {},
      createElement: tag => createFakeElement(tag)
    },
    fetch: async (url, opts) => {
      if (url === '/api/auth/admin-login') {
        adminFetchCount++;
        const { password } = JSON.parse(opts.body);
        return password === 'admin-ok'
          ? { ok: true, status: 200, json: async () => ({ ok: true }) }
          : { ok: false, status: 401, json: async () => ({ ok: false }) };
      }
      return { ok: true, status: 200, json: async () => ({ configured: true, authenticated: true, adminConfigured: true, adminAuthenticated: false }) };
    }
  };
  sandbox.window = sandbox;

  vm.runInNewContext(await readFile('js/password.js'), sandbox);
  vm.runInNewContext(await readFile('js/ui.js'), sandbox);
  storage.setItem('passwordVerified', JSON.stringify({ verified: true, timestamp: Date.now() }));

  // Without ADMIN_PASSWORD_PROTECTED, settings opens directly
  sandbox.toggleSettings({ stopPropagation: () => {} });
  assert.equal(settingsPanel.classList.contains('show'), true);
  // Closing settings never prompts
  sandbox.__ENV__.ADMIN_PASSWORD_PROTECTED = true;
  sandbox.toggleSettings({ stopPropagation: () => {} });
  assert.equal(settingsPanel.classList.contains('show'), false);
  assert.equal(passwordModal.style.display, 'none');

  // Re-opening with ADMIN_PASSWORD_PROTECTED=true opens admin modal, keeps doubanArea visible, shows cancel button
  sandbox.toggleSettings({ stopPropagation: () => {} });
  assert.equal(settingsPanel.classList.contains('show'), false);
  assert.equal(passwordModal.style.display, 'flex');
  assert.equal(sandbox.getPasswordModalMode(), 'admin');
  assert.equal(passwordCancelBtn.classList.contains('hidden'), false);
  assert.equal(doubanArea.classList.contains('hidden'), false);
  assert.equal(modalTitle.textContent, '设置访问验证');

  // Valid admin password closes modal and opens settingsPanel
  passwordInput.value = 'admin-ok';
  await sandbox.handlePasswordSubmit();
  assert.equal(adminFetchCount, 1);
  assert.equal(passwordModal.style.display, 'none');
  assert.equal(settingsPanel.classList.contains('show'), true);
  assert.equal(historyPanel.classList.contains('show'), false);
});
