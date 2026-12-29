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
      toggle: (name, force) => {
        if (force === true) { classes.add(name); return true; }
        if (force === false) { classes.delete(name); return false; }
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

test('v1.9.2 backend and CF Pages ignore legacy ADMINPASSWORD env vars by default', async () => {
  // server-api/auth.mjs clean export contract
  const rendered = auth.renderEnvInjection('<script>window.__ENV__.PASSWORD = "{{PASSWORD}}";</script>', {
    passwordConfigured: true
  });
  assert.equal(rendered.includes('window.__ENV__.PASSWORD_PROTECTED = true; window.__ENV__.AUTH_MODE = "session";'), true);
  assert.equal(rendered.includes('ADMIN_PASSWORD_PROTECTED'), false);

  // Node server.mjs ignores ADMINPASSWORD even when set in env
  const srv = await startNodeServer({ ADMINPASSWORD: 'legacy-env-password' });
  try {
    const status = await fetch(`${srv.baseUrl}/api/auth/status`).then(r => r.json());
    assert.deepEqual(status, { configured: true, authenticated: false });

    const html = await fetch(`${srv.baseUrl}/`).then(r => r.text());
    assert.equal(html.includes('ADMIN_PASSWORD_PROTECTED'), false);
    assert.equal(html.includes('legacy-env-password'), false);

    const adminLogin = await fetch(`${srv.baseUrl}/api/auth/admin-login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'legacy-env-password' })
    });
    assert.equal(adminLogin.status, 404);
  } finally {
    srv.child.kill('SIGTERM');
    await new Promise(resolve => srv.child.once('exit', resolve));
  }

  // Cloudflare Pages ignores legacy ADMINPASSWORD env var
  const cfEnv = {
    PASSWORD: 'site-password-123',
    ADMINPASSWORD: 'legacy-env-password',
    SESSION_SECRET: 'fedcba9876543210fedcba9876543210'
  };
  const mwRes = await cfMiddleware({
    request: new Request('https://example.pages.dev/'),
    env: cfEnv,
    next: async () => new Response('<script>window.__ENV__.PASSWORD = "{{PASSWORD}}";</script>', {
      headers: { 'Content-Type': 'text/html; charset=utf-8' }
    })
  });
  const cfHtml = await mwRes.text();
  assert.equal(cfHtml.includes('ADMIN_PASSWORD_PROTECTED'), false);
  assert.equal(cfHtml.includes('legacy-env-password'), false);

  const cfStatus = await cfAuth({
    request: new Request('https://example.pages.dev/api/auth/status'),
    env: cfEnv,
    params: { action: ['status'] }
  });
  assert.deepEqual(await cfStatus.json(), { configured: true, authenticated: false });

  const cfAdminLogin = await cfAuth({
    request: new Request('https://example.pages.dev/api/auth/admin-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'legacy-env-password' })
    }),
    env: cfEnv,
    params: { action: ['admin-login'] }
  });
  assert.equal(cfAdminLogin.status, 404);
});

test('v1.9.2 UI-managed local settings password supports add, lock, unlock, change, remove, relock on logout, and excludes export', async () => {
  const indexHtml = await readFile('index.html');
  for (const id of [
    'settingsPasswordStatus',
    'settingsPasswordAddBtn',
    'settingsPasswordChangeBtn',
    'settingsPasswordRemoveBtn',
    'settingsPasswordLockBtn',
    'settingsPasswordForm'
  ]) {
    assert.ok(indexHtml.includes(`id="${id}"`), `index.html missing #${id}`);
  }

  const configManager = await readFile('js/config-manager.js');
  assert.equal(configManager.includes('settingsPasswordV1'), false);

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

  const statusEl = createFakeElement('settingsPasswordStatus');
  const addBtn = createFakeElement('settingsPasswordAddBtn');
  const changeBtn = createFakeElement('settingsPasswordChangeBtn', { classes: ['hidden'] });
  const removeBtn = createFakeElement('settingsPasswordRemoveBtn', { classes: ['hidden'] });
  const lockBtn = createFakeElement('settingsPasswordLockBtn', { classes: ['hidden'] });
  const spForm = createFakeElement('settingsPasswordForm', { classes: ['hidden'] });
  const spCurrent = createFakeElement('settingsPasswordCurrent', { classes: ['hidden'] });
  const spNew = createFakeElement('settingsPasswordNew');
  const spConfirm = createFakeElement('settingsPasswordConfirm');
  const spError = createFakeElement('settingsPasswordFormError', { classes: ['hidden'] });
  const spSave = createFakeElement('settingsPasswordSaveBtn');

  const elements = new Map([
    ['settingsPanel', settingsPanel],
    ['historyPanel', historyPanel],
    ['doubanArea', doubanArea],
    ['passwordModal', passwordModal],
    ['passwordInput', passwordInput],
    ['passwordError', passwordError],
    ['passwordCancelBtn', passwordCancelBtn],
    ['settingsPasswordStatus', statusEl],
    ['settingsPasswordAddBtn', addBtn],
    ['settingsPasswordChangeBtn', changeBtn],
    ['settingsPasswordRemoveBtn', removeBtn],
    ['settingsPasswordLockBtn', lockBtn],
    ['settingsPasswordForm', spForm],
    ['settingsPasswordCurrent', spCurrent],
    ['settingsPasswordNew', spNew],
    ['settingsPasswordConfirm', spConfirm],
    ['settingsPasswordFormError', spError],
    ['settingsPasswordSaveBtn', spSave],
    ['toast', createFakeElement('toast')],
    ['toastMessage', createFakeElement('toastMessage')]
  ]);

  const toasts = [];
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
    Uint8Array,
    TextEncoder,
    Promise,
    crypto: globalThis.crypto,
    CustomEvent: class { constructor(type, init = {}) { this.type = type; this.detail = init.detail; } },
    setTimeout: () => 1,
    clearTimeout,
    localStorage: storage,
    addEventListener: () => {},
    showToast: (msg, type) => toasts.push({ msg, type }),
    __ENV__: { PASSWORD_PROTECTED: true, AUTH_MODE: 'session' },
    document: {
      body: createFakeElement('body'),
      getElementById: id => elements.get(id) || null,
      addEventListener: () => {},
      dispatchEvent: () => {},
      createElement: tag => createFakeElement(tag)
    },
    fetch: async () => ({ ok: true, status: 200, json: async () => ({ ok: true }) })
  };
  sandbox.window = sandbox;

  vm.runInNewContext(await readFile('js/password.js'), sandbox);
  vm.runInNewContext(await readFile('js/ui.js'), sandbox);
  storage.setItem('passwordVerified', JSON.stringify({ verified: true, timestamp: Date.now() }));

  // Default: no settings password, opens directly
  assert.equal(sandbox.hasSettingsPassword(), false);
  sandbox.toggleSettings({ stopPropagation: () => {} });
  assert.equal(settingsPanel.classList.contains('show'), true);
  assert.equal(addBtn.classList.contains('hidden'), false);
  assert.equal(changeBtn.classList.contains('hidden'), true);

  // Add settings password through UI form (salted SHA-256, never plaintext)
  sandbox.openSettingsPasswordForm('add');
  spNew.value = 'abc123';
  spConfirm.value = 'mismatch';
  await sandbox.submitSettingsPasswordForm({ preventDefault: () => {} });
  assert.equal(spError.classList.contains('hidden'), false);
  assert.equal(sandbox.hasSettingsPassword(), false);

  spConfirm.value = 'abc123';
  await sandbox.submitSettingsPasswordForm({ preventDefault: () => {} });
  assert.equal(sandbox.hasSettingsPassword(), true);
  const rawRecord = storage.getItem('settingsPasswordV1');
  assert.ok(rawRecord);
  assert.equal(rawRecord.includes('abc123'), false);
  const parsed = JSON.parse(rawRecord);
  assert.equal(parsed.v, 1);
  assert.match(parsed.salt, /^[a-f0-9]{32}$/);
  assert.match(parsed.hash, /^[a-f0-9]{64}$/);
  assert.equal(addBtn.classList.contains('hidden'), true);
  assert.equal(changeBtn.classList.contains('hidden'), false);
  assert.equal(removeBtn.classList.contains('hidden'), false);
  assert.equal(lockBtn.classList.contains('hidden'), false);

  // Lock immediately -> next open prompts settings password modal
  sandbox.lockSettingsPassword();
  assert.equal(settingsPanel.classList.contains('show'), false);
  sandbox.toggleSettings({ stopPropagation: () => {} });
  assert.equal(settingsPanel.classList.contains('show'), false);
  assert.equal(passwordModal.style.display, 'flex');
  assert.equal(sandbox.getPasswordModalMode(), 'settings');
  assert.equal(passwordCancelBtn.classList.contains('hidden'), false);
  assert.equal(doubanArea.classList.contains('hidden'), false);

  // Wrong password rejected; right password unlocks and opens settings
  passwordInput.value = 'wrong';
  await sandbox.handlePasswordSubmit();
  assert.equal(settingsPanel.classList.contains('show'), false);
  assert.equal(passwordError.classList.contains('hidden'), false);

  passwordInput.value = 'abc123';
  await sandbox.handlePasswordSubmit();
  assert.equal(passwordModal.style.display, 'none');
  assert.equal(settingsPanel.classList.contains('show'), true);

  // Change password rejects wrong current password, succeeds with right one & rotates salt
  const badChange = await sandbox.setSettingsPassword('xyz789', 'wrong');
  assert.equal(badChange.ok, false);
  const goodChange = await sandbox.setSettingsPassword('xyz789', 'abc123');
  assert.equal(goodChange.ok, true);
  const parsed2 = JSON.parse(storage.getItem('settingsPasswordV1'));
  assert.notEqual(parsed2.salt, parsed.salt);
  assert.notEqual(parsed2.hash, parsed.hash);
  assert.equal(await sandbox.verifySettingsPassword('abc123'), false);
  assert.equal(await sandbox.verifySettingsPassword('xyz789'), true);

  // Logout re-locks settings while preserving settingsPasswordV1
  await sandbox.logoutPassword({ showModal: false });
  assert.equal(sandbox.hasSettingsPassword(), true);
  assert.equal(sandbox.isSettingsPasswordVerified(), false);

  // Remove password rejects wrong current password, succeeds with right one
  const badRemove = await sandbox.removeSettingsPassword('abc123');
  assert.equal(badRemove.ok, false);
  const goodRemove = await sandbox.removeSettingsPassword('xyz789');
  assert.equal(goodRemove.ok, true);
  assert.equal(storage.getItem('settingsPasswordV1'), null);
  assert.equal(sandbox.hasSettingsPassword(), false);

  // Opens directly again once removed
  storage.setItem('passwordVerified', JSON.stringify({ verified: true, timestamp: Date.now() }));
  sandbox.__ENV__.PASSWORD_PROTECTED = true;
  // Re-sync sessionVerified via handlePasswordSubmit mock is not needed; set site login state cleanly
  sandbox.isPasswordVerified = () => true;
  sandbox.toggleSettings({ stopPropagation: () => {} });
  assert.equal(settingsPanel.classList.contains('show'), true);
});
