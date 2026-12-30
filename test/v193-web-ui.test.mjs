import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import vm from 'node:vm';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function readProjectFile(relPath) {
  return fs.readFile(path.join(ROOT, relPath), 'utf8');
}

function createMemoryStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    getItem: key => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => { map.set(key, String(value)); },
    removeItem: key => { map.delete(key); },
    clear: () => { map.clear(); }
  };
}

function createFakeElement(id = '', initial = {}) {
  const classes = new Set(initial.classes || []);
  const attrs = new Map(Object.entries(initial.attrs || {}));
  const listeners = new Map();
  const el = {
    id,
    tagName: (initial.tagName || 'DIV').toUpperCase(),
    textContent: initial.textContent || '',
    innerHTML: initial.innerHTML || '',
    value: initial.value || '',
    checked: Boolean(initial.checked),
    disabled: Boolean(initial.disabled),
    hidden: Boolean(initial.hidden),
    isConnected: initial.isConnected !== false,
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
    getAttribute: name => (attrs.has(name) ? attrs.get(name) : null),
    setAttribute: (name, val) => { attrs.set(name, String(val)); },
    removeAttribute: name => { attrs.delete(name); },
    appendChild(child) {
      if (child && typeof child === 'object') child.parentNode = el;
      el.children.push(child);
      return child;
    },
    append(...nodes) {
      for (const n of nodes) el.appendChild(n);
    },
    replaceChildren(...nodes) {
      el.children.length = 0;
      for (const n of nodes) el.appendChild(n);
    },
    remove() {
      el.isConnected = false;
      if (el.parentNode?.children) {
        const idx = el.parentNode.children.indexOf(el);
        if (idx !== -1) el.parentNode.children.splice(idx, 1);
      }
      el.parentNode = null;
    },
    contains(target) {
      let cur = target;
      while (cur) {
        if (cur === el) return true;
        cur = cur.parentNode || null;
      }
      return false;
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = listeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx !== -1) list.splice(idx, 1);
    },
    dispatchEvent(evt) {
      for (const fn of [...(listeners.get(evt.type) || [])]) fn(evt);
    },
    querySelector: initial.querySelector || (() => null),
    querySelectorAll: initial.querySelectorAll || (() => []),
    closest: () => null,
    focus: () => {},
    getBoundingClientRect: () => ({ width: 200, height: 100, top: 0, left: 0, right: 200, bottom: 100 })
  };
  return el;
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function createFakeInputConstructor() {
  function FakeHTMLInputElement() {}
  Object.defineProperty(FakeHTMLInputElement.prototype, 'value', {
    get() { return this._value ?? ''; },
    set(v) { this._value = v; },
    configurable: true
  });
  return FakeHTMLInputElement;
}

function createDocumentStub(elements, { selectorMap = new Map(), queryAllMap = new Map() } = {}) {
  const listeners = new Map();
  const body = createFakeElement('body');
  const doc = {
    body,
    documentElement: createFakeElement('html'),
    title: 'LibreTV',
    getElementById: id => elements.get(id) || null,
    querySelector: sel => {
      if (selectorMap.has(sel)) return selectorMap.get(sel)();
      if (sel === '#settingsPanel.show') {
        const el = elements.get('settingsPanel');
        return el?.classList.contains('show') ? el : null;
      }
      if (sel === '#historyPanel.show') {
        const el = elements.get('historyPanel');
        return el?.classList.contains('show') ? el : null;
      }
      return null;
    },
    querySelectorAll: sel => (queryAllMap.has(sel) ? queryAllMap.get(sel)() : []),
    createElement: tag => {
      const el = createFakeElement('', { tagName: tag });
      el.querySelector = sel => (sel === 'input' ? createFakeElement('', { tagName: 'input' }) : null);
      return el;
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
    dispatchEvent(evt) {
      for (const fn of [...(listeners.get(evt.type) || [])]) fn(evt);
    }
  };
  return doc;
}

test('v1.9.3 #127.1 + #127.3: panels sync aria-hidden and always clear settingsPasswordForm on close', async () => {
  const storage = createMemoryStorage();
  const settingsPanel = createFakeElement('settingsPanel', { attrs: { 'aria-hidden': 'true' } });
  const historyPanel = createFakeElement('historyPanel', { attrs: { 'aria-hidden': 'true' } });
  const passwordModal = createFakeElement('passwordModal', { classes: ['hidden'] });
  const passwordInput = createFakeElement('passwordInput');
  const spForm = createFakeElement('settingsPasswordForm', { classes: ['hidden'] });
  const spCurrent = createFakeElement('settingsPasswordCurrent', { value: 'old-secret' });
  const spNew = createFakeElement('settingsPasswordNew', { value: 'new-secret' });
  const spConfirm = createFakeElement('settingsPasswordConfirm', { value: 'new-secret' });
  const spError = createFakeElement('settingsPasswordFormError', { textContent: 'err' });
  const historyList = createFakeElement('historyList');
  const modal = createFakeElement('modal', { classes: ['hidden'] });
  const elements = new Map([
    ['settingsPanel', settingsPanel],
    ['historyPanel', historyPanel],
    ['passwordModal', passwordModal],
    ['passwordInput', passwordInput],
    ['settingsPasswordForm', spForm],
    ['settingsPasswordCurrent', spCurrent],
    ['settingsPasswordNew', spNew],
    ['settingsPasswordConfirm', spConfirm],
    ['settingsPasswordFormError', spError],
    ['historyList', historyList],
    ['modal', modal],
    ['toast', createFakeElement('toast')],
    ['toastMessage', createFakeElement('toastMessage')]
  ]);

  const doc = createDocumentStub(elements);
  const origCreateElement = doc.createElement;
  doc.createElement = tag => {
    const el = origCreateElement(tag);
    el.querySelector = sel => (sel === 'input' ? createFakeElement('', { tagName: 'input' }) : null);
    return el;
  };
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
    URL,
    AbortController,
    crypto: globalThis.crypto,
    CustomEvent: class { constructor(type, init = {}) { this.type = type; this.detail = init.detail; } },
    setTimeout: () => 1,
    clearTimeout,
    localStorage: storage,
    navigator: { userAgent: 'Mozilla/5.0' },
    location: { origin: 'https://tv.example', pathname: '/', search: '', assign() {} },
    getComputedStyle: el => ({
      display: el.style.display || (el.classList.contains('hidden') ? 'none' : 'block'),
      visibility: 'visible'
    }),
    document: doc,
    addEventListener() {},
    fetch: async () => ({ ok: true, status: 200, json: async () => ({ ok: true }) }),
    __ENV__: { PASSWORD_PROTECTED: true }
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(await readProjectFile('js/password.js'), sandbox);
  vm.runInContext(await readProjectFile('js/ui.js'), sandbox);
  vm.runInContext(await readProjectFile('js/tv-mode.js'), sandbox);

  storage.setItem('passwordVerified', JSON.stringify({ verified: true, timestamp: Date.now() }));

  // Helpers exported on window
  assert.equal(typeof sandbox.openSettingsPanel, 'function');
  assert.equal(typeof sandbox.closeSettingsPanel, 'function');
  assert.equal(typeof sandbox.openHistoryPanel, 'function');
  assert.equal(typeof sandbox.closeHistoryPanel, 'function');

  // Toggle settings open -> aria-hidden=false
  sandbox.toggleSettings({ stopPropagation() {} });
  assert.equal(settingsPanel.classList.contains('show'), true);
  assert.equal(settingsPanel.getAttribute('aria-hidden'), 'false');
  assert.equal(historyPanel.getAttribute('aria-hidden'), 'true');

  // Open settings password form with plaintext
  sandbox.openSettingsPasswordForm('add');
  spNew.value = 'plain-123';
  spConfirm.value = 'plain-123';
  assert.equal(spForm.classList.contains('hidden'), false);

  // Opening history closes settings, syncs aria-hidden on both, and clears plaintext form
  sandbox.toggleHistory({ stopPropagation() {} });
  assert.equal(historyPanel.classList.contains('show'), true);
  assert.equal(historyPanel.getAttribute('aria-hidden'), 'false');
  assert.equal(settingsPanel.classList.contains('show'), false);
  assert.equal(settingsPanel.getAttribute('aria-hidden'), 'true');
  assert.equal(spForm.classList.contains('hidden'), true);
  assert.equal(spNew.value, '');
  assert.equal(spConfirm.value, '');

  // TV Back closes history and sets aria-hidden=true
  assert.equal(sandbox.LibreTVBack(), true);
  assert.equal(historyPanel.classList.contains('show'), false);
  assert.equal(historyPanel.getAttribute('aria-hidden'), 'true');

  // Re-open settings, fill plaintext, close via TV Back -> clears form + aria-hidden=true
  sandbox.openSettingsPanel();
  sandbox.openSettingsPasswordForm('add');
  spNew.value = 'tv-plain';
  spConfirm.value = 'tv-plain';
  assert.equal(sandbox.LibreTVBack(), true);
  assert.equal(settingsPanel.classList.contains('show'), false);
  assert.equal(settingsPanel.getAttribute('aria-hidden'), 'true');
  assert.equal(spForm.classList.contains('hidden'), true);
  assert.equal(spNew.value, '');

  // Lock settings closes panel and syncs aria-hidden=true
  sandbox.openSettingsPanel();
  sandbox.openSettingsPasswordForm('add');
  spNew.value = 'lock-plain';
  sandbox.lockSettingsPassword();
  assert.equal(settingsPanel.classList.contains('show'), false);
  assert.equal(settingsPanel.getAttribute('aria-hidden'), 'true');
  assert.equal(spNew.value, '');

  // Logout closes both panels and syncs aria-hidden=true
  sandbox.openSettingsPanel();
  await sandbox.logoutPassword({ showModal: false });
  assert.equal(settingsPanel.classList.contains('show'), false);
  assert.equal(settingsPanel.getAttribute('aria-hidden'), 'true');
  assert.equal(historyPanel.getAttribute('aria-hidden'), 'true');
});

test('v1.9.3 #127.2: passwordModal syncs .hidden and TV Back blocks site modal penetration', async () => {
  const storage = createMemoryStorage();
  const passwordModal = createFakeElement('passwordModal', { classes: ['hidden'] });
  const modalTitle = createFakeElement('h2');
  const modalDesc = createFakeElement('p');
  const modalForm = createFakeElement('passwordForm', { style: { display: 'block' } });
  passwordModal.querySelector = sel => ({ h2: modalTitle, p: modalDesc, form: modalForm }[sel] || null);
  const passwordInput = createFakeElement('passwordInput');
  const passwordError = createFakeElement('passwordError', { classes: ['hidden'] });
  const passwordCancelBtn = createFakeElement('passwordCancelBtn', { classes: ['hidden'] });
  const modal = createFakeElement('modal');
  const importUrlModal = createFakeElement('importUrlModal');
  const messageBoxModal = createFakeElement('messageBoxModal');
  const settingsPanel = createFakeElement('settingsPanel', { classes: ['show'], attrs: { 'aria-hidden': 'false' } });
  const elements = new Map([
    ['passwordModal', passwordModal],
    ['passwordInput', passwordInput],
    ['passwordError', passwordError],
    ['passwordCancelBtn', passwordCancelBtn],
    ['modal', modal],
    ['importUrlModal', importUrlModal],
    ['settingsPanel', settingsPanel]
  ]);
  const doc = createDocumentStub(elements);
  const origCreateElement = doc.createElement;
  doc.createElement = tag => {
    const el = origCreateElement(tag);
    el.querySelector = sel => (sel === 'input' ? createFakeElement('', { tagName: 'input' }) : null);
    return el;
  };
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
    navigator: { userAgent: 'Mozilla/5.0' },
    location: { search: '' },
    getComputedStyle: el => ({
      display: el.style.display || (el.classList.contains('hidden') ? 'none' : 'flex'),
      visibility: 'visible'
    }),
    document: doc,
    closeModal: () => modal.classList.add('hidden'),
    __ENV__: { PASSWORD_PROTECTED: true }
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(await readProjectFile('js/password.js'), sandbox);
  vm.runInContext(await readProjectFile('js/tv-mode.js'), sandbox);

  // Site login modal removes .hidden and blocks TV Back from closing lower overlays/panels
  sandbox.showPasswordModal();
  assert.equal(passwordModal.style.display, 'flex');
  assert.equal(passwordModal.classList.contains('hidden'), false);
  assert.equal(sandbox.LibreTVBack(), true);
  assert.equal(passwordModal.classList.contains('hidden'), false);
  assert.equal(importUrlModal.isConnected, true);
  assert.equal(modal.classList.contains('hidden'), false);
  assert.equal(settingsPanel.classList.contains('show'), true);

  // z-[70] messageBoxModal sits above passwordModal and can still be dismissed
  elements.set('messageBoxModal', messageBoxModal);
  assert.equal(sandbox.LibreTVBack(), true);
  assert.equal(messageBoxModal.isConnected, false);
  assert.equal(passwordModal.classList.contains('hidden'), false);

  // hidePasswordModal restores .hidden and display:none
  storage.setItem('passwordVerified', JSON.stringify({ verified: true, timestamp: Date.now() }));
  sandbox.hidePasswordModal();
  assert.equal(passwordModal.style.display, 'none');
  assert.equal(passwordModal.classList.contains('hidden'), true);

  // Settings password modal removes .hidden and TV Back dismisses it
  sandbox.showSettingsPasswordModal(() => {});
  assert.equal(passwordModal.style.display, 'flex');
  assert.equal(passwordModal.classList.contains('hidden'), false);
  assert.equal(sandbox.getPasswordModalMode(), 'settings');
  assert.equal(sandbox.LibreTVBack(), true);
  assert.equal(passwordModal.style.display, 'none');
  assert.equal(passwordModal.classList.contains('hidden'), true);
});

test('v1.9.3 #127.3: app.js outside click uses composedPath and respects open/detached top dialogs', async () => {
  const storage = createMemoryStorage({
    hasInitializedDefaults: 'true',
    yellowFilterEnabled: 'true',
    selectedAPIs: '[]',
    customAPIs: JSON.stringify([{ name: 'Demo', url: 'https://api.example.com', detail: '', isAdult: false }])
  });
  const settingsPanel = createFakeElement('settingsPanel', { classes: ['show'], attrs: { 'aria-hidden': 'false' } });
  const settingsToggle = createFakeElement('settingsToggle');
  const spForm = createFakeElement('settingsPasswordForm');
  const spNew = createFakeElement('settingsPasswordNew', { value: 'secret-pass' });
  const modal = createFakeElement('modal', { classes: ['hidden'] });
  const dynamicDialog = createFakeElement('showImportBoxModal');
  const detachedBtn = createFakeElement('removeCustomBtn', { isConnected: false });
  const emptyArea = createFakeElement('emptyArea');
  const searchInput = createFakeElement('searchInput');
  const apiCheckboxes = createFakeElement('apiCheckboxes');
  const customApisList = createFakeElement('customApisList');
  const selectedApiCount = createFakeElement('selectedApiCount');

  const elements = new Map([
    ['settingsPanel', settingsPanel],
    ['settingsPasswordForm', spForm],
    ['settingsPasswordNew', spNew],
    ['modal', modal],
    ['searchInput', searchInput],
    ['apiCheckboxes', apiCheckboxes],
    ['customApisList', customApisList],
    ['selectedApiCount', selectedApiCount],
    ['toast', createFakeElement('toast')],
    ['toastMessage', createFakeElement('toastMessage')]
  ]);

  const doc = createDocumentStub(elements, {
    selectorMap: new Map([
      ['button[onclick="toggleSettings(event)"]', () => settingsToggle]
    ])
  });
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
    Promise,
    URL,
    AbortController,
    CustomEvent: class { constructor(type, init = {}) { this.type = type; this.detail = init.detail; } },
    Event: class { constructor(type, init = {}) { this.type = type; this.bubbles = init.bubbles; } },
    HTMLInputElement: createFakeInputConstructor(),
    setTimeout: () => 1,
    clearTimeout,
    localStorage: storage,
    addEventListener() {},
    document: doc,
    location: { origin: 'https://tv.example', pathname: '/', search: '', href: 'https://tv.example/' },
    __ENV__: { PASSWORD_PROTECTED: false }
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(await readProjectFile('js/config.js'), sandbox);
  vm.runInContext(await readProjectFile('js/customer_site.js'), sandbox);
  vm.runInContext(await readProjectFile('js/ui.js'), sandbox);
  sandbox.closeSettingsPasswordForm = () => {
    spForm.classList.add('hidden');
    spNew.value = '';
  };
  vm.runInContext(await readProjectFile('js/app.js'), sandbox);
  doc.dispatchEvent({ type: 'DOMContentLoaded' });

  // 1) Detached button inside settingsPanel (after removeCustomApi rerender) keeps panel open
  doc.dispatchEvent({
    type: 'click',
    target: detachedBtn,
    composedPath: () => [detachedBtn, customApisList, settingsPanel, doc.body]
  });
  assert.equal(settingsPanel.classList.contains('show'), true);

  // 2) Click inside open #modal (e.g. OpenClash rules) keeps #settingsPanel open
  modal.classList.remove('hidden');
  doc.dispatchEvent({
    type: 'click',
    target: modal,
    composedPath: () => [modal, doc.body]
  });
  assert.equal(settingsPanel.classList.contains('show'), true);
  modal.classList.add('hidden');

  // 3) Click on a dialog close button that removed itself synchronously keeps #settingsPanel open
  const closeDialogBtn = createFakeElement('closeBoxModal', { isConnected: false });
  doc.dispatchEvent({
    type: 'click',
    target: closeDialogBtn,
    composedPath: () => [closeDialogBtn, dynamicDialog, doc.body]
  });
  assert.equal(settingsPanel.classList.contains('show'), true);

  // 4) True outside click closes #settingsPanel, sets aria-hidden=true, and clears password form
  doc.dispatchEvent({
    type: 'click',
    target: emptyArea,
    composedPath: () => [emptyArea, doc.body]
  });
  assert.equal(settingsPanel.classList.contains('show'), false);
  assert.equal(settingsPanel.getAttribute('aria-hidden'), 'true');
  assert.equal(spForm.classList.contains('hidden'), true);
  assert.equal(spNew.value, '');
});

test('v1.9.3 #127.4: playFromHistory preserves latest history, drops stale races, and aborts on 401', async () => {
  const urlA = 'player.html?url=https%3A%2F%2Fcdn.example%2Fa.m3u8';
  const urlB = 'player.html?url=https%3A%2F%2Fcdn.example%2Fb.m3u8';
  const urlC = 'player.html?url=https%3A%2F%2Fcdn.example%2Fc.m3u8';
  const initialHistory = [
    { url: urlA, title: 'Movie A', vod_id: '101', sourceName: 'srcA', episodeIndex: 0, playbackPosition: 10, episodes: ['old-a'] },
    { url: urlB, title: 'Movie B', vod_id: '202', sourceName: 'srcB', episodeIndex: 0, playbackPosition: 20, episodes: ['old-b'] },
    { url: urlC, title: 'Movie C', vod_id: '303', sourceName: 'srcC', episodeIndex: 0, playbackPosition: 30, episodes: ['old-c'] }
  ];
  const storage = createMemoryStorage({ viewingHistory: JSON.stringify(initialHistory) });
  const toasts = [];
  const navigations = [];
  let authExpiredCalls = 0;
  const inflight = new Map();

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
    Promise,
    URL,
    AbortController,
    setTimeout: () => 1,
    clearTimeout,
    localStorage: storage,
    addEventListener() {},
    document: createDocumentStub(new Map([
      ['toast', createFakeElement('toast')],
      ['toastMessage', createFakeElement('toastMessage')]
    ])),
    location: {
      origin: 'https://tv.example',
      pathname: '/',
      search: '',
      assign: target => navigations.push(target)
    },
    EpisodeContext: { write() {} },
    handleAuthExpired: () => {
      authExpiredCalls += 1;
      sandbox.cancelPlayFromHistory();
    },
    fetch: (apiUrl, opts = {}) => {
      const id = new URL(apiUrl, 'https://tv.example').searchParams.get('id');
      const d = deferred();
      opts.signal?.addEventListener?.('abort', () => {
        const err = new Error('aborted');
        err.name = 'AbortError';
        d.reject(err);
      });
      inflight.set(id, d);
      return d.promise;
    }
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(await readProjectFile('js/ui.js'), sandbox);
  sandbox.showToast = (msg, type) => toasts.push({ msg, type });

  // 1) Concurrent A -> B: A finishes late and must be discarded; B re-reads latest history & preserves concurrent edit
  const pA = sandbox.playFromHistory(urlA, 'Movie A', 0, 10);
  // Duplicate click for A while in flight is ignored
  await sandbox.playFromHistory(urlA, 'Movie A', 0, 10);
  assert.equal(inflight.size, 1);

  const pB = sandbox.playFromHistory(urlB, 'Movie B', 0, 20);
  // Simulate concurrent update: Movie B progress updated to 180 and Movie A deleted
  storage.setItem('viewingHistory', JSON.stringify([
    { url: urlB, title: 'Movie B', vod_id: '202', sourceName: 'srcB', episodeIndex: 1, playbackPosition: 180, episodes: ['old-b'] },
    { url: urlC, title: 'Movie C', vod_id: '303', sourceName: 'srcC', episodeIndex: 0, playbackPosition: 30, episodes: ['old-c'] }
  ]));

  inflight.get('202').resolve({
    ok: true,
    status: 200,
    json: async () => ({ episodes: ['ep1', 'ep2'], episodeNames: ['E1', 'E2'] })
  });
  await pB;
  await pA;

  assert.equal(navigations.length, 1);
  assert.match(navigations[0], /Movie%20B/);
  const afterB = JSON.parse(storage.getItem('viewingHistory'));
  assert.equal(afterB.some(item => item.url === urlA), false, 'deleted entry must not be resurrected');
  assert.equal(afterB[0].playbackPosition, 180, 'newer playbackPosition must be preserved');
  assert.deepEqual(afterB[0].episodes, ['ep1', 'ep2']);

  // 2) 401 calls handleAuthExpired and returns immediately without error toast or navigation
  toasts.length = 0;
  navigations.length = 0;
  const pC = sandbox.playFromHistory(urlC, 'Movie C', 0, 30);
  inflight.get('303').resolve({ ok: false, status: 401 });
  await pC;
  assert.equal(authExpiredCalls, 1);
  assert.equal(navigations.length, 0, '401 must never navigate to player.html');
  assert.equal(toasts.some(t => /同步剧集列表失败|超时/.test(t.msg)), false, '401 must not fall through to sync failure toast');

  // 3) Re-reading deleted target on slow success does not resurrect it
  storage.setItem('viewingHistory', JSON.stringify([
    { url: urlC, title: 'Movie C', vod_id: '303', sourceName: 'srcC', episodeIndex: 0, playbackPosition: 30, episodes: ['old-c'] }
  ]));
  const pC2 = sandbox.playFromHistory(urlC, 'Movie C', 0, 30);
  storage.setItem('viewingHistory', JSON.stringify([]));
  inflight.get('303').resolve({
    ok: true,
    status: 200,
    json: async () => ({ episodes: ['new-c1'], episodeNames: ['C1'] })
  });
  await pC2;
  assert.deepEqual(JSON.parse(storage.getItem('viewingHistory')), []);
});

test('v1.9.3 #128.9: STEALTH_MODE from /api/auth/status blocks GitHub fetch & badge pre- and post-login', async () => {
  async function runScenario({ initialAuth, loginStealthStatus, expectRemote }) {
    const requestedUrls = [];
    const appendedElements = [];
    const passwordModal = createFakeElement('passwordModal', { classes: ['hidden'], style: { display: 'none' } });
    const passwordInput = createFakeElement('passwordInput', { value: 'pw' });
    const footerP = createFakeElement('footerP');
    footerP.insertAdjacentElement = (_pos, el) => appendedElements.push(el);
    const elements = new Map([
      ['passwordModal', passwordModal],
      ['passwordInput', passwordInput]
    ]);
    const doc = createDocumentStub(elements, {
      selectorMap: new Map([
        ['.footer p.text-gray-500.text-sm', () => footerP]
      ])
    });
    const storage = createMemoryStorage();
    let statusCalls = 0;
    const sandbox = {
      console: { log() {}, warn() {}, error() {} },
      URL,
      AbortController,
      setTimeout: (fn, ms, ...args) => { const id = setTimeout(fn, ms, ...args); id.unref?.(); return id; },
      clearTimeout,
      CustomEvent: class { constructor(type, init = {}) { this.type = type; this.detail = init.detail; } },
      localStorage: storage,
      document: doc,
      __ENV__: { PASSWORD_PROTECTED: true },
      location: { origin: 'https://stealth.example' },
      fetch: async url => {
        const target = String(url);
        requestedUrls.push(target);
        if (target === '/api/auth/status') {
          statusCalls += 1;
          if (initialAuth) {
            return { ok: true, json: async () => ({ configured: true, authenticated: true, stealth: true }) };
          }
          if (statusCalls === 1) {
            return { ok: true, json: async () => ({ configured: true, authenticated: false }) };
          }
          return loginStealthStatus;
        }
        if (target === '/api/auth/login') {
          return { ok: true, json: async () => ({ ok: true }) };
        }
        return { ok: true, text: async () => '202612301800\n' };
      }
    };
    sandbox.window = sandbox;
    vm.createContext(sandbox);
    vm.runInContext(await readProjectFile('js/password.js'), sandbox);
    vm.runInContext(await readProjectFile('js/version-check.js'), sandbox);

    doc.dispatchEvent(new sandbox.CustomEvent('DOMContentLoaded'));
    await sandbox.waitForPasswordReady();
    if (!initialAuth) {
      await sandbox.handlePasswordSubmit();
    }
    await new Promise(r => setTimeout(r, 30));

    const githubCalls = requestedUrls.filter(u => /github\.com|githubusercontent\.com/.test(u));
    if (expectRemote) {
      assert.equal(githubCalls.length, 1);
      assert.equal(appendedElements.length, 1);
    } else {
      assert.equal(githubCalls.length, 0, `unexpected GitHub requests: ${githubCalls.join(', ')}`);
      assert.equal(requestedUrls.includes('/VERSION.txt'), false, 'stealth mode must not render version check');
      assert.equal(appendedElements.length, 0, 'stealth mode must not append footer version badge');
    }
    return sandbox;
  }

  // Pre-authenticated stealth session
  const preAuth = await runScenario({ initialAuth: true, expectRemote: false });
  assert.equal(preAuth.__ENV__.STEALTH_MODE, true);

  // Interactive login onto stealth node (pre-login status hides stealth flag)
  const postLoginStealth = await runScenario({
    initialAuth: false,
    loginStealthStatus: { ok: true, json: async () => ({ configured: true, authenticated: true, stealth: true }) },
    expectRemote: false
  });
  assert.equal(postLoginStealth.__ENV__.STEALTH_MODE, true);

  // Post-login status error fails closed without leaking GitHub requests
  await runScenario({
    initialAuth: false,
    loginStealthStatus: { ok: false, status: 502 },
    expectRemote: false
  });

  // Normal non-stealth node still fetches version & renders badge after login
  await runScenario({
    initialAuth: false,
    loginStealthStatus: { ok: true, json: async () => ({ configured: true, authenticated: true }) },
    expectRemote: true
  });
});

test('v1.9.3 #127.12: app.js delegates yellowFilterEnabled checks and defaults to true', async () => {
  const storage = createMemoryStorage({
    hasInitializedDefaults: 'true',
    selectedAPIs: '[]',
    customAPIs: '[]'
  });
  const yellowToggle = createFakeElement('yellowFilterToggle');
  const toggleWrapper = createFakeElement('toggleWrapper');
  const toggleCard = createFakeElement('toggleCard');
  toggleWrapper.parentNode = toggleCard;
  yellowToggle.closest = () => toggleWrapper;
  const apiCheckboxes = createFakeElement('apiCheckboxes');
  const elements = new Map([
    ['yellowFilterToggle', yellowToggle],
    ['apiCheckboxes', apiCheckboxes],
    ['searchInput', createFakeElement('searchInput')],
    ['customApisList', createFakeElement('customApisList')],
    ['selectedApiCount', createFakeElement('selectedApiCount')]
  ]);
  const doc = createDocumentStub(elements);
  const origCreateElement = doc.createElement;
  doc.createElement = tag => {
    const el = origCreateElement(tag);
    el.querySelector = sel => (sel === 'input' ? createFakeElement('', { tagName: 'input' }) : null);
    return el;
  };

  // Fallback path (no global isYellowFilterEnabled): unset defaults to true
  const fallbackSandbox = {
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
    URL,
    AbortController,
    Event: class { constructor(type, init = {}) { this.type = type; this.bubbles = init.bubbles; } },
    HTMLInputElement: createFakeInputConstructor(),
    renderSearchHistory() {},
    setTimeout: () => 1,
    clearTimeout,
    localStorage: storage,
    document: doc
  };
  fallbackSandbox.window = fallbackSandbox;
  vm.createContext(fallbackSandbox);
  vm.runInContext(await readProjectFile('js/config.js'), fallbackSandbox);
  vm.runInContext(await readProjectFile('js/customer_site.js'), fallbackSandbox);
  vm.runInContext(await readProjectFile('js/app.js'), fallbackSandbox);
  doc.dispatchEvent({ type: 'DOMContentLoaded' });
  assert.equal(yellowToggle.checked, true, 'unset yellowFilterEnabled must default to true');
  assert.equal(fallbackSandbox.filterYellowContentResults([{ type_name: '伦理片', vod_name: 'x' }]).length, 0);

  // Only explicit 'false' disables filtering
  storage.setItem('yellowFilterEnabled', 'false');
  assert.equal(fallbackSandbox.filterYellowContentResults([{ type_name: '伦理片', vod_name: 'x' }]).length, 1);

  // Helper delegation path: app.js prefers global isYellowFilterEnabled() when defined
  let helperCalls = 0;
  let helperValue = true;
  fallbackSandbox.HIDE_BUILTIN_ADULT_APIS = false;
  fallbackSandbox.isYellowFilterEnabled = () => {
    helperCalls += 1;
    return helperValue;
  };
  storage.setItem('yellowFilterEnabled', 'false'); // overridden by helper returning true
  fallbackSandbox.addAdultAPI();
  assert.ok(helperCalls > 0, 'addAdultAPI must call isYellowFilterEnabled()');
  assert.equal(apiCheckboxes.children.some(c => c.id === 'adultdiv'), false);

  helperValue = false;
  fallbackSandbox.API_SITES.testAdult = { name: 'AdultTest', api: 'https://adult.example', adult: true };
  fallbackSandbox.addAdultAPI();
  assert.equal(apiCheckboxes.children.some(c => c.id === 'adultdiv'), true);
});
