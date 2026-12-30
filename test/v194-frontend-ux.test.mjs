import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import vm from 'node:vm';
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

function createMiniDom() {
  const docListeners = new Map();
  const byId = new Map();
  const observers = [];

  class FakeEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.detail = init.detail;
      this.key = init.key || '';
      this.shiftKey = Boolean(init.shiftKey);
      this.target = init.target || null;
      this.defaultPrevented = false;
      this.propagationStopped = false;
    }
    preventDefault() { this.defaultPrevented = true; }
    stopPropagation() { this.propagationStopped = true; }
  }

  class FakeMutationObserver {
    constructor(callback) {
      this.callback = callback;
      this.targets = [];
      this.disconnected = false;
      observers.push(this);
    }
    observe(target, options) {
      this.targets.push({ target, options });
    }
    disconnect() {
      this.disconnected = true;
    }
  }

  function notifyObservers(mutation) {
    for (const obs of [...observers]) {
      if (obs.disconnected) continue;
      for (const { target, options } of obs.targets) {
        if (mutation.type === 'childList' && options.childList && target === mutation.target) {
          obs.callback([mutation], obs);
        } else if (mutation.type === 'attributes' && options.attributes && target === mutation.target) {
          if (!options.attributeFilter || options.attributeFilter.includes(mutation.attributeName)) {
            obs.callback([mutation], obs);
          }
        }
      }
    }
  }

  let activeElement = null;

  function makeElement(tagName, id = '') {
    const classes = new Set();
    const attrs = new Map();
    const listeners = new Map();
    const children = [];
    const styleObj = new Proxy({}, {
      set(target, prop, value) {
        const prev = target[prop];
        target[prop] = value;
        if (prop === 'display' && prev !== value) {
          notifyObservers({ type: 'attributes', target: el, attributeName: 'style' });
        }
        return true;
      }
    });

    const dataset = new Proxy({}, {
      get(target, prop) { return target[prop]; },
      set(target, prop, value) {
        target[prop] = String(value);
        const attrName = 'data-' + String(prop).replace(/[A-Z]/g, ch => '-' + ch.toLowerCase());
        attrs.set(attrName, String(value));
        return true;
      }
    });

    const el = {
      nodeType: 1,
      tagName: String(tagName || 'DIV').toUpperCase(),
      id,
      type: '',
      hidden: false,
      disabled: false,
      tabIndex: ['BUTTON', 'INPUT', 'SELECT', 'TEXTAREA', 'A'].includes(String(tagName || 'DIV').toUpperCase()) ? 0 : -1,
      isConnected: false,
      parentNode: null,
      children,
      dataset,
      style: styleObj,
      _text: '',
      _innerHTML: '',
      get className() {
        return [...classes].join(' ');
      },
      set className(value) {
        classes.clear();
        for (const cls of String(value || '').split(/\s+/).filter(Boolean)) classes.add(cls);
        notifyObservers({ type: 'attributes', target: el, attributeName: 'class' });
      },
      classList: {
        add: (...names) => {
          for (const n of names) if (n) classes.add(n);
          notifyObservers({ type: 'attributes', target: el, attributeName: 'class' });
        },
        remove: (...names) => {
          for (const n of names) classes.delete(n);
          notifyObservers({ type: 'attributes', target: el, attributeName: 'class' });
        },
        contains: name => classes.has(name),
        toggle: (name, force) => {
          const next = force === undefined ? !classes.has(name) : Boolean(force);
          if (next) classes.add(name);
          else classes.delete(name);
          notifyObservers({ type: 'attributes', target: el, attributeName: 'class' });
          return next;
        }
      },
      get textContent() {
        if (children.length === 0) return el._text;
        return children.map(c => (c.nodeType === 3 ? c.nodeValue : c.textContent)).join('');
      },
      set textContent(value) {
        children.length = 0;
        el._text = String(value ?? '');
      },
      get innerHTML() {
        return el._innerHTML;
      },
      set innerHTML(value) {
        el._innerHTML = String(value ?? '');
        children.length = 0;
        // Minimal structural parser for test fixtures (first-run guide & movie source panel)
        const h3Match = el._innerHTML.match(/<h3[^>]*>([^<]*)<\/h3>/i);
        if (h3Match) {
          const h3 = makeElement('h3');
          h3.textContent = h3Match[1];
          el.appendChild(h3);
        }
        const spanClose = el._innerHTML.match(/<button[^>]*class="modal-close"[^>]*>([\s\S]*?)<\/button>/i);
        if (spanClose) {
          const btn = makeElement('button');
          btn.className = 'modal-close';
          btn.textContent = spanClose[1];
          el.appendChild(btn);
        }
        const actionBtnMatches = [...el._innerHTML.matchAll(/<button[^>]*onclick="(?!dismissFirstRunGuide)[^"]*"[^>]*>([\s\S]*?)<\/button>/gi)];
        for (const m of actionBtnMatches) {
          const btn = makeElement('button');
          btn.textContent = m[1];
          el.appendChild(btn);
        }
        const dismissMatches = [...el._innerHTML.matchAll(/<button(?![^>]*class="modal-close")[^>]*onclick="dismissFirstRunGuide\(\)"[^>]*>([\s\S]*?)<\/button>/gi)];
        for (const m of dismissMatches) {
          const btn = makeElement('button');
          btn.textContent = m[1];
          el.appendChild(btn);
        }
        if (el._innerHTML.includes('ios-install-hint-text')) {
          const textDiv = makeElement('div');
          textDiv.className = 'ios-install-hint-text';
          const span = makeElement('span');
          textDiv.appendChild(span);
          const closeBtn = makeElement('button');
          closeBtn.className = 'ios-install-hint-close';
          el.appendChild(textDiv);
          el.appendChild(closeBtn);
        }
      },
      get firstChild() {
        return children[0] || null;
      },
      getAttribute: name => {
        if (name === 'id') return el.id || null;
        if (name === 'class') return el.className || null;
        return attrs.has(name) ? attrs.get(name) : null;
      },
      setAttribute: (name, val) => {
        const s = String(val);
        attrs.set(name, s);
        if (name === 'id') {
          if (el.id) byId.delete(el.id);
          el.id = s;
          if (el.isConnected) byId.set(s, el);
        } else if (name.startsWith('data-')) {
          const camel = name.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
          dataset[camel] = s;
        }
      },
      removeAttribute: name => {
        attrs.delete(name);
      },
      appendChild(child) {
        if (child.parentNode && child.parentNode !== el) {
          child.parentNode.children.splice(child.parentNode.children.indexOf(child), 1);
        } else if (child.parentNode === el) {
          const idx = children.indexOf(child);
          if (idx !== -1) children.splice(idx, 1);
        }
        child.parentNode = el;
        children.push(child);
        if (el.isConnected) registerTree(child, true);
        notifyObservers({ type: 'childList', target: el, addedNodes: [child], removedNodes: [] });
        return child;
      },
      insertBefore(node, ref) {
        const existingIdx = children.indexOf(node);
        if (existingIdx !== -1) children.splice(existingIdx, 1);
        if (node.parentNode && node.parentNode !== el) {
          const oldIdx = node.parentNode.children.indexOf(node);
          if (oldIdx !== -1) node.parentNode.children.splice(oldIdx, 1);
        }
        node.parentNode = el;
        const refIdx = ref ? children.indexOf(ref) : -1;
        if (refIdx === -1) children.push(node);
        else children.splice(refIdx, 0, node);
        if (el.isConnected) registerTree(node, true);
        notifyObservers({ type: 'childList', target: el, addedNodes: [node], removedNodes: [] });
        return node;
      },
      remove() {
        if (el.parentNode) {
          const parent = el.parentNode;
          const idx = parent.children.indexOf(el);
          if (idx !== -1) parent.children.splice(idx, 1);
          el.parentNode = null;
          registerTree(el, false);
          notifyObservers({ type: 'childList', target: parent, addedNodes: [], removedNodes: [el] });
        }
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
        if (!evt.target) evt.target = el;
        for (const fn of [...(listeners.get(evt.type) || [])]) fn(evt);
      },
      click() {
        el.dispatchEvent(new FakeEvent('click', { target: el }));
      },
      focus() {
        activeElement = el;
      },
      getClientRects() {
        if (el.hidden || el.style.display === 'none' || classes.has('hidden')) return [];
        return [{ width: 10, height: 10 }];
      },
      querySelectorAll(selector) {
        const out = [];
        const parts = selector.split(',').map(s => s.trim()).filter(Boolean);
        const matchSingle = (node, part) => {
          if (!node || node.nodeType !== 1) return false;
          if (part === 'button[data-source-code]') return node.tagName === 'BUTTON' && node.getAttribute('data-source-code') !== null;
          if (part === 'h2' || part === 'h3' || part === 'h4') return node.tagName === part.toUpperCase();
          if (part === 'span') return node.tagName === 'SPAN';
          if (part.startsWith('.')) return node.classList.contains(part.slice(1));
          if (part.startsWith('#')) return node.id === part.slice(1);
          if (part === '[role="dialog"]') return node.getAttribute('role') === 'dialog';
          if (part === 'button:not([disabled])') return node.tagName === 'BUTTON' && !node.disabled;
          if (part === '[tabindex]:not([tabindex="-1"])') return node.tabIndex >= 0 && node.getAttribute('tabindex') !== null;
          return false;
        };
        const matchesPart = (node, part) => {
          const chain = part.split(/\s+/).filter(Boolean);
          if (!chain.length || !matchSingle(node, chain.at(-1))) return false;
          let ancestor = node.parentNode;
          for (let i = chain.length - 2; i >= 0; i--) {
            let found = false;
            while (ancestor) {
              if (matchSingle(ancestor, chain[i])) {
                found = true;
                ancestor = ancestor.parentNode;
                break;
              }
              ancestor = ancestor.parentNode;
            }
            if (!found) return false;
          }
          return true;
        };
        const matches = node => parts.some(part => matchesPart(node, part));
        const walk = node => {
          for (const child of node.children) {
            if (child.nodeType !== 1) continue;
            if (matches(child)) out.push(child);
            walk(child);
          }
        };
        walk(el);
        return out;
      },
      querySelector(selector) {
        return el.querySelectorAll(selector)[0] || null;
      }
    };

    if (id) el.id = id;
    return el;
  }

  function makeTextNode(value) {
    return {
      nodeType: 3,
      nodeValue: String(value ?? ''),
      parentNode: null
    };
  }

  function registerTree(node, connected) {
    if (!node || node.nodeType !== 1) return;
    node.isConnected = connected;
    if (node.id) {
      if (connected) byId.set(node.id, node);
      else byId.delete(node.id);
    }
    for (const child of node.children) registerTree(child, connected);
  }

  const body = makeElement('body');
  body.isConnected = true;

  const document = {
    readyState: 'loading',
    body,
    get activeElement() { return activeElement || body; },
    createElement: tag => makeElement(tag),
    createTextNode: text => makeTextNode(text),
    getElementById: id => byId.get(id) || null,
    querySelector: sel => body.querySelector(sel),
    querySelectorAll: sel => body.querySelectorAll(sel),
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = docListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx !== -1) list.splice(idx, 1);
    },
    dispatchEvent(evt) {
      for (const fn of [...(docListeners.get(evt.type) || [])]) fn(evt);
    }
  };

  return { document, FakeEvent, FakeMutationObserver, makeElement, makeTextNode };
}

test('UX #127.8: touch/TV delete actions are visible without hover and history items support keyboard activation', async () => {
  const [ui, douban, styles, theme] = await Promise.all([
    readProjectFile('js/ui.js'),
    readProjectFile('js/douban.js'),
    readProjectFile('css/styles.css'),
    readProjectFile('css/theme.css')
  ]);

  // History item delete button & keyboard semantics
  assert.match(ui, /<div class="history-item cursor-pointer relative group" role="button" tabindex="0"/);
  assert.match(ui, /onkeydown="if \(event\.target === this && \(event\.key === 'Enter' \|\| event\.key === ' '\)\) \{ event\.preventDefault\(\); playFromHistory\(/);
  assert.match(ui, /<button type="button" onclick="event\.stopPropagation\(\); deleteHistoryItem\(/);
  assert.match(ui, /onkeydown="event\.stopPropagation\(\)"/);
  assert.match(ui, /class="touch-visible-action absolute right-2 top-2/);
  assert.doesNotMatch(ui, /deleteHistoryItem[\s\S]{0,160}opacity-0 group-hover:opacity-100/);

  // Douban tag delete button & required label
  assert.match(douban, /deleteBtn\.className = 'delete-tag-btn touch-visible-action /);
  assert.match(douban, /requiredLabel\.className = 'touch-visible-action /);
  assert.doesNotMatch(douban, /delete-tag-btn[^']*opacity-0 group-hover:opacity-100/);

  // CSS visibility rules: default visible, hidden only on hover-capable fine pointers, visible in narrow/TV
  assert.match(styles, /\.touch-visible-action\s*\{[^}]*opacity:\s*0\.(?:7|8)/);
  assert.match(styles, /@media \(hover: hover\) and \(pointer: fine\)\s*\{[\s\S]*?\.touch-visible-action\s*\{[^}]*opacity:\s*0;/);
  assert.match(styles, /html\.tv-mode \.touch-visible-action,\s*body\.tv-mode \.touch-visible-action\s*\{[^}]*opacity:\s*0\.85;/);
  assert.match(styles, /\.history-item:focus-visible/);
  assert.match(theme, /\.history-item:focus-visible/);

  // Execute actual loadViewingHistory() output check
  const historyList = { innerHTML: '', classList: { add() {} } };
  const sandbox = {
    window: {},
    localStorage: createMemoryStorage({
      viewingHistory: JSON.stringify([{
        url: 'player.html?url=https%3A%2F%2Fcdn.example%2Fa.m3u8',
        title: '测试影片',
        sourceName: '源A',
        episodeIndex: 1,
        playbackPosition: 20,
        duration: 100,
        timestamp: Date.now()
      }])
    }),
    document: {
      getElementById: id => (id === 'historyList' ? historyList : null),
      addEventListener() {}
    },
    console,
    URL,
    Date,
    Number,
    Array,
    JSON,
    encodeURIComponent,
    decodeURIComponent
  };
  sandbox.window.addEventListener = () => {};
  sandbox.window.escapeHtmlAttr = s => String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  sandbox.escapeHtmlAttr = sandbox.window.escapeHtmlAttr;
  sandbox.inlineJsArg = v => JSON.stringify(String(v ?? '')).replace(/"/g, '&quot;');
  vm.createContext(sandbox);
  vm.runInContext(ui, sandbox);
  sandbox.loadViewingHistory();
  assert.match(historyList.innerHTML, /class="history-item cursor-pointer relative group" role="button" tabindex="0"/);
  assert.match(historyList.innerHTML, /class="touch-visible-action absolute right-2 top-2/);
  assert.match(historyList.innerHTML, /aria-label="删除记录 测试影片"/);
});

test('UX #127.9: refreshMovieSourcePanel updates buttons in place by data-source-code and preserves focus', async () => {
  const appSource = await readProjectFile('js/app.js');
  // Must not replace outerHTML of #movieSourcePanel
  assert.doesNotMatch(appSource, /panel\.outerHTML\s*=/);

  const dom = createMiniDom();
  const modalContent = dom.makeElement('div', 'modalContent');
  dom.document.body.appendChild(modalContent);

  const panel = dom.makeElement('section', 'movieSourcePanel');
  const optionsWrap = dom.makeElement('div');
  optionsWrap.className = 'source-probe-options';
  panel.appendChild(optionsWrap);

  const makeOptionBtn = (code, label, statusText, statusCls) => {
    const btn = dom.makeElement('button');
    btn.type = 'button';
    btn.className = 'source-probe-option';
    btn.dataset.sourceCode = code;
    btn.setAttribute('data-source-code', code);
    const nameEl = dom.makeElement('span');
    nameEl.className = 'source-probe-name';
    nameEl.appendChild(dom.makeTextNode(label));
    const statusEl = dom.makeElement('span');
    statusEl.className = `source-probe-status ${statusCls}`;
    statusEl.textContent = statusText;
    btn.appendChild(nameEl);
    btn.appendChild(statusEl);
    return btn;
  };

  const btnA = makeOptionBtn('src_a', '资源A', '测速中…', 'pending');
  const btnB = makeOptionBtn('src_b', '资源B', '测速中…', 'pending');
  optionsWrap.appendChild(btnA);
  optionsWrap.appendChild(btnB);
  modalContent.appendChild(panel);
  btnA.focus();

  const sandbox = {
    window: {
      SourceSpeed: {
        scoreResult: speed => (speed?.kbps || 0),
        describeResult: speed => ({ label: `${speed.kbps} KB/s · 流畅`, title: `延迟 ${speed.latencyMs}ms` })
      }
    },
    document: dom.document,
    localStorage: createMemoryStorage(),
    DEFAULT_SELECTED_APIS: [],
    API_SITES: {},
    console,
    URL,
    AbortController,
    CustomEvent: dom.FakeEvent,
    setTimeout,
    clearTimeout,
    encodeURIComponent,
    escapeHtmlAttr: s => String(s)
  };
  vm.createContext(sandbox);
  vm.runInContext(appSource, sandbox);

  const session = {
    selectedIndex: 0,
    controller: new AbortController(),
    entries: [
      { sourceCode: 'src_a', name: '资源A', vodId: '1', status: 'ok', speed: { kbps: 500, latencyMs: 120, verdict: 'ok' }, error: '' },
      { sourceCode: 'src_b', name: '资源B', vodId: '2', status: 'ok', speed: { kbps: 1800, latencyMs: 60, verdict: 'smooth' }, error: '' }
    ]
  };
  vm.runInContext('activeMovieSourceSession = null;', sandbox);
  sandbox.__testSession = session;
  vm.runInContext('activeMovieSourceSession = __testSession;', sandbox);

  sandbox.refreshMovieSourcePanel(session);
  // Same DOM node instances preserved and focus did not drop to body
  assert.equal(optionsWrap.children[0], btnA);
  assert.equal(optionsWrap.children[1], btnB);
  assert.equal(dom.document.activeElement, btnA);
  assert.equal(btnA.classList.contains('is-active'), true);
  assert.equal(btnA.classList.contains('is-best'), false);
  assert.equal(btnB.classList.contains('is-best'), true);
  assert.equal(btnB.querySelector('.source-probe-best')?.textContent, '推荐');
  assert.equal(btnB.querySelector('.source-probe-status')?.textContent, '1800 KB/s · 流畅');
  assert.equal(btnB.querySelector('.source-probe-status')?.className, 'source-probe-status good');
  assert.equal(btnB.getAttribute('title'), '延迟 60ms');

  // Reordering entries reuses the exact same DOM elements in the new order
  session.entries.reverse();
  session.selectedIndex = 1;
  sandbox.refreshMovieSourcePanel(session);
  assert.equal(optionsWrap.children[0], btnB);
  assert.equal(optionsWrap.children[1], btnA);
  assert.equal(btnA.classList.contains('is-active'), true);
  assert.equal(btnB.classList.contains('is-best'), true);
  assert.equal(dom.document.activeElement, btnA);
  assert.equal(btnA.getAttribute('onclick'), 'selectMovieSource(1)');
  assert.equal(btnB.getAttribute('onclick'), 'selectMovieSource(0)');
});

test('UX #127.9: loadMovieSourceDetail clears entry.detailPromise on failure so retry succeeds', async () => {
  const appSource = await readProjectFile('js/app.js');
  let attempts = 0;
  const sandbox = {
    window: { handleAuthExpired() {} },
    document: { addEventListener() {}, getElementById: () => null },
    localStorage: createMemoryStorage(),
    DEFAULT_SELECTED_APIS: [],
    API_SITES: { src_a: { name: '源A' } },
    console,
    URL,
    AbortController,
    Date,
    encodeURIComponent,
    fetch: async () => {
      attempts += 1;
      if (attempts === 1) throw new Error('network down');
      return { ok: true, status: 200, json: async () => ({ episodes: ['https://cdn.example/1.m3u8'] }) };
    }
  };
  vm.createContext(sandbox);
  vm.runInContext(appSource, sandbox);

  const session = { controller: new AbortController() };
  const entry = { sourceCode: 'src_a', vodId: '42', detailPromise: null };

  await assert.rejects(() => sandbox.loadMovieSourceDetail(session, entry), /network down/);
  assert.equal(entry.detailPromise, null);

  const detail = await sandbox.loadMovieSourceDetail(session, entry);
  assert.equal(attempts, 2);
  assert.deepEqual(detail.episodes, ['https://cdn.example/1.m3u8']);
  assert.ok(entry.detailPromise);
});

test('UX #127.10: disclaimer -> firstRunGuide -> iosInstallHint queue serially and firstRunGuideModal is accessible', async () => {
  const [indexPageSrc, onboardingSrc, iosInstallSrc, modalA11ySrc] = await Promise.all([
    readProjectFile('js/index-page.js'),
    readProjectFile('js/onboarding.js'),
    readProjectFile('js/ios-install.js'),
    readProjectFile('js/modal-accessibility.js')
  ]);

  const dom = createMiniDom();
  const storage = createMemoryStorage();
  const timers = [];
  let nextTimerId = 1;
  const fakeSetTimeout = (fn, ms) => {
    const id = nextTimerId++;
    timers.push({ id, fn, ms, cleared: false });
    return id;
  };
  const fakeClearTimeout = id => {
    const t = timers.find(item => item.id === id);
    if (t) t.cleared = true;
  };
  const flushTimers = () => {
    while (true) {
      const pending = timers.find(t => !t.cleared);
      if (!pending) break;
      pending.cleared = true;
      pending.fn();
    }
  };

  const searchInput = dom.makeElement('input', 'searchInput');
  const disclaimerModal = dom.makeElement('div', 'disclaimerModal');
  disclaimerModal.style.display = 'none';
  const acceptBtn = dom.makeElement('button', 'acceptDisclaimerBtn');
  disclaimerModal.appendChild(acceptBtn);
  dom.document.body.appendChild(searchInput);
  dom.document.body.appendChild(disclaimerModal);

  const windowObj = {
    location: { pathname: '/', search: '', href: 'https://libretv.example/' },
    history: { replaceState() {} },
    waitForPasswordReady: async () => {},
    isAuthReadyForApp: () => true,
    matchMedia: () => ({ matches: false }),
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout
  };
  const sandbox = {
    window: windowObj,
    document: dom.document,
    navigator: {
      userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) Mobile Safari/604.1',
      platform: 'iPhone',
      maxTouchPoints: 5,
      standalone: false
    },
    localStorage: storage,
    CustomEvent: dom.FakeEvent,
    MutationObserver: dom.FakeMutationObserver,
    URLSearchParams,
    console,
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout
  };
  vm.createContext(sandbox);
  vm.runInContext(modalA11ySrc, sandbox);
  vm.runInContext(onboardingSrc, sandbox);
  vm.runInContext(iosInstallSrc, sandbox);
  vm.runInContext(indexPageSrc, sandbox);

  dom.document.dispatchEvent(new dom.FakeEvent('DOMContentLoaded'));
  await new Promise(resolve => setImmediate(resolve));
  flushTimers();

  // Step 1: Only disclaimerModal is visible
  assert.equal(disclaimerModal.style.display, 'flex');
  assert.equal(dom.document.getElementById('firstRunGuideModal'), null);
  assert.equal(dom.document.querySelector('.ios-install-hint'), null);

  // Close disclaimer -> only firstRunGuideModal opens
  acceptBtn.click();
  flushTimers();
  assert.equal(disclaimerModal.style.display, 'none');
  const guideModal = dom.document.getElementById('firstRunGuideModal');
  assert.ok(guideModal, 'firstRunGuideModal should open after disclaimer closes');
  assert.equal(guideModal.getAttribute('role'), 'dialog');
  assert.equal(guideModal.getAttribute('aria-modal'), 'true');
  assert.equal(dom.document.querySelector('.ios-install-hint'), null);

  // Tab trap works inside firstRunGuideModal
  const focusableButtons = guideModal.querySelectorAll('button:not([disabled])');
  assert.ok(focusableButtons.length >= 2);
  focusableButtons.at(-1).focus();
  const tabEvent = new dom.FakeEvent('keydown', { key: 'Tab' });
  guideModal.dispatchEvent(tabEvent);
  assert.equal(tabEvent.defaultPrevented, true);
  assert.equal(dom.document.activeElement, focusableButtons[0]);

  // Escape closes firstRunGuideModal via modal-accessibility -> ios-install-hint opens
  const escEvent = new dom.FakeEvent('keydown', { key: 'Escape' });
  guideModal.dispatchEvent(escEvent);
  assert.equal(escEvent.defaultPrevented, true);
  assert.equal(dom.document.getElementById('firstRunGuideModal'), null);
  flushTimers();

  const iosBanner = dom.document.querySelector('.ios-install-hint');
  assert.ok(iosBanner, 'ios-install-hint should appear only after firstRunGuideModal closes');
  assert.equal(storage.getItem('hasSeenDisclaimer'), 'true');
  assert.equal(storage.getItem(windowObj.FIRST_RUN_GUIDE_KEY), windowObj.FIRST_RUN_GUIDE_VERSION);
});

test('UX #127.10: Escape closing disclaimer advances queue, and skipped modals still show ios-install-hint', async () => {
  const [indexPageSrc, onboardingSrc, iosInstallSrc, modalA11ySrc] = await Promise.all([
    readProjectFile('js/index-page.js'),
    readProjectFile('js/onboarding.js'),
    readProjectFile('js/ios-install.js'),
    readProjectFile('js/modal-accessibility.js')
  ]);

  // Case 1: Escape closes disclaimer -> firstRunGuide opens
  {
    const dom = createMiniDom();
    const timers = [];
    const fakeSetTimeout = fn => { timers.push(fn); return timers.length; };
    const searchInput = dom.makeElement('input', 'searchInput');
    const disclaimerModal = dom.makeElement('div', 'disclaimerModal');
    disclaimerModal.style.display = 'none';
    dom.document.body.appendChild(searchInput);
    dom.document.body.appendChild(disclaimerModal);

    const sandbox = {
      window: {
        location: { pathname: '/', search: '', href: 'https://libretv.example/' },
        history: { replaceState() {} },
        waitForPasswordReady: async () => {},
        isAuthReadyForApp: () => true,
        matchMedia: () => ({ matches: false }),
        setTimeout: fakeSetTimeout,
        clearTimeout() {}
      },
      document: dom.document,
      navigator: { userAgent: 'iPhone', platform: 'iPhone', maxTouchPoints: 5, standalone: false },
      localStorage: createMemoryStorage(),
      CustomEvent: dom.FakeEvent,
      MutationObserver: dom.FakeMutationObserver,
      URLSearchParams,
      console,
      setTimeout: fakeSetTimeout,
      clearTimeout() {}
    };
    vm.createContext(sandbox);
    vm.runInContext(modalA11ySrc, sandbox);
    vm.runInContext(onboardingSrc, sandbox);
    vm.runInContext(iosInstallSrc, sandbox);
    vm.runInContext(indexPageSrc, sandbox);

    dom.document.dispatchEvent(new dom.FakeEvent('DOMContentLoaded'));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(disclaimerModal.style.display, 'flex');

    disclaimerModal.dispatchEvent(new dom.FakeEvent('keydown', { key: 'Escape' }));
    while (timers.length) timers.shift()();
    assert.equal(disclaimerModal.style.display, 'none');
    assert.ok(dom.document.getElementById('firstRunGuideModal'));
    assert.equal(dom.document.querySelector('.ios-install-hint'), null);
  }

  // Case 2: Both disclaimer and guide already seen -> ios-install-hint shows directly
  {
    const dom = createMiniDom();
    const timers = [];
    const fakeSetTimeout = fn => { timers.push(fn); return timers.length; };
    const searchInput = dom.makeElement('input', 'searchInput');
    const disclaimerModal = dom.makeElement('div', 'disclaimerModal');
    disclaimerModal.style.display = 'none';
    dom.document.body.appendChild(searchInput);
    dom.document.body.appendChild(disclaimerModal);

    const sandbox = {
      window: {
        location: { pathname: '/', search: '', href: 'https://libretv.example/' },
        history: { replaceState() {} },
        waitForPasswordReady: async () => {},
        isAuthReadyForApp: () => true,
        matchMedia: () => ({ matches: false }),
        setTimeout: fakeSetTimeout,
        clearTimeout() {}
      },
      document: dom.document,
      navigator: { userAgent: 'iPhone', platform: 'iPhone', maxTouchPoints: 5, standalone: false },
      localStorage: createMemoryStorage({
        hasSeenDisclaimer: 'true',
        firstRunGuideSeen: '20260511-maintenance'
      }),
      CustomEvent: dom.FakeEvent,
      MutationObserver: dom.FakeMutationObserver,
      URLSearchParams,
      console,
      setTimeout: fakeSetTimeout,
      clearTimeout() {}
    };
    vm.createContext(sandbox);
    vm.runInContext(onboardingSrc, sandbox);
    vm.runInContext(iosInstallSrc, sandbox);
    vm.runInContext(indexPageSrc, sandbox);

    dom.document.dispatchEvent(new dom.FakeEvent('DOMContentLoaded'));
    await new Promise(resolve => setImmediate(resolve));
    while (timers.length) timers.shift()();

    assert.equal(disclaimerModal.style.display, 'none');
    assert.equal(dom.document.getElementById('firstRunGuideModal'), null);
    assert.ok(dom.document.querySelector('.ios-install-hint'));
  }

  // Case 3: Disclaimer seen, guide unseen -> guide opens then ios-install-hint after dismiss
  {
    const dom = createMiniDom();
    const timers = [];
    const fakeSetTimeout = fn => { timers.push(fn); return timers.length; };
    const searchInput = dom.makeElement('input', 'searchInput');
    const disclaimerModal = dom.makeElement('div', 'disclaimerModal');
    disclaimerModal.style.display = 'none';
    dom.document.body.appendChild(searchInput);
    dom.document.body.appendChild(disclaimerModal);

    const sandbox = {
      window: {
        location: { pathname: '/', search: '', href: 'https://libretv.example/' },
        history: { replaceState() {} },
        waitForPasswordReady: async () => {},
        isAuthReadyForApp: () => true,
        matchMedia: () => ({ matches: false }),
        setTimeout: fakeSetTimeout,
        clearTimeout() {}
      },
      document: dom.document,
      navigator: { userAgent: 'iPhone', platform: 'iPhone', maxTouchPoints: 5, standalone: false },
      localStorage: createMemoryStorage({ hasSeenDisclaimer: 'true' }),
      CustomEvent: dom.FakeEvent,
      MutationObserver: dom.FakeMutationObserver,
      URLSearchParams,
      console,
      setTimeout: fakeSetTimeout,
      clearTimeout() {}
    };
    vm.createContext(sandbox);
    vm.runInContext(onboardingSrc, sandbox);
    vm.runInContext(iosInstallSrc, sandbox);
    vm.runInContext(indexPageSrc, sandbox);

    dom.document.dispatchEvent(new dom.FakeEvent('DOMContentLoaded'));
    await new Promise(resolve => setImmediate(resolve));
    while (timers.length) timers.shift()();

    assert.ok(dom.document.getElementById('firstRunGuideModal'));
    assert.equal(dom.document.querySelector('.ios-install-hint'), null);
    sandbox.window.dismissFirstRunGuide();
    while (timers.length) timers.shift()();
    assert.ok(dom.document.querySelector('.ios-install-hint'));
  }
});

test('UX #127.9: refreshMovieSourcePanel renders initially when panel is absent', async () => {
  const appSource = await readProjectFile('js/app.js');
  let inserted = '';
  const modalContent = {
    insertAdjacentHTML(position, html) {
      assert.equal(position, 'afterbegin');
      inserted = html;
    }
  };
  const sandbox = {
    window: {
      SourceSpeed: {
        scoreResult: () => 0,
        describeResult: () => ({ label: '', title: '' })
      }
    },
    document: {
      addEventListener() {},
      getElementById: id => (id === 'modalContent' ? modalContent : null)
    },
    localStorage: createMemoryStorage(),
    DEFAULT_SELECTED_APIS: [],
    API_SITES: {},
    console,
    URL,
    AbortController,
    escapeHtmlAttr: s => String(s)
  };
  vm.createContext(sandbox);
  vm.runInContext(appSource, sandbox);

  const session = {
    selectedIndex: 0,
    controller: new AbortController(),
    entries: [{ sourceCode: 'src_x', name: '源X', vodId: '7', status: 'pending', speed: null, error: '' }]
  };
  sandbox.__testSession = session;
  vm.runInContext('activeMovieSourceSession = __testSession;', sandbox);
  sandbox.refreshMovieSourcePanel(session);
  assert.match(inserted, /id="movieSourcePanel"/);
  assert.match(inserted, /data-source-code="src_x"/);
});

test('UX #127.6b: playVideo passes year, kind and episodeName to player.html', async () => {
  const appSource = await readProjectFile('js/app.js');
  const locationObj = { href: 'https://libretv.example/s=test', origin: 'https://libretv.example' };
  const storage = createMemoryStorage();
  const sandbox = {
    window: {
      location: locationObj,
      ensurePasswordProtection() {}
    },
    document: { addEventListener() {}, getElementById: () => null },
    localStorage: storage,
    DEFAULT_SELECTED_APIS: [],
    API_SITES: {},
    console,
    URL,
    Date
  };
  vm.createContext(sandbox);
  vm.runInContext(appSource, sandbox);

  // Explicit metadata argument
  sandbox.playVideo(
    'https://cdn.example/ep2.m3u8',
    '测试剧集',
    'src_a',
    1,
    '1001',
    { year: '2024年', kind: 'tv', episodeName: '第02集' }
  );
  const explicitUrl = new URL(locationObj.href);
  assert.equal(explicitUrl.pathname, '/player.html');
  assert.equal(explicitUrl.searchParams.get('year'), '2024');
  assert.equal(explicitUrl.searchParams.get('kind'), 'tv');
  assert.equal(explicitUrl.searchParams.get('episodeName'), '第02集');

  // Fallback to currentVideoMeta & currentEpisodeNames populated by showDetails()
  locationObj.href = 'https://libretv.example/s=movie';
  vm.runInContext(`
    currentVideoMeta = { year: '2022', kind: 'movie' };
    currentEpisodeNames = ['HD中字', 'TC尝鲜'];
  `, sandbox);
  sandbox.playVideo('https://cdn.example/movie.m3u8', '测试电影', 'src_b', 0, '2002');
  const fallbackUrl = new URL(locationObj.href);
  assert.equal(fallbackUrl.searchParams.get('year'), '2022');
  assert.equal(fallbackUrl.searchParams.get('kind'), 'movie');
  assert.equal(fallbackUrl.searchParams.get('episodeName'), 'HD中字');

  // Missing metadata is omitted rather than sending empty query parameters
  vm.runInContext(`
    currentVideoMeta = { year: '', kind: '' };
    currentEpisodeNames = [];
  `, sandbox);
  sandbox.playVideo('https://cdn.example/other.m3u8', '无元数据', 'src_c', 0, '3003');
  const emptyMetaUrl = new URL(locationObj.href);
  assert.equal(emptyMetaUrl.searchParams.has('year'), false);
  assert.equal(emptyMetaUrl.searchParams.has('kind'), false);
  assert.equal(emptyMetaUrl.searchParams.has('episodeName'), false);
});
