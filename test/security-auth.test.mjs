import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { spawn } from 'node:child_process';
import test from 'node:test';
import vm from 'node:vm';

import * as auth from '../server-api/auth.mjs';
import { onRequest as middlewareOnRequest } from '../functions/_middleware.js';
import { onRequest as authOnRequest } from '../functions/api/auth/[[action]].js';
import { onRequest as proxyOnRequest, onOptions as proxyOnOptions } from '../functions/proxy/[[path]].js';

const rootDir = path.resolve(import.meta.dirname, '..');
const readProjectFile = rel => readFile(path.join(rootDir, rel), 'utf8');

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function startNodeServer(envOverrides = {}) {
  const port = await getFreePort();
  const base = `http://127.0.0.1:${port}`;
  const logs = [];
  const proc = spawn(process.execPath, ['server.mjs'], {
    cwd: rootDir,
    env: {
      PATH: process.env.PATH,
      HOST: '127.0.0.1',
      PORT: String(port),
      ...envOverrides
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  proc.stdout.on('data', chunk => logs.push(chunk.toString()));
  proc.stderr.on('data', chunk => logs.push(chunk.toString()));

  for (let i = 0; i < 60; i++) {
    if (proc.exitCode !== null) break;
    try {
      const res = await fetch(`${base}/VERSION.txt`);
      if (res.ok) return { proc, port, base, logs };
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 80));
  }
  proc.kill('SIGKILL');
  throw new Error(`server.mjs failed to start on ${base}:\n${logs.join('')}`);
}

async function stopNodeServer(proc) {
  if (!proc || proc.exitCode !== null) return;
  proc.kill('SIGTERM');
  await new Promise(resolve => {
    const timer = setTimeout(() => { proc.kill('SIGKILL'); resolve(); }, 2000);
    proc.once('exit', () => { clearTimeout(timer); resolve(); });
  });
}

function rawHttpStatus(port, rawPath) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: rawPath, method: 'GET' }, res => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on('error', reject);
    req.end();
  });
}

test('server-api/auth.mjs exports exact contract and enforces HMAC session security', async () => {
  assert.deepEqual(Object.keys(auth).sort(), [
    'SESSION_COOKIE_NAME',
    'SESSION_TTL_MS',
    'buildClearCookieHeader',
    'buildSetCookieHeader',
    'createSessionToken',
    'parseCookies',
    'renderEnvInjection',
    'resolvePasswordHash',
    'sha256Hex',
    'timingSafeEqualHex',
    'verifyPasswordInput',
    'verifySessionToken'
  ]);
  assert.equal(auth.SESSION_COOKIE_NAME, 'libretv_session');
  assert.equal(auth.SESSION_TTL_MS, 7 * 24 * 60 * 60 * 1000);

  // Known SHA-256 vector
  assert.equal(await auth.sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');

  const samplePass = 'test-pass-!@#';
  const sampleHash = await auth.sha256Hex(samplePass);
  const otherHash = await auth.sha256Hex('other-pass');

  // resolvePasswordHash precedence
  assert.equal(await auth.resolvePasswordHash({ password: samplePass, passwordHash: otherHash.toUpperCase() }), otherHash);
  assert.equal(await auth.resolvePasswordHash({ password: sampleHash.toUpperCase() }), sampleHash);
  assert.equal(await auth.resolvePasswordHash({ password: samplePass }), sampleHash);
  assert.equal(await auth.resolvePasswordHash({ password: samplePass, passwordHash: 'not-64-hex' }), sampleHash);
  assert.equal(await auth.resolvePasswordHash({}), '');

  // timingSafeEqualHex
  assert.equal(auth.timingSafeEqualHex(sampleHash, sampleHash.toUpperCase()), true);
  assert.equal(auth.timingSafeEqualHex(sampleHash, otherHash), false);
  assert.equal(auth.timingSafeEqualHex('', ''), false);
  assert.equal(auth.timingSafeEqualHex('abcd', 'abcde'), false);
  assert.equal(auth.timingSafeEqualHex(null, sampleHash), false);

  // parseCookies edge cases & prototype pollution guard
  const parsed = auth.parseCookies('a=1; libretv_session="v1.123"; libretv_session=second; __proto__=bad; constructor=bad; bad=%E0%A4%A; eq=x=y');
  assert.equal(parsed.a, '1');
  assert.equal(parsed.libretv_session, 'v1.123');
  assert.equal(parsed.bad, '%E0%A4%A');
  assert.equal(parsed.eq, 'x=y');
  assert.equal(Object.hasOwn(parsed, '__proto__'), false);
  assert.equal(Object.hasOwn(parsed, 'constructor'), false);

  // Session token creation, verification, expiry, clock skew, tampering, rotation
  const now = 1_750_000_000_000;
  const token = await auth.createSessionToken(sampleHash, now, auth.SESSION_TTL_MS);
  assert.match(token, /^v1\.\d+\.[a-f0-9]{32}\.[a-f0-9]{64}$/);
  assert.equal(await auth.verifySessionToken(token, sampleHash, now + 1000), true);
  assert.equal(await auth.verifySessionToken(token, sampleHash, now + auth.SESSION_TTL_MS), false, 'expired token');
  assert.equal(await auth.verifySessionToken(token, otherHash, now + 1000), false, 'rotated password');

  const tamperedSig = token.slice(0, -1) + (token.endsWith('0') ? '1' : '0');
  assert.equal(await auth.verifySessionToken(tamperedSig, sampleHash, now + 1000), false);

  const farFutureToken = await auth.createSessionToken(sampleHash, now, auth.SESSION_TTL_MS + 120_000);
  assert.equal(await auth.verifySessionToken(farFutureToken, sampleHash, now), false, 'beyond TTL+skew');

  // verifyPasswordInput
  assert.equal(await auth.verifyPasswordInput({ password: samplePass }, sampleHash), true);
  assert.equal(await auth.verifyPasswordInput({ hash: sampleHash.toUpperCase() }, sampleHash), true);
  assert.equal(await auth.verifyPasswordInput({ password: 'wrong' }, sampleHash), false);
  assert.equal(await auth.verifyPasswordInput({ hash: 'short' }, sampleHash), false);
  assert.equal(await auth.verifyPasswordInput({ password: samplePass }, ''), false);

  // Cookie builders
  assert.equal(
    auth.buildSetCookieHeader('tok', { secure: true, maxAgeSeconds: 604800 }),
    'libretv_session=tok; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800; Secure'
  );
  assert.equal(
    auth.buildSetCookieHeader('tok', { secure: false, maxAgeSeconds: 604800 }),
    'libretv_session=tok; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800'
  );
  assert.equal(
    auth.buildClearCookieHeader({ secure: true }),
    'libretv_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure'
  );

  // renderEnvInjection never leaks password or hash
  const renderedTrue = auth.renderEnvInjection('<script>window.__ENV__.PASSWORD = "{{PASSWORD}}";</script><!-- {{PASSWORD}} -->', { passwordConfigured: true });
  assert.ok(renderedTrue.includes('window.__ENV__.PASSWORD_PROTECTED = true; window.__ENV__.AUTH_MODE = "session";'));
  assert.ok(!renderedTrue.includes('{{PASSWORD}}'));
  const renderedFalse = auth.renderEnvInjection('<script>window.__ENV__.PASSWORD = "{{PASSWORD}}";</script>', { passwordConfigured: false });
  assert.ok(renderedFalse.includes('window.__ENV__.PASSWORD_PROTECTED = false; window.__ENV__.AUTH_MODE = "session";'));
});

test('Cloudflare Pages middleware, auth endpoint, and proxy enforce session cookies, SSRF, binary safety, and CORS stripping', async () => {
  const pass = 'cf-unit-pass-' + crypto.randomBytes(6).toString('hex');
  const hash = await auth.sha256Hex(pass);

  // Middleware
  const rawHtml = '<script>window.__ENV__ = {}; window.__ENV__.PASSWORD = "{{PASSWORD}}";</script>';
  const mwRes = await middlewareOnRequest({
    env: { PASSWORD_HASH: hash },
    next: async () => new Response(rawHtml, {
      status: 200,
      headers: { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': String(rawHtml.length) }
    })
  });
  assert.equal(mwRes.headers.get('content-length'), null);
  const mwHtml = await mwRes.text();
  assert.ok(mwHtml.includes('window.__ENV__.PASSWORD_PROTECTED = true; window.__ENV__.AUTH_MODE = "session";'));
  assert.ok(!mwHtml.includes(hash));
  assert.ok(!mwHtml.includes('{{PASSWORD}}'));

  // Auth endpoint: unconfigured, methods, limits, login, status, logout
  assert.equal((await authOnRequest({
    request: new Request('https://tv.example/api/auth/login', { method: 'POST', body: JSON.stringify({ password: 'x' }) }),
    env: {},
    params: { action: ['login'] }
  })).status, 503);
  assert.equal((await authOnRequest({
    request: new Request('https://tv.example/api/auth/login', { method: 'GET' }),
    env: { PASSWORD: pass },
    params: { action: ['login'] }
  })).status, 405);
  assert.equal((await authOnRequest({
    request: new Request('https://tv.example/api/auth/login', { method: 'POST', body: JSON.stringify({ password: 'a'.repeat(5000) }) }),
    env: { PASSWORD: pass },
    params: { action: ['login'] }
  })).status, 413);
  assert.equal((await authOnRequest({
    request: new Request('https://tv.example/api/auth/login', { method: 'POST', body: '{bad' }),
    env: { PASSWORD: pass },
    params: { action: ['login'] }
  })).status, 400);
  assert.equal((await authOnRequest({
    request: new Request('https://tv.example/api/auth/login', { method: 'POST', body: JSON.stringify({ password: 'wrong' }) }),
    env: { PASSWORD: pass },
    params: { action: ['login'] }
  })).status, 401);

  const loginRes = await authOnRequest({
    request: new Request('https://tv.example/api/auth/login', { method: 'POST', body: JSON.stringify({ password: pass }) }),
    env: { PASSWORD: pass },
    params: { action: ['login'] }
  });
  assert.equal(loginRes.status, 200);
  assert.equal(loginRes.headers.get('cache-control'), 'no-store');
  const setCookie = loginRes.headers.get('set-cookie') || '';
  assert.match(setCookie, /^libretv_session=v1\.\d+\.[a-f0-9]{32}\.[a-f0-9]{64}; Path=\/; HttpOnly; SameSite=Lax; Max-Age=604800; Secure$/);
  const cookie = setCookie.split(';')[0];

  const statusRes = await authOnRequest({
    request: new Request('https://tv.example/api/auth/status', { headers: { Cookie: cookie } }),
    env: { PASSWORD: pass },
    params: { action: ['status'] }
  });
  assert.deepEqual(await statusRes.json(), { configured: true, authenticated: true });

  const logoutRes = await authOnRequest({
    request: new Request('https://tv.example/api/auth/logout', { method: 'POST' }),
    env: { PASSWORD: pass },
    params: { action: ['logout'] }
  });
  assert.match(logoutRes.headers.get('set-cookie') || '', /libretv_session=;.*Max-Age=0; Secure$/);

  // Proxy function
  const origFetch = globalThis.fetch;
  try {
    // Rejects legacy ?auth= without cookie
    const unauth = await proxyOnRequest({
      request: new Request(`https://tv.example/proxy/${encodeURIComponent('https://cdn.example/a.m3u8')}?auth=${hash}`),
      env: { PASSWORD: pass },
      waitUntil() {}
    });
    assert.equal(unauth.status, 401);
    assert.equal(unauth.headers.get('access-control-allow-origin'), null);

    // onOptions emits no wildcard ACAO
    const optRes = await proxyOnOptions();
    assert.equal(optRes.status, 204);
    assert.equal(optRes.headers.get('access-control-allow-origin'), null);

    // SSRF blocking (IPv4, CGNAT, IPv6, hex-compressed IPv4-mapped, NAT64, 6to4)
    for (const target of [
      'http://localhost/x', 'http://sub.localhost/x', 'http://127.0.0.1/x',
      'http://10.0.0.1/x', 'http://100.100.100.200/latest/meta-data/', 'http://169.254.169.254/latest/meta-data/',
      'http://172.16.0.1/x', 'http://192.168.1.1/x', 'http://198.18.0.1/x', 'http://0.0.0.0/x',
      'http://[::1]/x', 'http://[::7f00:1]/x', 'http://[::ffff:127.0.0.1]/x', 'http://[::ffff:7f00:1]/x',
      'http://[64:ff9b::7f00:1]/x', 'http://[64:ff9b:1::1]/x', 'http://[fc00::1]/x', 'http://[fe80::1]/x',
      'http://[2002:7f00:0001::1]/x', 'http://2130706433/x', 'http://0x7f000001/x'
    ]) {
      const r = await proxyOnRequest({
        request: new Request(`https://tv.example/proxy/${encodeURIComponent(target)}`, { headers: { Cookie: cookie } }),
        env: { PASSWORD: pass },
        waitUntil() {}
      });
      assert.equal(r.status, 403, `CF proxy must block ${target}`);
    }

    // Redirect to SSRF target blocked with 403
    globalThis.fetch = async () => new Response(null, { status: 302, headers: { Location: 'http://169.254.169.254/latest/meta-data/' } });
    const redir = await proxyOnRequest({
      request: new Request(`https://tv.example/proxy/${encodeURIComponent('https://cdn.example/hop')}`, { headers: { Cookie: cookie } }),
      env: { PASSWORD: pass },
      waitUntil() {}
    });
    assert.equal(redir.status, 403);

    // Binary .m4s / .key preserved + Range forwarded + 206 + upstream ACAO/ACAC/Set-Cookie stripped
    const rawBytes = new Uint8Array([0x00, 0xff, 0xfe, 0x80, 0x81, 0xde, 0xad, 0xbe, 0xef]);
    for (const ext of ['.m4s', '.key']) {
      let seenSignal = false;
      let seenRange = null;
      globalThis.fetch = async (_url, opts) => {
        seenSignal = Boolean(opts.signal);
        seenRange = opts.headers.get('Range');
        return new Response(rawBytes, {
          status: 206,
          headers: {
            'Content-Type': 'application/octet-stream',
            'Content-Range': 'bytes 0-8/100',
            'Set-Cookie': 'evil=1',
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Credentials': 'true'
          }
        });
      };
      const r = await proxyOnRequest({
        request: new Request(`https://tv.example/proxy/${encodeURIComponent(`https://cdn.example/item${ext}`)}`, {
          headers: { Cookie: cookie, Range: 'bytes=0-8' }
        }),
        env: { PASSWORD: pass },
        waitUntil() {}
      });
      assert.equal(seenSignal, true);
      assert.equal(seenRange, 'bytes=0-8');
      assert.equal(r.status, 206);
      assert.equal(r.headers.get('cache-control'), 'no-store');
      assert.equal(r.headers.get('set-cookie'), null);
      assert.equal(r.headers.get('access-control-allow-origin'), null);
      assert.equal(r.headers.get('access-control-allow-credentials'), null);
      assert.deepEqual(Array.from(new Uint8Array(await r.arrayBuffer())), Array.from(rawBytes));
    }

    // .m3u8 with application/octet-stream still rewritten as text without ?auth=
    globalThis.fetch = async () => new Response('#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI="k.key"\n#EXTINF:6,\ns0.m4s\n', {
      status: 200,
      headers: { 'Content-Type': 'application/octet-stream', 'Access-Control-Allow-Origin': '*' }
    });
    const m3u8Res = await proxyOnRequest({
      request: new Request(`https://tv.example/proxy/${encodeURIComponent('https://cdn.example/v/index.m3u8')}`, {
        headers: { Cookie: cookie }
      }),
      env: { PASSWORD: pass },
      waitUntil() {}
    });
    assert.equal(m3u8Res.status, 200);
    assert.equal(m3u8Res.headers.get('access-control-allow-origin'), null);
    const m3u8Text = await m3u8Res.text();
    assert.ok(m3u8Text.includes('/proxy/https%3A%2F%2Fcdn.example%2Fv%2Fk.key'));
    assert.ok(m3u8Text.includes('/proxy/https%3A%2F%2Fcdn.example%2Fv%2Fs0.m4s'));
    assert.ok(!m3u8Text.includes('?auth='));
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('frontend password.js, proxy-auth.js, api.js, and diagnostics.js use session auth without duplicate events or leaks', async () => {
  const storage = new Map([
    ['userPassword', 'legacy-secret'],
    ['passwordHash', 'a'.repeat(64)],
    ['proxyAuthHash', 'a'.repeat(64)]
  ]);
  const localStorage = {
    getItem: key => (storage.has(key) ? storage.get(key) : null),
    setItem: (key, value) => storage.set(key, String(value)),
    removeItem: key => storage.delete(key)
  };
  let verifiedEvents = 0;
  let authStatusPayload = { configured: true, authenticated: true };
  const fetchCalls = [];
  const baseFetch = async (input, init = {}) => {
    const url = typeof input === 'string' ? input : input.url;
    fetchCalls.push({ url, init });
    if (url === '/api/auth/status') {
      return new Response(JSON.stringify(authStatusPayload), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (url === '/api/auth/login') {
      const body = JSON.parse(init.body || '{}');
      return new Response(JSON.stringify({ ok: body.password === 'good' }), {
        status: body.password === 'good' ? 200 : 401,
        headers: { 'Content-Type': 'application/json' }
      });
    }
    if (url === '/api/v1/play') {
      return new Response(JSON.stringify({ ok: true, passthrough: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return new Response('ok', { status: 200 });
  };

  const sandbox = {
    console: { log() {}, warn() {}, error() {} },
    URL,
    Request,
    Response,
    Headers,
    AbortController,
    setTimeout,
    clearTimeout,
    localStorage,
    CustomEvent: class CustomEvent { constructor(type) { this.type = type; } },
    document: {
      addEventListener() {},
      getElementById() { return null; },
      dispatchEvent(ev) { if (ev?.type === 'passwordVerified') verifiedEvents++; }
    },
    fetch: baseFetch,
    window: {
      __ENV__: { PASSWORD_PROTECTED: true, AUTH_MODE: 'session' },
      location: { origin: 'https://tv.example' },
      fetch: baseFetch
    }
  };
  sandbox.window.localStorage = localStorage;
  vm.createContext(sandbox);
  vm.runInContext(await readProjectFile('js/config.js'), sandbox);
  vm.runInContext(await readProjectFile('js/proxy-auth.js'), sandbox);
  vm.runInContext(await readProjectFile('js/password.js'), sandbox);
  vm.runInContext(await readProjectFile('js/api.js'), sandbox);
  vm.runInContext(await readProjectFile('js/diagnostics.js'), sandbox);

  // proxy-auth leaves URL unchanged (no ?auth=)
  assert.equal(await sandbox.window.ProxyAuth.addAuthToProxyUrl('/proxy/https%3A%2F%2Fcdn.example%2Fa.m3u8'), '/proxy/https%3A%2F%2Fcdn.example%2Fa.m3u8');

  // api.js passes /api/auth/* and /api/v1/* straight through to original fetch,
  // and blocks unverified /api/search, /api/detail, /api/special with 401 JSON Response
  const v1Res = await sandbox.window.fetch('/api/v1/play');
  assert.equal(v1Res.status, 200);
  assert.equal((await v1Res.json()).passthrough, true);

  for (const blockedPath of ['/api/search?wd=test', '/api/detail?id=1', '/api/special']) {
    const res = await sandbox.window.fetch(blockedPath);
    assert.ok(res instanceof Response, `${blockedPath} must return Response, not undefined`);
    assert.equal(res.status, 401, `${blockedPath} must return 401 when unverified`);
  }

  // initPasswordProtection: unverified -> authenticated dispatches passwordVerified ONCE and clears legacy storage
  await sandbox.window.initPasswordProtection();
  assert.equal(verifiedEvents, 1);
  assert.equal(sandbox.window.isPasswordVerified(), true);
  assert.equal(storage.has('userPassword'), false);
  assert.equal(storage.has('passwordHash'), false);
  assert.equal(storage.has('proxyAuthHash'), false);
  const stored = JSON.parse(storage.get('passwordVerified'));
  assert.equal(stored.verified, true);
  assert.equal('passwordHash' in stored, false);

  // Re-running initPasswordProtection when ALREADY verified must NOT dispatch a duplicate passwordVerified event
  await sandbox.window.initPasswordProtection();
  assert.equal(verifiedEvents, 1, 'already-verified session must not double-dispatch passwordVerified');

  // If backend reports authenticated: false, stale localStorage flag is cleared
  authStatusPayload = { configured: true, authenticated: false };
  await sandbox.window.initPasswordProtection();
  assert.equal(sandbox.window.isPasswordVerified(), false);
  assert.equal(storage.has('passwordVerified'), false);

  // verifyPassword uses POST /api/auth/login with same-origin credentials and stores no secret
  assert.equal(await sandbox.window.verifyPassword('wrong'), false);
  assert.equal(await sandbox.window.verifyPassword('good'), true);
  const loginCall = fetchCalls.filter(c => c.url === '/api/auth/login').at(-1);
  assert.equal(loginCall.init.credentials, 'same-origin');
  assert.equal(storage.has('passwordHash'), false);
});

test('legacy unverified platform files and unused node-fetch dependency are removed', async () => {
  for (const removed of [
    'api/proxy/[...path].mjs',
    'vercel.json',
    'middleware.js',
    'netlify/edge-functions/inject-env.js',
    'netlify/functions/proxy.mjs',
    'netlify.toml',
    'render.yaml'
  ]) {
    assert.equal(existsSync(path.join(rootDir, removed)), false, `${removed} should be removed`);
  }
  const pkg = JSON.parse(await readProjectFile('package.json'));
  assert.equal(pkg.dependencies['node-fetch'], undefined);
  const lockRaw = await readProjectFile('package-lock.json');
  assert.ok(!lockRaw.includes('"node_modules/node-fetch"'), 'node-fetch should not remain in package-lock.json');
});

test('server.mjs enforces static allowlist, HttpOnly session auth, brute-force limit, SSRF, and proxy limits', async t => {
  const pass = 'node-e2e-' + crypto.randomBytes(6).toString('hex');
  const hash = await auth.sha256Hex(pass);

  // 1) Unconfigured server
  {
    const srv = await startNodeServer({ PASSWORD: '', PASSWORD_HASH: '' });
    t.after(() => stopNodeServer(srv.proc));
    const html = await (await fetch(`${srv.base}/`)).text();
    assert.ok(html.includes('window.__ENV__.PASSWORD_PROTECTED = false; window.__ENV__.AUTH_MODE = "session";'));
    assert.deepEqual(await (await fetch(`${srv.base}/api/auth/status`)).json(), { configured: false, authenticated: false });
    assert.equal((await fetch(`${srv.base}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'x' })
    })).status, 503);
    assert.equal((await fetch(`${srv.base}/proxy/${encodeURIComponent('https://example.com/')}`)).status, 401);
    await stopNodeServer(srv.proc);
  }

  // 2) Configured server with PASSWORD_HASH + mock forward proxy for streaming/retry/SSRF-redirect tests
  const hits = { '/404': 0, '/503-then-ok': 0, '/redirect-ssrf': 0 };
  let slowStreamClosed = false;
  let slowTimer = null;
  const mockProxy = http.createServer((req, res) => {
    const pathname = new URL(req.url).pathname;
    if (pathname === '/404') {
      hits['/404']++;
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('missing');
      return;
    }
    if (pathname === '/503-then-ok') {
      hits['/503-then-ok']++;
      if (hits['/503-then-ok'] === 1) {
        res.writeHead(503, { 'Content-Type': 'text/plain' });
        res.end('retry me');
      } else {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Set-Cookie': 'evil=1',
          'Access-Control-Allow-Origin': '*'
        });
        res.end('<script>alert(1)</script>');
      }
      return;
    }
    if (pathname === '/redirect-ssrf') {
      hits['/redirect-ssrf']++;
      res.writeHead(302, { Location: 'http://127.0.0.1:80/secret' });
      res.end();
      return;
    }
    if (pathname === '/oversize-declared') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': '5000' });
      res.end(Buffer.alloc(5000, 65));
      return;
    }
    if (pathname === '/oversize-chunked-first') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.write(Buffer.alloc(2048, 66));
      res.end();
      return;
    }
    if (pathname === '/slow-stream') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.write(Buffer.alloc(64, 69));
      res.on('close', () => {
        slowStreamClosed = true;
        if (slowTimer) clearInterval(slowTimer);
      });
      slowTimer = setInterval(() => {
        if (!res.destroyed) res.write(Buffer.alloc(16, 69));
      }, 40);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
  });
  await new Promise(resolve => mockProxy.listen(0, '127.0.0.1', resolve));
  t.after(() => { if (slowTimer) clearInterval(slowTimer); mockProxy.close(); });

  const srv = await startNodeServer({
    PASSWORD: '',
    PASSWORD_HASH: hash,
    API_KEY: 'test-api-key-0123456789',
    HTTP_PROXY: `http://127.0.0.1:${mockProxy.address().port}`,
    PROXY_MAX_BYTES: '1024',
    PROXY_RATE_LIMIT: '12',
    MAX_RETRIES: '2'
  });
  t.after(() => stopNodeServer(srv.proc));

  const startupLog = srv.logs.join('');
  assert.ok(startupLog.includes('用户登录密码已设置'));
  assert.ok(!startupLog.includes('未设置 PASSWORD'));
  assert.ok(!startupLog.includes(hash));

  // HTML injection, no x-powered-by, no global ACAO
  for (const pagePath of ['/', '/index.html', '/player.html', '/diagnostics.html', '/s=test']) {
    const r = await fetch(`${srv.base}${pagePath}`);
    assert.equal(r.status, 200, pagePath);
    assert.equal(r.headers.get('x-powered-by'), null);
    assert.equal(r.headers.get('access-control-allow-origin'), null);
    const html = await r.text();
    assert.ok(html.includes('window.__ENV__.PASSWORD_PROTECTED = true; window.__ENV__.AUTH_MODE = "session";'));
    assert.ok(!html.includes('{{PASSWORD}}'));
    assert.ok(!html.includes(hash));
  }

  // Static allowlist & traversal denial
  for (const blocked of [
    '/server.mjs', '/package.json', '/Dockerfile', '/server-api/auth.mjs',
    '/scripts/deploy-api.sh', '/test/open-api.test.mjs', '/functions/_middleware.js',
    '/README.md', '/.git/HEAD', '/.env', '/css/../server.mjs', '/css/%2e%2e/server.mjs',
    '/js/..%2fpackage.json', '/SERVER.MJS', '//about.html'
  ]) {
    assert.equal(await rawHttpStatus(srv.port, blocked), 404, `Must return 404 for ${blocked}`);
  }
  assert.equal((await fetch(`${srv.base}/js/config.js`)).headers.get('cache-control'), 'no-cache');
  assert.match((await fetch(`${srv.base}/libs/sha256.min.js`)).headers.get('cache-control') || '', /max-age=/);

  // Scoped CORS on /api/v1 only
  const v1Opt = await fetch(`${srv.base}/api/v1/search`, {
    method: 'OPTIONS',
    headers: { Origin: 'https://client.example', 'Access-Control-Request-Method': 'GET' }
  });
  assert.equal(v1Opt.status, 204);
  assert.equal(v1Opt.headers.get('access-control-allow-origin'), '*');
  assert.match(v1Opt.headers.get('access-control-allow-headers') || '', /X-API-Key/i);

  // Auth validation
  assert.equal((await fetch(`${srv.base}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{bad'
  })).status, 400);
  assert.equal((await fetch(`${srv.base}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: 'a'.repeat(5000) })
  })).status, 413);

  const loginRes = await fetch(`${srv.base}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: pass })
  });
  assert.equal(loginRes.status, 200);
  const sc = loginRes.headers.get('set-cookie') || '';
  assert.match(sc, /^libretv_session=v1\.\d+\.[a-f0-9]{32}\.[a-f0-9]{64}; Path=\/; HttpOnly; SameSite=Lax; Max-Age=604800$/);
  const cookie = sc.split(';')[0];

  const httpsLogin = await fetch(`${srv.base}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Forwarded-Proto': 'https' },
    body: JSON.stringify({ hash })
  });
  assert.match(httpsLogin.headers.get('set-cookie') || '', /; Secure$/);

  assert.deepEqual(await (await fetch(`${srv.base}/api/auth/status`, { headers: { Cookie: cookie } })).json(), {
    configured: true, authenticated: true
  });

  // Legacy ?auth= rejected on /proxy/
  assert.equal((await fetch(`${srv.base}/proxy/${encodeURIComponent('http://mock.upstream.test/ok')}?auth=${hash}`)).status, 401);

  // SSRF direct & redirect blocked with 400 and ZERO retries
  for (const target of [
    'http://127.0.0.1:80/', 'http://[::ffff:7f00:1]/', 'http://[64:ff9b::7f00:1]/',
    'http://169.254.169.254/latest/meta-data/', 'http://100.100.100.200/', 'http://2130706433/'
  ]) {
    assert.equal((await fetch(`${srv.base}/proxy/${encodeURIComponent(target)}`, { headers: { Cookie: cookie } })).status, 400, target);
  }
  const redirRes = await fetch(`${srv.base}/proxy/${encodeURIComponent('http://mock.upstream.test/redirect-ssrf')}`, {
    headers: { Cookie: cookie }
  });
  assert.equal(redirRes.status, 400, 'SSRF redirect must return 400');
  assert.equal(hits['/redirect-ssrf'], 1, 'SSRF redirect must NOT be retried');

  // 4xx no-retry, 5xx retry + header hardening
  const r404 = await fetch(`${srv.base}/proxy/${encodeURIComponent('http://mock.upstream.test/404')}`, { headers: { Cookie: cookie } });
  assert.equal(r404.status, 404);
  assert.equal(hits['/404'], 1);

  const r503 = await fetch(`${srv.base}/proxy/${encodeURIComponent('http://mock.upstream.test/503-then-ok')}`, { headers: { Cookie: cookie } });
  assert.equal(r503.status, 200);
  assert.equal(hits['/503-then-ok'], 2);
  assert.equal(r503.headers.get('content-type'), 'text/plain; charset=utf-8');
  assert.equal(r503.headers.get('set-cookie'), null);
  assert.equal(r503.headers.get('access-control-allow-origin'), null);
  assert.match(r503.headers.get('content-security-policy') || '', /sandbox/);

  // PROXY_MAX_BYTES enforcement (declared & chunked)
  assert.equal((await fetch(`${srv.base}/proxy/${encodeURIComponent('http://mock.upstream.test/oversize-declared')}`, { headers: { Cookie: cookie } })).status, 413);
  assert.equal((await fetch(`${srv.base}/proxy/${encodeURIComponent('http://mock.upstream.test/oversize-chunked-first')}`, { headers: { Cookie: cookie } })).status, 413);

  // Client disconnect aborts upstream promptly
  const ac = new AbortController();
  await fetch(`${srv.base}/proxy/${encodeURIComponent('http://mock.upstream.test/slow-stream')}`, {
    headers: { Cookie: cookie },
    signal: ac.signal
  }).then(async r => {
    const reader = r.body.getReader();
    await reader.read();
    ac.abort();
    await reader.cancel().catch(() => {});
  }).catch(() => {});
  await new Promise(resolve => setTimeout(resolve, 250));
  assert.equal(slowStreamClosed, true, 'Upstream stream must close promptly on client disconnect');

  // PROXY_RATE_LIMIT (limit=12; 12 requests already consumed -> 13th gets 429)
  const rLimited = await fetch(`${srv.base}/proxy/${encodeURIComponent('http://mock.upstream.test/ok')}`, { headers: { Cookie: cookie } });
  assert.equal(rLimited.status, 429);
  assert.ok(Number(rLimited.headers.get('retry-after')) > 0);

  // Logout clears cookie
  const logout = await fetch(`${srv.base}/api/auth/logout`, { method: 'POST', headers: { Cookie: cookie } });
  assert.equal(logout.status, 200);
  assert.match(logout.headers.get('set-cookie') || '', /libretv_session=;.*Max-Age=0/);

  // Brute-force login rate limit (15 failures -> 16th gets 429 even with correct password)
  for (let i = 1; i <= 15; i++) {
    assert.equal((await fetch(`${srv.base}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: `wrong-${i}` })
    })).status, 401);
  }
  const locked = await fetch(`${srv.base}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: pass })
  });
  assert.equal(locked.status, 429);
  assert.ok(Number(locked.headers.get('retry-after')) > 0);
});
