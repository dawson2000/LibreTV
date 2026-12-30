import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const rootDir = path.resolve(__dirname, '..', '..');

export function readProjectFile(relPath) {
  return readFile(path.join(rootDir, relPath), 'utf8');
}

export function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

export async function startNodeServer(envOverrides = {}, options = {}) {
  const {
    inheritEnv = false,
    readyPath = '/VERSION.txt',
    maxAttempts = 60,
    retryDelayMs = 80
  } = options;
  const port = await getFreePort();
  const base = `http://127.0.0.1:${port}`;
  const logs = [];
  const baseEnv = inheritEnv ? { ...process.env } : { PATH: process.env.PATH };
  const proc = spawn(process.execPath, [path.join(rootDir, 'server.mjs')], {
    cwd: rootDir,
    env: {
      ...baseEnv,
      HOST: '127.0.0.1',
      PORT: String(port),
      ...envOverrides
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  proc.stdout.on('data', chunk => logs.push(chunk.toString()));
  proc.stderr.on('data', chunk => logs.push(chunk.toString()));

  for (let i = 0; i < maxAttempts; i++) {
    if (proc.exitCode !== null) break;
    try {
      const res = await fetch(`${base}${readyPath}`);
      if (res.ok) {
        return {
          proc,
          child: proc,
          port,
          base,
          baseUrl: base,
          logs,
          getLogs: () => logs.join('')
        };
      }
    } catch { /* retry */ }
    await new Promise(resolve => setTimeout(resolve, retryDelayMs));
  }
  proc.kill('SIGKILL');
  throw new Error(`server.mjs failed to start on ${base}:\n${logs.join('')}`);
}

export async function stopNodeServer(proc) {
  if (!proc || proc.exitCode !== null) return;
  proc.kill('SIGTERM');
  await new Promise(resolve => {
    const timer = setTimeout(() => { proc.kill('SIGKILL'); resolve(); }, 2000);
    proc.once('exit', () => { clearTimeout(timer); resolve(); });
  });
}

export async function waitForServer(child, pattern = /服务器运行在 http:\/\/([^:]+):(\d+)/, timeoutMs = 10000) {
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', chunk => { stdout += chunk.toString(); });
  child.stderr.on('data', chunk => { stderr += chunk.toString(); });

  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Server start timeout.\nstdout=${stdout}\nstderr=${stderr}`));
    }, timeoutMs);
    const check = () => {
      const m = stdout.match(pattern);
      if (m) {
        clearTimeout(timer);
        const hasHostPort = m.length >= 3;
        resolve({
          host: hasHostPort ? m[1] : '127.0.0.1',
          port: Number(hasHostPort ? m[2] : m[1]),
          stdout,
          stderr,
          getLogs: () => ({ stdout, stderr })
        });
      }
    };
    child.stdout.on('data', check);
    child.once('exit', code => {
      clearTimeout(timer);
      reject(new Error(`Server exited early (${code}).\nstdout=${stdout}\nstderr=${stderr}`));
    });
  });
}

export function rawHttpRequest({ port, host = '127.0.0.1', method = 'GET', path: reqPath = '/', headers = {}, body = '' }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port, method, path: reqPath, headers }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        resolve({ status: res.statusCode, headers: res.headers, body: buf.toString('utf8'), buffer: buf });
      });
    });
    req.on('error', reject);
    if (body !== null && body !== undefined && body !== '') req.write(body);
    req.end();
  });
}

export function rawHttpStatus(port, rawPath) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: rawPath, method: 'GET' }, res => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on('error', reject);
    req.end();
  });
}

export async function loginCookie(port, password) {
  const res = await rawHttpRequest({
    port,
    method: 'POST',
    path: '/api/auth/login',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password })
  });
  assert.equal(res.status, 200, `login failed: HTTP ${res.status}`);
  const setCookie = Array.isArray(res.headers['set-cookie']) ? res.headers['set-cookie'][0] : (res.headers['set-cookie'] || '');
  return setCookie.split(';')[0];
}
