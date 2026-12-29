// 零依赖会话鉴权模块：仅使用 Web Crypto (globalThis.crypto)，兼容 Node 20+ 与 Cloudflare Workers。

export const SESSION_COOKIE_NAME = 'libretv_session';
export const ADMIN_SESSION_COOKIE_NAME = 'libretv_admin_session';
export const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const ENCODER = new TextEncoder();
const HEX_64_RE = /^[a-f0-9]{64}$/;
const HEX_32_RE = /^[a-f0-9]{32}$/;
const TOKEN_VERSION = 'v1';
const HMAC_KEY_SUFFIX = ':libretv-session-v1';
const ADMIN_HMAC_KEY_SUFFIX = ':libretv-admin-v1';
const MAX_CLOCK_SKEW_MS = 60_000;
const MAX_HMAC_KEY_CACHE = 32;
const HMAC_KEY_CACHE = new Map();

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function normalizeSessionSecret(sessionSecret) {
  if (typeof sessionSecret === 'string') {
    return sessionSecret.trim();
  }
  if (sessionSecret && typeof sessionSecret === 'object' && typeof sessionSecret.sessionSecret === 'string') {
    return sessionSecret.sessionSecret.trim();
  }
  return '';
}

function buildHmacSecretMaterial(canonicalHash, sessionSecret = '', purpose = 'session') {
  const secret = normalizeSessionSecret(sessionSecret);
  const suffix = purpose === 'admin' ? ADMIN_HMAC_KEY_SUFFIX : HMAC_KEY_SUFFIX;
  return secret
    ? `${canonicalHash}:${secret}${suffix}`
    : `${canonicalHash}${suffix}`;
}

async function getHmacKey(secretMaterial) {
  const cached = HMAC_KEY_CACHE.get(secretMaterial);
  if (cached) {
    HMAC_KEY_CACHE.delete(secretMaterial);
    HMAC_KEY_CACHE.set(secretMaterial, cached);
    return cached;
  }
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    ENCODER.encode(secretMaterial),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  if (HMAC_KEY_CACHE.size >= MAX_HMAC_KEY_CACHE) {
    const oldestKey = HMAC_KEY_CACHE.keys().next().value;
    HMAC_KEY_CACHE.delete(oldestKey);
  }
  HMAC_KEY_CACHE.set(secretMaterial, key);
  return key;
}

async function signPayload(payload, canonicalHash, sessionSecret = '', purpose = 'session') {
  const key = await getHmacKey(buildHmacSecretMaterial(canonicalHash, sessionSecret, purpose));
  const signature = await globalThis.crypto.subtle.sign('HMAC', key, ENCODER.encode(payload));
  return bytesToHex(new Uint8Array(signature));
}

export async function sha256Hex(text) {
  const data = ENCODER.encode(String(text ?? ''));
  const digest = await globalThis.crypto.subtle.digest('SHA-256', data);
  return bytesToHex(new Uint8Array(digest));
}

export async function resolvePasswordHash({ password = '', passwordHash = '' } = {}) {
  const normalizedHash = typeof passwordHash === 'string' ? passwordHash.trim().toLowerCase() : '';
  if (HEX_64_RE.test(normalizedHash)) {
    return normalizedHash;
  }
  const rawPassword = typeof password === 'string' ? password : '';
  if (!rawPassword) {
    return '';
  }
  const lowerPassword = rawPassword.toLowerCase();
  if (HEX_64_RE.test(lowerPassword)) {
    return lowerPassword;
  }
  return sha256Hex(rawPassword);
}

export function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const left = a.toLowerCase();
  const right = b.toLowerCase();
  const len = Math.max(left.length, right.length);
  if (len === 0) {
    return false;
  }
  let diff = left.length ^ right.length;
  for (let i = 0; i < len; i++) {
    diff |= (left.charCodeAt(i) || 0) ^ (right.charCodeAt(i) || 0);
  }
  return diff === 0;
}

export function parseCookies(cookieHeader) {
  const cookies = {};
  if (typeof cookieHeader !== 'string' || !cookieHeader) {
    return cookies;
  }
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    if (!name || name === '__proto__' || name === 'constructor' || name === 'prototype') continue;
    if (Object.hasOwn(cookies, name)) continue;
    let value = part.slice(eq + 1).trim();
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
      value = value.slice(1, -1);
    }
    try {
      cookies[name] = decodeURIComponent(value);
    } catch {
      cookies[name] = value;
    }
  }
  return cookies;
}

export async function createSessionToken(
  canonicalHash,
  now = Date.now(),
  ttlMs = SESSION_TTL_MS,
  sessionSecret = '',
  purpose = 'session'
) {
  const normalizedHash = typeof canonicalHash === 'string' ? canonicalHash.trim().toLowerCase() : '';
  if (!HEX_64_RE.test(normalizedHash)) {
    throw new Error('Invalid canonical password hash');
  }
  const issuedAt = Number(now);
  const ttl = Number(ttlMs);
  if (!Number.isFinite(issuedAt) || !Number.isFinite(ttl)) {
    throw new Error('Invalid session timestamp');
  }
  const expMs = Math.floor(issuedAt + ttl);
  if (!Number.isSafeInteger(expMs) || expMs <= 0) {
    throw new Error('Invalid session expiry');
  }
  const nonceBytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(nonceBytes);
  const nonce = bytesToHex(nonceBytes);
  const payload = `${TOKEN_VERSION}.${expMs}.${nonce}`;
  const signature = await signPayload(payload, normalizedHash, sessionSecret, purpose);
  return `${payload}.${signature}`;
}

export async function verifySessionToken(
  token,
  canonicalHash,
  now = Date.now(),
  sessionSecret = '',
  purpose = 'session'
) {
  if (typeof token !== 'string' || typeof canonicalHash !== 'string') {
    return false;
  }
  const normalizedHash = canonicalHash.trim().toLowerCase();
  if (!HEX_64_RE.test(normalizedHash)) {
    return false;
  }
  const parts = token.split('.');
  if (parts.length !== 4) {
    return false;
  }
  const [version, expStr, nonce, signature] = parts;
  if (version !== TOKEN_VERSION || !/^\d{1,16}$/.test(expStr) || !HEX_32_RE.test(nonce) || !HEX_64_RE.test(signature)) {
    return false;
  }
  const exp = Number(expStr);
  const current = Number(now);
  if (!Number.isSafeInteger(exp) || !Number.isFinite(current)) {
    return false;
  }
  if (!(exp > current && exp <= current + SESSION_TTL_MS + MAX_CLOCK_SKEW_MS)) {
    return false;
  }
  const expected = await signPayload(`${version}.${expStr}.${nonce}`, normalizedHash, sessionSecret, purpose);
  return timingSafeEqualHex(signature, expected);
}

export async function verifyPasswordInput({ password = '', hash = '' } = {}, canonicalHash) {
  if (typeof canonicalHash !== 'string') {
    return false;
  }
  const normalizedCanonical = canonicalHash.trim().toLowerCase();
  if (!HEX_64_RE.test(normalizedCanonical)) {
    return false;
  }
  if (typeof password === 'string' && password.length > 0) {
    const hashed = await sha256Hex(password);
    const matchesHashed = timingSafeEqualHex(hashed, normalizedCanonical);
    const lowerPassword = password.toLowerCase();
    const matchesDirectHex = HEX_64_RE.test(lowerPassword)
      ? timingSafeEqualHex(lowerPassword, normalizedCanonical)
      : false;
    return matchesHashed || matchesDirectHex;
  }
  if (typeof hash === 'string' && hash.trim().length > 0) {
    const normalizedInputHash = hash.trim().toLowerCase();
    if (!HEX_64_RE.test(normalizedInputHash)) {
      return false;
    }
    return timingSafeEqualHex(normalizedInputHash, normalizedCanonical);
  }
  return false;
}

export function buildSetCookieHeader(token, { secure = true, maxAgeSeconds = 604800, cookieName = SESSION_COOKIE_NAME } = {}) {
  const maxAge = Math.max(0, Math.floor(Number(maxAgeSeconds) || 0));
  const parts = [
    `${cookieName}=${String(token ?? '')}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAge}`
  ];
  if (secure) {
    parts.push('Secure');
  }
  return parts.join('; ');
}

export function buildClearCookieHeader({ secure = true, cookieName = SESSION_COOKIE_NAME } = {}) {
  return buildSetCookieHeader('', { secure, maxAgeSeconds: 0, cookieName });
}

export function renderEnvInjection(html, { passwordConfigured = false, adminPasswordConfigured = false } = {}) {
  const flag = Boolean(passwordConfigured);
  const adminFlag = Boolean(adminPasswordConfigured);
  const replacement = `window.__ENV__.PASSWORD_PROTECTED = ${flag}; window.__ENV__.AUTH_MODE = "session"; window.__ENV__.ADMIN_PASSWORD_PROTECTED = ${adminFlag};`;
  return String(html ?? '')
    .replace(/window\.__ENV__\.PASSWORD\s*=\s*["']\{\{PASSWORD\}\}["']\s*;?/g, replacement)
    .replace(/\{\{PASSWORD\}\}/g, '');
}
