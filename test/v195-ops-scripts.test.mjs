import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import test from 'node:test';

import { firstPlaylistUri, stripBom } from '../scripts/evaluate-sources.mjs';
import { readProjectFile } from './helpers/server.mjs';

test('v1.9.5 evaluate-sources.mjs handles BOM, CRLF blank lines, and empty playlists', () => {
  // UTF-8 BOM stripped so #EXTM3U check passes
  const bomPlaylist = '\uFEFF#EXTM3U\r\n#EXT-X-VERSION:3\r\n\r\nseg0.ts\r\n';
  assert.equal(stripBom(bomPlaylist).startsWith('#EXTM3U'), true);
  assert.equal(firstPlaylistUri(bomPlaylist), 'seg0.ts');

  // CRLF master playlist with blank lines before URI must not return empty string or self
  const crlfMaster = '\uFEFF#EXTM3U\r\n\r\n#EXT-X-STREAM-INF:BANDWIDTH=800000\r\n  \r\n  1080p/index.m3u8  \r\n';
  assert.equal(firstPlaylistUri(crlfMaster), '1080p/index.m3u8');

  // Comment-only or empty playlists safely return empty string instead of throwing
  assert.equal(firstPlaylistUri('#EXTM3U\r\n#EXT-X-ENDLIST\r\n'), '');
  assert.equal(firstPlaylistUri('\uFEFF   \r\n\r\n'), '');
  assert.equal(firstPlaylistUri(''), '');
  assert.equal(firstPlaylistUri(null), '');
});

test('v1.9.5 scripts/install-api.sh passes bash -n and waits explicitly for 401/200 without curl -f', async () => {
  execFileSync('bash', ['-n', 'scripts/install-api.sh']);
  const script = await readProjectFile('scripts/install-api.sh');

  assert.match(script, /curl\s+-s\s+-o\s+\/dev\/null\s+-w\s+'%\{http_code\}'/);
  assert.match(script, /"\$code"\s*=\s*"401"/);
  assert.match(script, /"\$code"\s*=\s*"200"/);
  // Ensure the readiness loop does not use -f (which rejects 401 from unauthenticated GET /api/v1)
  const loopMatch = script.match(/for _ in \$\(seq 20\); do([\s\S]*?)done/);
  assert.ok(loopMatch, 'missing readiness wait loop');
  assert.doesNotMatch(loopMatch[1], /curl\s+-[a-zA-Z]*f/);
  assert.doesNotMatch(script, /启动时要先探测资源站/);
});

test('v1.9.5 ci.yml covers tvDebug variant, non-empty git diff --check base, and devDep npm audit', async () => {
  const ci = await readProjectFile('.github/workflows/ci.yml');

  // Android TV variant checks
  assert.match(ci, /testPhoneDebugUnitTest\s+lintPhoneDebug\s+assemblePhoneDebug\s+testTvDebugUnitTest\s+lintTvDebug\s+assembleTvDebug/);

  // Non-empty git diff --check against PR base / push before / fallback
  assert.match(ci, /fetch-depth:\s*0/);
  assert.match(ci, /BASE_SHA:\s*\$\{\{\s*github\.event\.pull_request\.base\.sha\s*\}\}/);
  assert.match(ci, /BEFORE_SHA:\s*\$\{\{\s*github\.event\.before\s*\}\}/);
  assert.match(ci, /git diff --check "\$\{BASE_SHA\}\.\.\.HEAD"/);
  assert.match(ci, /git diff --check "\$\{BEFORE_SHA\}\.\.\.HEAD"/);
  assert.match(ci, /git diff --check HEAD\^\.\.\.HEAD/);

  // npm audit checks devDependencies too (no --omit=dev)
  assert.match(ci, /npm audit --audit-level=high/);
  assert.doesNotMatch(ci, /--omit=dev/);
});
