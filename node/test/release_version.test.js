import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

import {
  parseVersion,
  compareVersions,
  isPrerelease,
  checkDeclaredVersions,
  findBlockingVersions,
  readDeclaredVersions,
  mcpJsonVersion,
} from '../scripts/release/version.mjs';

const script = fileURLToPath(new URL('../scripts/release/version.mjs', import.meta.url));
const repoRoot = path.resolve(path.dirname(script), '..', '..', '..');

test('parseVersion accepts semver with an optional v prefix and rejects the rest', () => {
  assert.deepEqual(parseVersion('v0.14.1').core, [0, 14, 1]);
  assert.deepEqual(parseVersion('1.2.3-rc.1').pre, ['rc', '1']);
  for (const bad of ['', '1.2', '01.2.3', '1.2.3-', '1.2.3+build', 'latest', 'v1.2.3.4']) {
    assert.equal(parseVersion(bad), null, bad);
  }
});

test('compareVersions follows semver precedence, prereleases included', () => {
  const ordered = [
    '0.9.9',
    '0.10.0',
    '0.14.1',
    '0.15.0-alpha',
    '0.15.0-alpha.1',
    '0.15.0-alpha.beta',
    '0.15.0-beta.2',
    '0.15.0-beta.11',
    '0.15.0-rc.1',
    '0.15.0',
    '1.0.0',
  ];
  for (let i = 0; i < ordered.length - 1; i += 1) {
    assert.equal(compareVersions(ordered[i], ordered[i + 1]), -1, `${ordered[i]} < ${ordered[i + 1]}`);
    assert.equal(compareVersions(ordered[i + 1], ordered[i]), 1);
  }
  assert.equal(compareVersions('v0.14.1', '0.14.1'), 0);
});

test('isPrerelease is true only with a prerelease identifier', () => {
  assert.equal(isPrerelease('0.15.0-rc.1'), true);
  assert.equal(isPrerelease('0.15.0'), false);
});

test('findBlockingVersions rejects equal and lower candidates and ignores non-semver tags', () => {
  const existing = ['v0.6.1', 'v0.12.0', 'v0.14.0', 'v0.14.1', 'nightly', 'v0.14.1'];
  assert.deepEqual(findBlockingVersions('0.14.1', existing), ['0.14.1']);
  assert.deepEqual(findBlockingVersions('0.13.0', existing), ['0.14.1', '0.14.0']);
  assert.deepEqual(findBlockingVersions('0.14.2', existing), []);
  assert.deepEqual(findBlockingVersions('0.15.0-rc.1', existing), []);
  assert.deepEqual(findBlockingVersions('0.15.0', ['v0.15.0-rc.1']), []);
  assert.deepEqual(findBlockingVersions('0.15.0-rc.1', ['v0.15.0']), ['0.15.0']);
  assert.deepEqual(findBlockingVersions('1.0.0', []), []);
});

test('checkDeclaredVersions requires every file to agree on a plain semver', () => {
  assert.deepEqual(checkDeclaredVersions({ a: '0.15.0', b: '0.15.0' }), { version: '0.15.0', errors: [] });
  const mismatch = checkDeclaredVersions({ a: '0.15.0', b: '0.14.1' });
  assert.equal(mismatch.version, null);
  assert.match(mismatch.errors[0], /a=0\.15\.0, b=0\.14\.1/);
  assert.equal(checkDeclaredVersions({ a: 'v0.15.0' }).errors.length, 1);
  assert.equal(checkDeclaredVersions({ a: undefined }).errors.length, 1);
});

test('mcpJsonVersion reads the version pinned in the Cursor server command', () => {
  const mcp = (args) => ({ mcpServers: { conviso: { command: 'npx', args } } });
  assert.equal(mcpJsonVersion(mcp(['-y', '@convisoappsec/mcp@0.15.0-rc.1'])), '0.15.0-rc.1');
  assert.equal(mcpJsonVersion(mcp(['-y', '@convisoappsec/mcp'])), undefined);
  assert.equal(mcpJsonVersion(mcp(['-y', '@other/mcp@1.0.0'])), undefined);
  assert.equal(mcpJsonVersion({}), undefined);
});

test('the repository files currently declare one version', () => {
  const { errors } = checkDeclaredVersions(readDeclaredVersions(repoRoot));
  assert.deepEqual(errors, []);
});

test('the CLI exits 1 when a version is not newer and 0 when it is', () => {
  const run = (args, input) => spawnSync(process.execPath, [script, ...args], { input, encoding: 'utf8' });
  const older = run(['check-newer', '0.14.1'], 'v0.14.0\nv0.14.1\n');
  assert.equal(older.status, 1);
  assert.match(older.stderr, /found 0\.14\.1/);
  assert.equal(run(['check-newer', '0.14.2'], 'v0.14.0\nv0.14.1\n').status, 0);
  assert.equal(run(['check-newer', 'nope'], '').status, 2);
  const files = run(['check-files', repoRoot], '');
  assert.equal(files.status, 0);
  assert.match(files.stdout, /^\d+\.\d+\.\d+/);
});
