#!/usr/bin/env node
// Release version checks shared by the release workflows and the local dry run.
//
//   node version.mjs check-files [repo_root]
//       Prints the release version after checking that every file that declares it agrees.
//   node version.mjs check-newer <version>   (existing versions or tags on stdin, one per line)
//       Fails unless <version> is strictly greater than every valid semver read from stdin.
//
// Exit codes: 0 ok, 1 check failed, 2 usage error.

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const SEMVER =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?$/;

export function parseVersion(value) {
  const text = String(value ?? '').trim().replace(/^v/, '');
  const match = SEMVER.exec(text);
  if (!match) return null;
  return {
    text,
    core: [Number(match[1]), Number(match[2]), Number(match[3])],
    pre: match[4] ? match[4].split('.') : [],
  };
}

function compareIdentifiers(a, b) {
  const aNum = /^\d+$/.test(a);
  const bNum = /^\d+$/.test(b);
  if (aNum && bNum) return Number(a) - Number(b);
  if (aNum) return -1;
  if (bNum) return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

// Semver precedence (build metadata is not accepted, so it is not compared).
export function compareVersions(left, right) {
  const a = typeof left === 'string' ? parseVersion(left) : left;
  const b = typeof right === 'string' ? parseVersion(right) : right;
  if (!a || !b) throw new Error(`invalid semver: ${!a ? left : right}`);
  for (let i = 0; i < 3; i += 1) {
    if (a.core[i] !== b.core[i]) return Math.sign(a.core[i] - b.core[i]);
  }
  if (!a.pre.length && !b.pre.length) return 0;
  if (!a.pre.length) return 1;
  if (!b.pre.length) return -1;
  const length = Math.max(a.pre.length, b.pre.length);
  for (let i = 0; i < length; i += 1) {
    if (a.pre[i] === undefined) return -1;
    if (b.pre[i] === undefined) return 1;
    const diff = compareIdentifiers(a.pre[i], b.pre[i]);
    if (diff !== 0) return Math.sign(diff);
  }
  return 0;
}

export function isPrerelease(version) {
  const parsed = parseVersion(version);
  return Boolean(parsed && parsed.pre.length);
}

// The version pinned by the Cursor plugin's server command: "@convisoappsec/mcp@<version>".
export function mcpJsonVersion(mcpJson) {
  const args = mcpJson?.mcpServers?.conviso?.args;
  if (!Array.isArray(args)) return undefined;
  const pinned = args.map((arg) => /^@convisoappsec\/mcp@(.+)$/.exec(String(arg))).find(Boolean);
  return pinned ? pinned[1] : undefined;
}

// Every place that carries the release version. All of them must agree.
export function readDeclaredVersions(repoRoot) {
  const readJson = (relative) => JSON.parse(readFileSync(path.join(repoRoot, relative), 'utf8'));
  const pkg = readJson('node/package.json');
  const lock = readJson('node/package-lock.json');
  const manifest = readJson('node/manifest.json');
  const cursor = readJson('.cursor-plugin/plugin.json');
  const mcp = readJson('mcp.json');
  return {
    'node/package.json': pkg.version,
    'node/package-lock.json (version)': lock.version,
    'node/package-lock.json (packages[""].version)': lock.packages?.['']?.version,
    'node/manifest.json': manifest.version,
    '.cursor-plugin/plugin.json': cursor.version,
    'mcp.json (@convisoappsec/mcp@ pin)': mcpJsonVersion(mcp),
  };
}

export function checkDeclaredVersions(declared) {
  const errors = [];
  const values = new Set(Object.values(declared));
  if (values.size !== 1) {
    errors.push(
      `versions disagree: ${Object.entries(declared)
        .map(([file, version]) => `${file}=${version}`)
        .join(', ')}`,
    );
    return { version: null, errors };
  }
  const [version] = values;
  if (!parseVersion(version) || String(version).startsWith('v')) {
    errors.push(`"${version}" is not a valid semver version (expected X.Y.Z or X.Y.Z-pre.N)`);
  }
  return { version, errors };
}

// Returns the existing versions that are equal to or greater than the candidate.
export function findBlockingVersions(candidate, existing) {
  const parsedCandidate = parseVersion(candidate);
  if (!parsedCandidate) throw new Error(`invalid semver: ${candidate}`);
  const seen = new Set();
  const blocking = [];
  for (const raw of existing) {
    const parsed = parseVersion(raw);
    if (!parsed || seen.has(parsed.text)) continue;
    seen.add(parsed.text);
    if (compareVersions(parsed, parsedCandidate) >= 0) blocking.push(parsed.text);
  }
  return blocking.sort((a, b) => compareVersions(b, a));
}

function readStdin() {
  try {
    return readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

function main(argv) {
  const [command, arg] = argv;
  if (command === 'check-files') {
    const scriptDir = path.dirname(fileURLToPath(import.meta.url));
    const repoRoot = path.resolve(arg ?? path.join(scriptDir, '..', '..', '..'));
    const { version, errors } = checkDeclaredVersions(readDeclaredVersions(repoRoot));
    if (errors.length) {
      for (const error of errors) console.error(`error: ${error}`);
      return 1;
    }
    process.stdout.write(`${version}\n`);
    return 0;
  }
  if (command === 'check-newer') {
    if (!parseVersion(arg)) {
      console.error(`error: "${arg}" is not a valid semver version`);
      return 2;
    }
    const existing = readStdin().split(/\s+/).filter(Boolean);
    const blocking = findBlockingVersions(arg, existing);
    if (blocking.length) {
      console.error(
        `error: version ${arg} must be greater than every existing version; ` +
          `found ${blocking.join(', ')}`,
      );
      return 1;
    }
    return 0;
  }
  console.error('usage: version.mjs check-files [repo_root] | check-newer <version> < existing');
  return 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  process.exitCode = main(process.argv.slice(2));
}
