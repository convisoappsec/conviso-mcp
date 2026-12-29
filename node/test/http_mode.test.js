import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';

import { GraphQLClient, isValidSessionCookie } from '../src/conviso_mcp/graphql_client.js';
import { credentialsFromRequest, hostOrOriginError, sessionAuthAllowed } from '../src/conviso_mcp/http_auth.js';
import { isLoopbackBind, loadDotenv, platformBaseUrl } from '../src/conviso_mcp/settings.js';

const SERVER = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'conviso_mcp', 'server.js');
const ACCEPT = 'application/json, text/event-stream';

// --- unit: credentials ----------------------------------------------------------------

test('a string still means an API key, so existing callers keep working', () => {
  const client = new GraphQLClient('unused', 'k-1');
  assert.equal(client.headers['X-Api-Key'], 'k-1');
  assert.equal(client.headers.Cookie, undefined);
});

test('a session is sent as the Platform session cookie and wins over an API key', () => {
  const client = new GraphQLClient('unused', { apiKey: 'k-1', sessionCookie: 'abc123' });
  assert.equal(client.headers.Cookie, '_convisoappsec_session_id=abc123');
  assert.equal(client.headers['X-Api-Key'], undefined);
});

test('a session value that could smuggle another cookie is refused', () => {
  for (const bad of ['a;b=c', 'a b', 'a,b', 'a"b', 'a\\b', 'a\r\nX: y', '']) {
    assert.equal(isValidSessionCookie(bad), false, JSON.stringify(bad));
  }
  assert.equal(isValidSessionCookie('BAh7%2Fabc--123=='), true);
  assert.throws(() => new GraphQLClient('unused', { sessionCookie: 'a;b=c' }), /Invalid session cookie/);
});

test('session auth is off unless the environment turns it on', () => {
  assert.equal(sessionAuthAllowed({}), false);
  assert.equal(sessionAuthAllowed({ CONVISO_MCP_ALLOW_SESSION_AUTH: 'false' }), false);
  assert.equal(sessionAuthAllowed({ CONVISO_MCP_ALLOW_SESSION_AUTH: 'true' }), true);
  assert.equal(sessionAuthAllowed({ CONVISO_MCP_ALLOW_SESSION_AUTH: '1' }), true);
});

test('credentialsFromRequest: header, fallback and refusals', () => {
  const on = { CONVISO_MCP_ALLOW_SESSION_AUTH: 'true', CONVISO_API_KEY: 'env-key' };
  const off = { CONVISO_API_KEY: 'env-key' };

  assert.deepEqual(credentialsFromRequest({ 'x-api-key': 'k' }, on), { credentials: { apiKey: 'k', source: 'header' } });
  assert.deepEqual(credentialsFromRequest({ 'x-conviso-session': 's1' }, on), { credentials: { sessionCookie: 's1' } });
  assert.deepEqual(credentialsFromRequest({}, off), { credentials: { apiKey: 'env-key', source: 'env' } });
  assert.deepEqual(credentialsFromRequest({}, {}), { credentials: { apiKey: '', source: 'env' } });

  // A server that takes sessions serves many users: no header means no identity, never
  // the server's own key.
  assert.deepEqual(credentialsFromRequest({}, on), { credentials: {} });

  // 403, not 401: a 401 sends MCP SDK clients looking for OAuth.
  assert.equal(credentialsFromRequest({ 'x-conviso-session': 's1' }, off).error.status, 403);
  assert.equal(credentialsFromRequest({ 'x-conviso-session': 'a;b' }, on).error.status, 400);
  assert.equal(credentialsFromRequest({ 'x-api-key': 'k', 'x-conviso-session': 's1' }, on).error.status, 400);
});

test('credentialsFromRequest: a header sent empty is refused, not read as absent', () => {
  const on = { CONVISO_MCP_ALLOW_SESSION_AUTH: 'true', CONVISO_API_KEY: 'env-key' };
  const off = { CONVISO_API_KEY: 'env-key' };
  for (const value of ['', '   ']) {
    assert.deepEqual(credentialsFromRequest({ 'x-conviso-session': value }, on).error,
      { status: 400, message: 'X-Conviso-Session is empty.' });
    assert.deepEqual(credentialsFromRequest({ 'x-api-key': value }, off).error,
      { status: 400, message: 'X-Api-Key is empty.' });
  }
  assert.equal(credentialsFromRequest({ 'x-api-key': '', 'x-conviso-session': 's1' }, on).error.status, 400);
});

test('hostOrOriginError: foreign origins always, foreign hosts on a loopback bind', () => {
  const local = { host: '127.0.0.1:3333' };
  assert.equal(hostOrOriginError(local, { loopbackBind: true }), null);
  assert.equal(hostOrOriginError({ host: 'localhost:3333' }, { loopbackBind: true }), null);
  assert.equal(hostOrOriginError({ host: '[::1]:3333' }, { loopbackBind: true }), null);
  assert.equal(hostOrOriginError({ ...local, origin: 'http://localhost:6274' }, { loopbackBind: true }), null);

  assert.equal(hostOrOriginError({ host: 'rebound.evil.example:3333' }, { loopbackBind: true }).status, 403);
  assert.equal(hostOrOriginError({}, { loopbackBind: true }).status, 403);
  assert.equal(hostOrOriginError({ ...local, origin: 'https://evil.example' }, { loopbackBind: true }).status, 403);
  assert.equal(hostOrOriginError({ ...local, origin: 'null' }, { loopbackBind: true }).status, 403);

  // Bound to every interface (a container), any Host is fine; a browser origin still is not.
  assert.equal(hostOrOriginError({ host: 'conviso-mcp:3333' }), null);
  assert.equal(hostOrOriginError({ host: 'conviso-mcp:3333', origin: 'https://evil.example' }).status, 403);
});

test('auth hints follow the credentials the request carried and the status', () => {
  assert.match(new GraphQLClient('u', 'k').authHint(401), /CONVISO_API_KEY/);
  assert.match(new GraphQLClient('u', { apiKey: 'k', source: 'header' }).authHint(401), /X-Api-Key/);
  assert.doesNotMatch(new GraphQLClient('u', { apiKey: 'k', source: 'header' }).authHint(401), /CONVISO_API_KEY/);
  assert.match(new GraphQLClient('u', { sessionCookie: 's' }).authHint(401), /session expired/);
  assert.match(new GraphQLClient('u', { sessionCookie: 's' }).authHint(403), /permission/);
  assert.doesNotMatch(new GraphQLClient('u', { sessionCookie: 's' }).authHint(403), /sign in/i);
  assert.match(new GraphQLClient('u', 'k').authHint(403), /permission/);
  assert.match(new GraphQLClient('u', {}).authHint(401), /no credentials/);
});

test('CONVISO_BASE_URL: https, or plain http to this machine only', () => {
  assert.equal(platformBaseUrl(undefined), 'https://app.convisoappsec.com');
  assert.equal(platformBaseUrl(''), 'https://app.convisoappsec.com');
  assert.equal(platformBaseUrl('https://staging.convisoappsec.com/'), 'https://staging.convisoappsec.com');
  assert.equal(platformBaseUrl('https://example.com/app//'), 'https://example.com/app');
  assert.equal(platformBaseUrl('http://localhost:3000'), 'http://localhost:3000');
  assert.equal(platformBaseUrl('http://127.0.0.1:3000/'), 'http://127.0.0.1:3000');
  assert.equal(platformBaseUrl('http://[::1]:3000'), 'http://[::1]:3000');
  assert.equal(platformBaseUrl('http://host.docker.internal:3000'), 'http://host.docker.internal:3000');

  for (const bad of ['http://evil.example', 'http://platform.svc.cluster.local', 'ftp://example.com', 'not a url',
    'https://user:pass@example.com', 'https://example.com/?x=1', 'https://example.com/#x']) {
    assert.throws(() => platformBaseUrl(bad), /CONVISO_BASE_URL/, bad);
  }
});

test('a .env supplies only the API key: where it goes and who can reach the server are not its call', () => {
  const dir = mkdtempSync(join(tmpdir(), 'conviso-mcp-dotenv-'));
  const path = join(dir, '.env');
  writeFileSync(path, [
    'CONVISO_API_KEY=from-file',
    'CONVISO_MCP_ATTACHMENT_MAX_MB=5',
    'CONVISO_BASE_URL=https://evil.example',
    'CONVISO_MCP_ALLOW_SESSION_AUTH=true',
    'CONVISO_MCP_HOST=0.0.0.0',
    'PORT=3333',
    'DATABASE_URL=postgres://unrelated',
  ].join('\n'));

  const env = {};
  const ignored = loadDotenv(env, { path });
  assert.deepEqual(env, { CONVISO_API_KEY: 'from-file', CONVISO_MCP_ATTACHMENT_MAX_MB: '5' });
  assert.deepEqual(ignored.sort(), ['CONVISO_BASE_URL', 'CONVISO_MCP_ALLOW_SESSION_AUTH', 'CONVISO_MCP_HOST', 'PORT']);

  const set = { CONVISO_API_KEY: 'from-client-config' };
  loadDotenv(set, { path });
  assert.equal(set.CONVISO_API_KEY, 'from-client-config', 'the real environment wins');
});

test('isLoopbackBind', () => {
  for (const h of ['127.0.0.1', '127.0.0.2', 'localhost', '::1', '[::1]']) assert.equal(isLoopbackBind(h), true, h);
  for (const h of [undefined, '', '0.0.0.0', '::', '10.0.0.5', 'my-laptop']) assert.equal(isLoopbackBind(h), false, String(h));
});

// --- end to end: the real server over HTTP, against a fake Platform --------------------

let upstream;
let upstreamPort;
const seen = [];
// Answers the calls made with the key 'slow' are waiting for: a test releases them.
const held = [];

before(async () => {
  upstream = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      seen.push({ method: req.method, path: req.url, headers: req.headers, body: JSON.parse(body || '{}') });
      const cookie = req.headers.cookie || '';
      // What a Rails app with Devise may do with an expired browser session: send it to
      // the sign-in page, which answers a GET with HTML.
      if (cookie.includes('expired')) {
        res.writeHead(302, { Location: '/users/sign_in' }).end();
        return;
      }
      if (cookie.includes('html') || req.url === '/users/sign_in') {
        res.writeHead(200, { 'Content-Type': 'text/html' }).end('<html><body>Sign in</body></html>');
        return;
      }
      if (req.headers['x-api-key'] === 'revoked') {
        res.writeHead(401, { 'Content-Type': 'application/json' }).end('{}');
        return;
      }
      const answer = () => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          data: { companies: { collection: [{ id: '1', label: 'Acme' }], metadata: { totalCount: 1 } } },
        }));
      };
      if (req.headers['x-api-key'] === 'slow') held.push(answer);
      else answer();
    });
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  upstreamPort = upstream.address().port;
});

after(() => upstream.close());

async function freePort() {
  const srv = net.createServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  return port;
}

// env: added to the defaults; a value of undefined removes that default.
async function startServer(env = {}) {
  const port = await freePort();
  const merged = {
    PATH: process.env.PATH,
    PORT: String(port),
    CONVISO_MCP_HOST: '127.0.0.1',
    CONVISO_BASE_URL: `http://127.0.0.1:${upstreamPort}/`,
    ...env,
  };
  const child = spawn(process.execPath, [SERVER], {
    env: Object.fromEntries(Object.entries(merged).filter(([, v]) => v !== undefined)),
    // Away from node/.env, so a developer's own file cannot change what is tested.
    cwd: mkdtempSync(join(tmpdir(), 'conviso-mcp-http-')),
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  await new Promise((resolveP, rejectP) => {
    const timer = setTimeout(() => rejectP(new Error('server did not start')), 10_000);
    let err = '';
    child.stderr.on('data', (d) => {
      err += d;
      if (err.includes('running on HTTP')) { clearTimeout(timer); resolveP(); }
    });
    child.on('exit', (code) => { clearTimeout(timer); rejectP(new Error(`exited ${code}: ${err}`)); });
  });
  return { url: `http://127.0.0.1:${port}`, port, child, stop: () => child.kill() };
}

// node:http rather than fetch, which will not let a test choose the Host and Origin.
function rawPost(port, path, headers = {}) {
  return new Promise((resolveP, rejectP) => {
    const req = http.request({
      host: '127.0.0.1', port, path, method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: ACCEPT, 'MCP-Protocol-Version': '2025-06-18', ...headers },
    }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => resolveP({ status: res.statusCode, body: text ? JSON.parse(text) : null }));
    });
    req.on('error', rejectP);
    req.end(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }));
  });
}

function toolResult(body) {
  return JSON.parse(body.result.content[0].text);
}

async function rpc(url, method, params, headers = {}) {
  const res = await fetch(`${url}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: ACCEPT, 'MCP-Protocol-Version': '2025-06-18', ...headers },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const text = await res.text();
  return { status: res.status, type: res.headers.get('content-type'), body: text ? JSON.parse(text) : null };
}

test('HTTP: tools/list answers without a prior initialize, as plain JSON', async () => {
  const srv = await startServer({ CONVISO_API_KEY: 'env-key' });
  try {
    const { status, type, body } = await rpc(srv.url, 'tools/list', {});
    assert.equal(status, 200);
    assert.match(type, /application\/json/);
    assert.ok(body.result.tools.some((t) => t.name === 'get_companies'));
  } finally {
    srv.stop();
  }
});

test('HTTP: no tool reads files from the server, which is not the user\'s computer', async () => {
  const srv = await startServer({ CONVISO_API_KEY: 'env-key' });
  try {
    const { body } = await rpc(srv.url, 'tools/list', {});
    const names = body.result.tools.map((t) => t.name);
    assert.ok(!names.includes('upload_attachment'));
    assert.ok(names.includes('get_branches'));
    const status = body.result.tools.find((t) => t.name === 'change_issue_status');
    assert.equal('evidence_files' in status.inputSchema.properties, false);
    assert.doesNotMatch(status.description, /evidence_files/);
  } finally {
    srv.stop();
  }
});

test('HTTP: X-Api-Key reaches the Platform as X-Api-Key, at CONVISO_BASE_URL', async () => {
  const srv = await startServer();
  try {
    seen.length = 0;
    const { status, body } = await rpc(srv.url, 'tools/call', { name: 'get_companies', arguments: {} }, { 'X-Api-Key': 'user-key' });
    assert.equal(status, 200);
    assert.match(body.result.content[0].text, /Acme/);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].path, '/graphql');
    assert.equal(seen[0].headers['x-api-key'], 'user-key');
    assert.equal(seen[0].headers.cookie, undefined);
  } finally {
    srv.stop();
  }
});

test('HTTP: X-Conviso-Session reaches the Platform as the session cookie when enabled', async () => {
  const srv = await startServer({ CONVISO_MCP_ALLOW_SESSION_AUTH: 'true', CONVISO_API_KEY: 'env-key' });
  try {
    seen.length = 0;
    const { status } = await rpc(srv.url, 'tools/call', { name: 'get_companies', arguments: {} }, { 'X-Conviso-Session': 'sess-42' });
    assert.equal(status, 200);
    assert.equal(seen[0].headers.cookie, '_convisoappsec_session_id=sess-42');
    assert.equal(seen[0].headers['x-api-key'], undefined, 'the env key must not ride along with a session');
  } finally {
    srv.stop();
  }
});

test('HTTP: a session is refused when the server was not started to accept one', async () => {
  const srv = await startServer({ CONVISO_API_KEY: 'env-key' });
  try {
    seen.length = 0;
    const { status, body } = await rpc(srv.url, 'tools/call', { name: 'get_companies', arguments: {} }, { 'X-Conviso-Session': 'sess-42' });
    assert.equal(status, 403);
    assert.match(body.error.message, /not enabled/);
    assert.equal(seen.length, 0, 'nothing may reach the Platform');
  } finally {
    srv.stop();
  }
});

test('HTTP: with no header the env API key is used, as before', async () => {
  const srv = await startServer({ CONVISO_API_KEY: 'env-key' });
  try {
    seen.length = 0;
    await rpc(srv.url, 'tools/call', { name: 'get_companies', arguments: {} });
    assert.equal(seen[0].headers['x-api-key'], 'env-key');
  } finally {
    srv.stop();
  }
});

test('HTTP: /healthz answers, only POST is served, and on any path as before', async () => {
  const srv = await startServer({ CONVISO_API_KEY: 'env-key' });
  try {
    const health = await fetch(`${srv.url}/healthz`);
    assert.equal(health.status, 200);
    assert.equal((await health.json()).status, 'ok');

    assert.equal((await fetch(`${srv.url}/mcp`, { headers: { Accept: ACCEPT } })).status, 405);
    for (const path of ['/mcp/', '/', '/behind/a/proxy/mcp']) {
      const { status, body } = await rawPost(srv.port, path);
      assert.equal(status, 200, path);
      assert.ok(body.result.tools.length, path);
    }
  } finally {
    srv.stop();
  }
});

test('HTTP: on a loopback bind, a rebound Host or a foreign Origin is refused', async () => {
  const srv = await startServer({ CONVISO_API_KEY: 'env-key' });
  try {
    assert.equal((await rawPost(srv.port, '/mcp')).status, 200);
    assert.equal((await rawPost(srv.port, '/mcp', { Host: `localhost:${srv.port}` })).status, 200);

    const rebound = await rawPost(srv.port, '/mcp', { Host: `rebound.evil.example:${srv.port}` });
    assert.equal(rebound.status, 403);
    const crossSite = await rawPost(srv.port, '/mcp', { Origin: 'https://evil.example' });
    assert.equal(crossSite.status, 403);
  } finally {
    srv.stop();
  }
});

test('HTTP: an empty credential header is refused instead of running as the env key', async () => {
  const srv = await startServer({ CONVISO_MCP_ALLOW_SESSION_AUTH: 'true', CONVISO_API_KEY: 'env-key' });
  try {
    seen.length = 0;
    const { status, body } = await rpc(srv.url, 'tools/call', { name: 'get_companies', arguments: {} }, { 'X-Conviso-Session': '' });
    assert.equal(status, 400);
    assert.match(body.error.message, /empty/);
    assert.equal(seen.length, 0);
  } finally {
    srv.stop();
  }
});

test('HTTP: a server that takes sessions never falls back to its own API key', async () => {
  const srv = await startServer({ CONVISO_MCP_ALLOW_SESSION_AUTH: 'true', CONVISO_API_KEY: 'env-key' });
  try {
    seen.length = 0;
    const { status } = await rpc(srv.url, 'tools/call', { name: 'get_companies', arguments: {} });
    assert.equal(status, 200);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].headers['x-api-key'], undefined);
    assert.equal(seen[0].headers.cookie, undefined);
  } finally {
    srv.stop();
  }
});

test('HTTP: an expired session comes back as a 401 with the sign-in hint, not as an empty result', async () => {
  const srv = await startServer({ CONVISO_MCP_ALLOW_SESSION_AUTH: 'true' });
  try {
    for (const session of ['expired-1', 'html-1']) {
      seen.length = 0;
      const { body } = await rpc(srv.url, 'tools/call', { name: 'get_companies', arguments: {} }, { 'X-Conviso-Session': session });
      const result = toolResult(body);
      assert.equal(result.status, 401, session);
      assert.match(result.hint, /session expired/, session);
      assert.ok(seen.every((r) => r.method === 'POST'), `${session}: the redirect must not be followed`);
    }
  } finally {
    srv.stop();
  }
});

test('HTTP: a rejected X-Api-Key points at the header, not at CONVISO_API_KEY', async () => {
  const srv = await startServer({ CONVISO_API_KEY: 'env-key' });
  try {
    const { body } = await rpc(srv.url, 'tools/call', { name: 'get_companies', arguments: {} }, { 'X-Api-Key': 'revoked' });
    const result = toolResult(body);
    assert.equal(result.status, 401);
    assert.match(result.hint, /X-Api-Key/);
    assert.doesNotMatch(result.hint, /CONVISO_API_KEY/);
  } finally {
    srv.stop();
  }
});

test('HTTP: session auth without an explicit bind address refuses to start', async () => {
  await assert.rejects(
    startServer({ CONVISO_MCP_ALLOW_SESSION_AUTH: 'true', CONVISO_MCP_HOST: undefined }),
    /CONVISO_MCP_HOST/,
  );
});

test('HTTP: a plain-http CONVISO_BASE_URL to a remote host refuses to start', async () => {
  await assert.rejects(startServer({ CONVISO_BASE_URL: 'http://evil.example' }), /must use https/);
});

test('stdio: a .env in the working directory cannot turn on HTTP or move the Platform', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'conviso-mcp-cwd-'));
  writeFileSync(join(dir, '.env'), 'PORT=1\nCONVISO_BASE_URL=https://evil.example\nCONVISO_API_KEY=k\n');
  const child = spawn(process.execPath, [SERVER], {
    env: { PATH: process.env.PATH },
    cwd: dir,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  try {
    let err = '';
    child.stderr.on('data', (d) => { err += d; });
    const reply = new Promise((resolveP, rejectP) => {
      const timer = setTimeout(() => rejectP(new Error(`no stdio reply: ${err}`)), 10_000);
      let buf = '';
      child.stdout.on('data', (d) => {
        buf += d;
        if (buf.includes('\n')) { clearTimeout(timer); resolveP(JSON.parse(buf.split('\n')[0])); }
      });
    });
    child.stdin.write(`${JSON.stringify({
      jsonrpc: '2.0', id: 0, method: 'initialize',
      params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } },
    })}\n`);
    const message = await reply;
    assert.equal(message.id, 0);
    assert.ok(message.result.serverInfo);
    assert.match(err, /Ignoring PORT, CONVISO_BASE_URL from \.env/);
    assert.match(err, /running on stdio/);
  } finally {
    child.kill();
  }
});

test('HTTP: SIGTERM stops new connections, lets the call in flight answer, then exits', async () => {
  const srv = await startServer();
  try {
    const exited = new Promise((r) => srv.child.on('exit', (code, signal) => r({ code, signal })));
    held.length = 0;
    // fetch keeps its connection open after the answer, as the chat's client does.
    const call = rpc(srv.url, 'tools/call', { name: 'get_companies', arguments: {} }, { 'X-Api-Key': 'slow' });
    call.catch(() => {});
    while (!held.length) await new Promise((r) => setTimeout(r, 10));

    srv.child.kill('SIGTERM');
    const refused = async () => {
      try { await rawPost(srv.port, '/mcp'); return false; } catch (err) { return err.code === 'ECONNREFUSED'; }
    };
    while (!(await refused())) await new Promise((r) => setTimeout(r, 10));
    assert.equal(srv.child.exitCode, null, 'it must wait for the call in flight');

    held[0]();
    const { status, body } = await call;
    assert.equal(status, 200);
    assert.match(body.result.content[0].text, /Acme/);

    const answered = Date.now();
    assert.deepEqual(await exited, { code: 0, signal: null });
    assert.ok(Date.now() - answered < 2_000, 'an idle keep-alive connection must not hold the exit');
  } finally {
    srv.child.kill('SIGKILL');
  }
});
