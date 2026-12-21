import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, mkdirSync, realpathSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { GraphQLClient } from '../src/conviso_mcp/graphql_client.js';
import { DEDICATED_MUTATIONS } from '../src/conviso_mcp/operation_allowlist.js';
import { isKnownMutation } from '../src/conviso_mcp/mutations.js';
import * as uploads from '../src/conviso_mcp/uploads.js';

const {
  assertUploadArgs, contentTypeFor, md5Base64, multipartBody, putToStorage,
  readUploadFile, readUploadFiles, uploadAttachment, uploadRoots,
} = uploads;

// A folder tree of its own: allowed/ is the only upload folder (CONVISO_MCP_UPLOAD_DIRS).
function sandbox() {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'conviso-mcp-upload-')));
  const allowed = join(base, 'allowed');
  mkdirSync(join(allowed, '.secret'), { recursive: true });
  mkdirSync(join(allowed, 'folder'), { recursive: true });
  writeFileSync(join(allowed, 'print.png'), Buffer.from('89504e470d0a1a0a', 'hex'));
  writeFileSync(join(allowed, 'notes.txt'), 'evidence');
  writeFileSync(join(allowed, 'empty.txt'), '');
  writeFileSync(join(allowed, '.env'), 'API_KEY=1');
  writeFileSync(join(allowed, '.secret', 'key.txt'), 'secret');
  writeFileSync(join(base, 'outside.txt'), 'outside');
  symlinkSync(join(allowed, '.secret', 'key.txt'), join(allowed, 'innocent.txt'));
  const env = { CONVISO_MCP_UPLOAD_DIRS: allowed };
  return { base, allowed, env };
}

async function refused(promise, status, pattern) {
  await assert.rejects(promise, (err) => {
    assert.equal(err.status, status, err.message);
    assert.match(err.publicMessage, pattern);
    return true;
  });
}

test('a file in an upload folder is read with the name the user gave and its type', async () => {
  const { allowed, env } = sandbox();
  const file = await readUploadFile(join(allowed, 'print.png'), { env });
  assert.equal(file.filename, 'print.png');
  assert.equal(file.contentType, 'image/png');
  assert.equal(file.size, 8);
  assert.ok(Buffer.isBuffer(file.bytes));
});

test('paths that are relative, missing, a folder or empty are refused', async () => {
  const { allowed, env } = sandbox();
  await refused(readUploadFile('print.png', { env }), 400, /absolute/);
  await refused(readUploadFile(join(allowed, 'nope.png'), { env }), 404, /No file/);
  await refused(readUploadFile(join(allowed, 'folder'), { env }), 400, /not a regular file/);
  await refused(readUploadFile(join(allowed, 'empty.txt'), { env }), 400, /empty/);
});

test('hidden files and folders are never uploaded, also through a symlink', async () => {
  const { allowed, env } = sandbox();
  await refused(readUploadFile(join(allowed, '.env'), { env }), 403, /hidden file or folder \(\.env\)/);
  await refused(readUploadFile(join(allowed, '.secret', 'key.txt'), { env }), 403, /\.secret/);
  await refused(readUploadFile(join(allowed, 'innocent.txt'), { env }), 403, /hidden/);
});

test('files outside CONVISO_MCP_UPLOAD_DIRS are refused, and so is an oversized file', async () => {
  const { base, allowed, env } = sandbox();
  await refused(readUploadFile(join(base, 'outside.txt'), { env }), 403, /outside the folders in CONVISO_MCP_UPLOAD_DIRS/);
  await refused(readUploadFile(join(allowed, 'notes.txt'), { env, maxBytes: 4 }), 413, /upload limit/);
});

test('by default: the home folder, less ~/Library and ~/AppData, and the temp folders', async () => {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'conviso-mcp-home-')));
  const home = join(base, 'home');
  const temp = join(base, 'temp');
  for (const dir of [join(home, 'Documents'), join(home, 'Library', 'App'), temp]) mkdirSync(dir, { recursive: true });
  writeFileSync(join(home, 'Documents', 'report.pdf'), '%PDF-1.4');
  writeFileSync(join(home, 'Library', 'App', 'config.json'), '{}');
  writeFileSync(join(temp, 'shot.png'), 'png');
  writeFileSync(join(base, 'elsewhere.txt'), 'x');
  // Without the real /tmp: on Linux os.tmpdir() is /tmp, so base itself would be allowed.
  const roots = await uploadRoots({}, { homedir: home, tmpdir: temp, systemTmp: null });
  assert.equal(roots.configured, false);

  assert.equal((await readUploadFile(join(home, 'Documents', 'report.pdf'), { roots })).contentType, 'application/pdf');
  assert.equal((await readUploadFile(join(temp, 'shot.png'), { roots })).filename, 'shot.png');
  await refused(readUploadFile(join(home, 'Library', 'App', 'config.json'), { roots }), 403, /not ~\/Library/);
  await refused(readUploadFile(join(base, 'elsewhere.txt'), { roots }), 403, /outside the folders uploads may come from/);
});

test('by default /tmp is a temp folder too, outside Windows', async () => {
  const { roots } = await uploadRoots({}, { homedir: null, tmpdir: null });
  const dirs = roots.map((r) => r.dir);
  if (process.platform === 'win32') assert.deepEqual(dirs, []);
  else assert.deepEqual(dirs, [realpathSync('/tmp')]);
});

test('every file is checked before any is read for sending, and at most 10 per call', async () => {
  const { allowed, env } = sandbox();
  await refused(readUploadFiles([join(allowed, 'notes.txt'), join(allowed, '.env')], { env }), 403, /hidden/);
  await refused(readUploadFiles(Array(11).fill(join(allowed, 'notes.txt')), { env }), 400, /At most 10/);
  await refused(readUploadFiles([], { env }), 400, /at least one/);
  assert.equal((await readUploadFiles([join(allowed, 'notes.txt'), join(allowed, 'print.png')], { env })).length, 2);
});

test('content types and the storage checksum', () => {
  assert.equal(contentTypeFor('a.PDF'), 'application/pdf');
  assert.equal(contentTypeFor('trace.har'), 'application/json');
  assert.equal(contentTypeFor('no-extension'), 'application/octet-stream');
  assert.equal(md5Base64(Buffer.from('hello')), 'XUFAKrxLKna5cZ2REBfFkg==');
});

test('arguments the Platform would refuse are refused first', () => {
  assert.throws(() => assertUploadArgs({ target: 'activity' }), /reason/);
  assert.throws(() => assertUploadArgs({ target: 'activity', reason: '  ' }), /reason/);
  assert.throws(() => assertUploadArgs({ target: 'project', retest_evidence: true }), /only for an issue/);
  assert.throws(() => assertUploadArgs({ target: 'ticket' }), /target/);
  assertUploadArgs({ target: 'issue', retest_evidence: true });
});

const fileOf = (name, text = 'data') => ({ filename: name, size: Buffer.byteLength(text), contentType: contentTypeFor(name), bytes: Buffer.from(text) });

test('multipart body: operations with null where files go, the map, then the files', async () => {
  const form = multipartBody('mutation X { x }', { input: { archive: null } }, [{ at: 'variables.input.archive', file: fileOf('a.txt', 'abc') }]);
  assert.deepEqual(JSON.parse(form.get('operations')), { query: 'mutation X { x }', variables: { input: { archive: null } } });
  assert.deepEqual(JSON.parse(form.get('map')), { 0: ['variables.input.archive'] });
  const file = form.get('0');
  assert.equal(file.name, 'a.txt');
  assert.equal(file.type, 'text/plain');
  assert.equal(await file.text(), 'abc');
});

// The real client and axios, against a local server that keeps what it received.
async function captureServer(answer) {
  const received = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ headers: req.headers, body: Buffer.concat(chunks) });
      res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(answer));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${server.address().port}/graphql`, received, close: () => server.close() };
}

test('executeMultipart sends a multipart request the Platform can read, with the API key', async () => {
  const srv = await captureServer({ data: { createAttachment: { attachment: { id: '5' } } } });
  try {
    const client = new GraphQLClient(srv.url, 'key-123');
    const data = await client.executeMultipart(uploads.CREATE_ATTACHMENT_MUTATION, { input: { companyId: '1', issueId: 2, archive: null } },
      [{ at: 'variables.input.archive', file: fileOf('print.png', 'PNGDATA') }]);
    assert.deepEqual(data, { createAttachment: { attachment: { id: '5' } } });

    const [{ headers, body }] = srv.received;
    assert.equal(headers['x-api-key'], 'key-123');
    assert.match(headers['content-type'], /^multipart\/form-data; boundary=/);
    const form = await new Request('http://local/', { method: 'POST', headers: { 'content-type': headers['content-type'] }, body }).formData();
    assert.equal(JSON.parse(form.get('operations')).variables.input.issueId, 2);
    assert.deepEqual(JSON.parse(form.get('map')), { 0: ['variables.input.archive'] });
    assert.equal(form.get('0').name, 'print.png');
    assert.equal(await form.get('0').text(), 'PNGDATA');
  } finally {
    srv.close();
  }
});

// A client that records what each upload sends instead of reaching the Platform.
function recordingClient(answers = {}) {
  const calls = [];
  return {
    calls,
    async executeMultipart(query, variables, files) {
      calls.push({ query, variables, files });
      const answer = answers.multipart;
      return typeof answer === 'function' ? answer(calls.length, variables) : answer;
    },
    async execute(query, variables) {
      calls.push({ query, variables });
      return answers.execute ? answers.execute(query, variables) : {};
    },
  };
}
const readFiles = async (paths) => paths.map((p) => fileOf(p.split('/').pop()));

test('issue and project: one createAttachment per file, linked to the target', async () => {
  const gql = recordingClient({
    multipart: (n) => ({ createAttachment: { attachment: { id: String(100 + n), archiveFilename: `f${n}`, archiveSize: 4 } } }),
  });
  const result = await uploadAttachment(gql, {
    company_id: 7, target: 'issue', target_id: 42, file_paths: ['/h/a.png', '/h/b.pdf'], description: 'proof', retest_evidence: true,
  }, { readFiles });
  assert.equal(gql.calls.length, 2);
  assert.match(gql.calls[0].query, /createAttachment\(input: \$input\)/);
  assert.deepEqual(gql.calls[0].variables.input, { companyId: '7', issueId: 42, description: 'proof', retestEvidence: true, archive: null });
  assert.equal(gql.calls[0].files[0].at, 'variables.input.archive');
  assert.equal(gql.calls[1].files[0].file.filename, 'b.pdf');
  assert.deepEqual(result, {
    target: 'issue', target_id: 42,
    uploaded: [{ attachment_id: '101', filename: 'f1', size: 4 }, { attachment_id: '102', filename: 'f2', size: 4 }],
  });

  const project = recordingClient({ multipart: { createAttachment: { attachment: { id: '9' } } } });
  await uploadAttachment(project, { company_id: 7, target: 'project', target_id: 3, file_paths: ['/h/a.zip'] }, { readFiles });
  assert.deepEqual(project.calls[0].variables.input, { companyId: '7', projectId: 3, archive: null });
});

test('a failure midway says which files went through, so a retry does not send them twice', async () => {
  const gql = recordingClient({
    multipart: (n) => {
      if (n === 2) throw Object.assign(new Error('GraphQL error'), { status: 400, graphqlErrors: ['Archive invalid'] });
      return { createAttachment: { attachment: { id: '1', archiveFilename: 'a.png', archiveSize: 4 } } };
    },
  });
  await assert.rejects(
    uploadAttachment(gql, { company_id: 7, target: 'project', target_id: 3, file_paths: ['/h/a.png', '/h/b.png', '/h/c.png'] }, { readFiles }),
    (err) => {
      assert.deepEqual(err.graphqlErrors, ['Archive invalid']);
      assert.deepEqual(err.publicData, { uploaded: [{ attachment_id: '1', filename: 'a.png', size: 4 }], not_uploaded: ['b.png', 'c.png'] });
      return true;
    },
  );
});

test('activity: every file in one addActivityAttachment, with the reason; refusals come back', async () => {
  const gql = recordingClient({ multipart: { addActivityAttachment: { activity: { id: '8', status: 'IN_PROGRESS', attachmentsCount: 3 }, errors: [] } } });
  const result = await uploadAttachment(gql, {
    company_id: 7, target: 'activity', target_id: 8, reason: '  Pentest evidence ', file_paths: ['/h/a.png', '/h/b.png'],
  }, { readFiles });
  assert.equal(gql.calls.length, 1);
  assert.deepEqual(gql.calls[0].variables, { input: { id: '8', reason: 'Pentest evidence', archives: [null, null] } });
  assert.deepEqual(gql.calls[0].files.map((f) => f.at), ['variables.input.archives.0', 'variables.input.archives.1']);
  assert.deepEqual(result.activity, { id: '8', status: 'IN_PROGRESS', attachmentsCount: 3 });
  assert.deepEqual(result.uploaded.map((f) => f.filename), ['a.png', 'b.png']);

  const closed = recordingClient({ multipart: { addActivityAttachment: { activity: null, errors: ['Activity must be in progress to add attachments'] } } });
  await refused(uploadAttachment(closed, { company_id: 7, target: 'activity', target_id: 8, reason: 'x', file_paths: ['/h/a.png'] }, { readFiles }),
    422, /must be in progress/);
});

test('change_issue_status: evidence goes to storage first, then rides on the status change', async () => {
  const client = new GraphQLClient('https://example.invalid/graphql', 'test');
  const sent = [];
  client.execute = async (query, variables) => {
    sent.push({ query, variables });
    if (/generateEntityFileUploadUrl/.test(query)) {
      return { generateEntityFileUploadUrl: { uploadUrl: 'https://bucket.s3.amazonaws.com/x', uploadHeaders: '{"Content-Type":"image/png"}', blobSignedId: `blob-${sent.length}` } };
    }
    return { changeIssueStatus: { issue: { id: '42', status: 'FIX_ACCEPTED' } } };
  };
  const puts = [];
  const result = await client.change_issue_status(
    { company_id: 7, issue_id: 42, status: 'FIX_ACCEPTED', reason: 'fixed', evidence_files: ['/h/a.png'], extra: { evidenceBlobSignedIds: ['earlier'] } },
    { readFiles, putToStorage: async (url, headers, bytes) => puts.push({ url, headers, bytes }) },
  );
  assert.deepEqual(sent[0].variables.input, {
    entityType: 'ISSUE', entityId: '42', filename: 'a.png', contentType: 'image/png', byteSize: 4, checksum: md5Base64(Buffer.from('data')),
  });
  assert.equal(puts[0].url, 'https://bucket.s3.amazonaws.com/x');
  assert.equal(puts[0].headers, '{"Content-Type":"image/png"}');
  assert.match(sent[1].query, /changeIssueStatus/);
  assert.deepEqual(sent[1].variables.input.evidenceBlobSignedIds, ['earlier', 'blob-1']);
  assert.deepEqual(result.evidence_uploaded, [{ filename: 'a.png', size: 4 }]);
});

test('change_issue_status without evidence_files sends nothing to storage', async () => {
  const client = new GraphQLClient('https://example.invalid/graphql', 'test');
  const sent = [];
  client.execute = async (query, variables) => { sent.push({ query, variables }); return {}; };
  await client.change_issue_status({ company_id: 7, issue_id: 42, status: 'IDENTIFIED' });
  assert.equal(sent.length, 1);
  assert.equal('evidenceBlobSignedIds' in sent[0].variables.input, false);
});

test('storage gets the file with the signed headers only: no Platform key, https, no redirects', async () => {
  const calls = [];
  const fake = { put: async (url, body, config) => { calls.push({ url, body, config }); return { status: 200 }; } };
  await putToStorage('https://bucket.s3.amazonaws.com/k?X-Amz-Signature=1', '{"Content-Type":"image/png","Content-MD5":"abc"}', Buffer.from('x'), { http: fake });
  assert.deepEqual(calls[0].config.headers, { 'Content-Type': 'image/png', 'Content-MD5': 'abc' });
  assert.equal(calls[0].config.maxRedirects, 0);

  await refused(putToStorage('http://bucket/k', '{}', Buffer.from('x'), { http: fake }), 502, /non-HTTPS/);
  await refused(putToStorage('https://bucket/k', 'not json', Buffer.from('x'), { http: fake }), 502, /invalid upload headers/);
  const denied = { put: async () => { throw Object.assign(new Error('403'), { response: { status: 403 } }); } };
  await refused(putToStorage('https://bucket/k', '{}', Buffer.from('x'), { http: denied }), 502, /HTTP 403/);
});

test('the module sends only dedicated mutations, which stay out of execute_mutation', () => {
  const sent = [];
  for (const value of Object.values(uploads)) {
    if (typeof value !== 'string' || !/^\s*mutation\b/.test(value)) continue;
    sent.push(/mutation\s+\w+\([^)]*\)\s*{\s*(\w+)/.exec(value)[1]);
  }
  assert.deepEqual(sent.sort(), ['addActivityAttachment', 'createAttachment', 'generateEntityFileUploadUrl']);
  for (const name of sent) {
    assert.ok(DEDICATED_MUTATIONS.includes(name), `${name} must be a dedicated mutation`);
    assert.equal(isKnownMutation(name), false, `${name} must not be in the generic catalog`);
  }
});
