/**
 * Files the user asks to send to the Conviso Platform, read from this machine.
 *
 * Where each target keeps them (platform backend):
 *  - issue: a company attachment linked to the vulnerability (createAttachment with issueId,
 *    a multipart request). retestEvidence marks it as proof of a retest.
 *  - issue status change: evidence of that change (changeIssueStatus.evidenceBlobSignedIds,
 *    read back in the issue's statusHistory.evidences). Each file goes straight to storage
 *    first, through a URL from generateEntityFileUploadUrl(entityType: ISSUE).
 *    attachEntityFile refuses issues: their evidence only enters with a status change.
 *  - project: a company attachment linked to the project (createAttachment with projectId).
 *  - activity: evidence of a requirement activity (addActivityAttachment, multipart), the
 *    files get_activity_attachments lists. The Platform takes it only while the activity is
 *    IN_PROGRESS, and only with a reason (the evidence text).
 *
 * Which files: a tool that reads local files for a model can be talked into sending one the
 * user never meant to share (keys in ~/.ssh or ~/.aws, a project's .env, the MCP client's
 * own config with its API keys) by text the model read in a vulnerability or an attachment.
 * So a file must be:
 *  - named by an absolute path, and be a regular, non-empty file within the size limit;
 *  - inside the user's home folder (not ~/Library or ~/AppData, where applications keep
 *    their data and credentials) or a temp folder; with CONVISO_MCP_UPLOAD_DIRS, inside one
 *    of the folders it lists instead;
 *  - outside every hidden file or folder (.ssh, .aws, .env, .git, .config...).
 * Each rule is checked on the real path, after symlinks. Only stdio servers offer uploads:
 * in HTTP mode (the chat's sidecar) a path would name a file in the server's container,
 * never one of the user's.
 */
import { createHash } from 'node:crypto';
import { promises as fsp } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import axios from 'axios';
import { maxAttachmentBytes } from './attachments.js';

const MB = 1024 * 1024;
export const MAX_UPLOAD_FILES = 10;
export const UPLOAD_TARGETS = ['issue', 'project', 'activity'];
export const UPLOAD_TIMEOUT_MS = 120_000;

// The only mutations this module sends (operation_allowlist.js DEDICATED_MUTATIONS).
export const GENERATE_UPLOAD_URL_MUTATION = `
  mutation GenerateEntityFileUploadUrl($input: GenerateEntityFileUploadUrlInput!) {
    generateEntityFileUploadUrl(input: $input) { uploadUrl uploadHeaders blobSignedId }
  }
`;

export const CREATE_ATTACHMENT_MUTATION = `
  mutation CreateAttachment($input: CreateAttachmentInput!) {
    createAttachment(input: $input) { attachment { id archiveFilename archiveSize createdAt } }
  }
`;

export const ADD_ACTIVITY_ATTACHMENT_MUTATION = `
  mutation AddActivityAttachment($input: AddActivityAttachmentInput!) {
    addActivityAttachment(input: $input) { activity { id status attachmentsCount } errors }
  }
`;

const CONTENT_TYPES = {
  pdf: 'application/pdf',
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp',
  svg: 'image/svg+xml', bmp: 'image/bmp', tif: 'image/tiff', tiff: 'image/tiff',
  txt: 'text/plain', log: 'text/plain', md: 'text/markdown', csv: 'text/csv',
  tsv: 'text/tab-separated-values', html: 'text/html', htm: 'text/html',
  json: 'application/json', har: 'application/json', xml: 'application/xml',
  yaml: 'application/yaml', yml: 'application/yaml',
  zip: 'application/zip', gz: 'application/gzip', tar: 'application/x-tar', '7z': 'application/x-7z-compressed',
  doc: 'application/msword', xls: 'application/vnd.ms-excel', ppt: 'application/vnd.ms-powerpoint',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  mp4: 'video/mp4', mov: 'video/quicktime', webm: 'video/webm',
};

function publicError(status, message, publicData) {
  const e = new Error(message);
  e.status = status;
  // Written by this module for the caller: safe to return.
  e.publicMessage = message;
  if (publicData) e.publicData = publicData;
  return e;
}

/** The MIME type the Platform stores for a file, from its extension. */
export function contentTypeFor(filename) {
  const m = /\.([a-z0-9]+)$/i.exec(String(filename || ''));
  return (m && CONTENT_TYPES[m[1].toLowerCase()]) || 'application/octet-stream';
}

/** Base64 MD5 of the bytes: the checksum storage verifies a direct upload against. */
export function md5Base64(bytes) {
  return createHash('md5').update(bytes).digest('base64');
}

function isInside(child, parent) {
  const rel = path.relative(parent, child);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

async function realDir(dir, fs) {
  try {
    return await fs.realpath(dir);
  } catch {
    return null;
  }
}

/**
 * The folders uploads may come from: { dir, except: [folders inside it that are refused] }.
 * Configured: CONVISO_MCP_UPLOAD_DIRS, comma-separated absolute folders. Otherwise the home
 * folder (less where applications keep their data) and the temp folders.
 */
export async function uploadRoots(env = process.env, {
  fs = fsp,
  homedir = os.homedir(),
  tmpdir = os.tmpdir(),
  // /tmp too, where os.tmpdir() is elsewhere (macOS gives a folder under /var/folders).
  systemTmp = process.platform === 'win32' ? null : '/tmp',
} = {}) {
  const configured = String(env.CONVISO_MCP_UPLOAD_DIRS || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (configured.length) {
    const roots = [];
    for (const dir of configured) {
      if (!path.isAbsolute(dir)) continue;
      const real = await realDir(dir, fs);
      if (real) roots.push({ dir: real, except: [] });
    }
    return { configured: true, roots };
  }
  const roots = [];
  const home = homedir && await realDir(homedir, fs);
  if (home) roots.push({ dir: home, except: [path.join(home, 'Library'), path.join(home, 'AppData')] });
  for (const dir of [tmpdir, systemTmp]) {
    const real = dir && await realDir(dir, fs);
    if (real && !roots.some((r) => r.dir === real)) roots.push({ dir: real, except: [] });
  }
  return { configured: false, roots };
}

/**
 * Read one file the user named, after checking it against the rules at the top of this
 * module. Returns { filename, size, contentType, bytes }. filename is the name the user gave,
 * not the name a symlink points to.
 */
export async function readUploadFile(filePath, {
  env = process.env, fs = fsp, roots, maxBytes = maxAttachmentBytes(env),
} = {}) {
  if (typeof filePath !== 'string' || !path.isAbsolute(filePath)) {
    throw publicError(400, `file paths must be absolute: ${filePath}`);
  }
  let real;
  try {
    real = await fs.realpath(filePath);
  } catch {
    throw publicError(404, `No file at ${filePath}`);
  }
  const hidden = real.split(path.sep).find((part) => part.startsWith('.'));
  if (hidden) {
    throw publicError(403, `${filePath} is in a hidden file or folder (${hidden}), and those are never uploaded. Copy the file to a regular folder first.`);
  }
  const allowed = roots || await uploadRoots(env, { fs });
  const root = allowed.roots.find((r) => isInside(real, r.dir) && !r.except.some((ex) => real === ex || isInside(real, ex)));
  if (!root) {
    throw publicError(403, allowed.configured
      ? `${filePath} is outside the folders in CONVISO_MCP_UPLOAD_DIRS.`
      : `${filePath} is outside the folders uploads may come from: the home folder (not ~/Library or ~/AppData) and the temp folders. CONVISO_MCP_UPLOAD_DIRS can list others.`);
  }
  const stat = await fs.stat(real);
  if (!stat.isFile()) throw publicError(400, `${filePath} is not a regular file`);
  // Also refuses the files of /proc, which say they are empty and are not.
  if (stat.size === 0) throw publicError(400, `${filePath} is empty`);
  const tooLarge = (size) => publicError(413,
    `${filePath} is ${(size / MB).toFixed(1)} MB, above the ${Math.round(maxBytes / MB)} MB upload limit (CONVISO_MCP_ATTACHMENT_MAX_MB).`);
  if (stat.size > maxBytes) throw tooLarge(stat.size);
  const bytes = await fs.readFile(real);
  if (bytes.length === 0) throw publicError(400, `${filePath} is empty`);
  if (bytes.length > maxBytes) throw tooLarge(bytes.length);
  const filename = path.basename(filePath);
  return { filename, size: bytes.length, contentType: contentTypeFor(filename), bytes };
}

/** Every file checked and read before anything is sent, so one bad path sends nothing. */
export async function readUploadFiles(filePaths, opts = {}) {
  if (!Array.isArray(filePaths) || filePaths.length === 0) throw publicError(400, 'Name at least one file to upload.');
  if (filePaths.length > MAX_UPLOAD_FILES) throw publicError(400, `At most ${MAX_UPLOAD_FILES} files per call.`);
  const roots = opts.roots || await uploadRoots(opts.env || process.env, { fs: opts.fs || fsp });
  const files = [];
  for (const filePath of filePaths) files.push(await readUploadFile(filePath, { ...opts, roots }));
  return files;
}

/**
 * A GraphQL multipart request (the spec the Platform's apollo_upload_server reads):
 * operations (the query, with null where each file goes), map (form field -> variable
 * path) and the files. files: [{ at: 'variables.input.archive', file }].
 */
export function multipartBody(query, variables, files) {
  const form = new FormData();
  form.append('operations', JSON.stringify({ query, variables }));
  form.append('map', JSON.stringify(Object.fromEntries(files.map((f, i) => [String(i), [f.at]]))));
  files.forEach((f, i) => {
    form.append(String(i), new Blob([f.file.bytes], { type: f.file.contentType }), f.file.filename);
  });
  return form;
}

/**
 * PUT a file to the presigned storage URL the Platform returned, with the headers it signed
 * and nothing else: no Platform credentials, https only, no redirects.
 */
export async function putToStorage(uploadUrl, uploadHeaders, bytes, { http = axios } = {}) {
  let url;
  try {
    url = new URL(uploadUrl);
  } catch {
    throw publicError(502, 'The Platform returned an invalid upload URL');
  }
  if (url.protocol !== 'https:') {
    throw publicError(502, 'The Platform returned a non-HTTPS upload URL; refusing to send the file');
  }
  let signed = {};
  try {
    signed = uploadHeaders ? JSON.parse(uploadHeaders) : {};
  } catch {
    signed = null;
  }
  if (!signed || typeof signed !== 'object' || Array.isArray(signed)) {
    throw publicError(502, 'The Platform returned invalid upload headers');
  }
  try {
    await http.put(url.toString(), bytes, {
      headers: Object.fromEntries(Object.entries(signed).map(([k, v]) => [k, String(v)])),
      maxRedirects: 0,
      maxBodyLength: Infinity,
      timeout: UPLOAD_TIMEOUT_MS,
      validateStatus: (s) => s >= 200 && s < 300,
    });
  } catch (err) {
    if (err?.code === 'ECONNABORTED' || err?.code === 'ETIMEDOUT') {
      throw publicError(504, 'Timed out sending the file to storage');
    }
    const status = err?.response?.status;
    throw publicError(502, `Storage refused the file${status ? ` (HTTP ${status})` : ''}`);
  }
}

/** Arguments the Platform would refuse, refused first with a message that says why. */
export function assertUploadArgs(a = {}) {
  if (!UPLOAD_TARGETS.includes(a.target)) {
    throw publicError(400, `target must be one of ${UPLOAD_TARGETS.join(', ')}`);
  }
  if (a.target === 'activity' && !String(a.reason || '').trim()) {
    throw publicError(400, 'An activity takes evidence only with a reason (the evidence text).');
  }
  if (a.retest_evidence && a.target !== 'issue') {
    throw publicError(400, 'retest_evidence is only for an issue.');
  }
}

/**
 * Upload files to an issue, a project or a requirement activity (see the top of this file).
 * gql: the GraphQLClient (execute, executeMultipart). deps.readFiles replaces the file reads.
 */
export async function uploadAttachment(gql, a = {}, deps = {}) {
  assertUploadArgs(a);
  const files = await (deps.readFiles || readUploadFiles)(a.file_paths, deps);
  const done = { target: a.target, target_id: a.target_id };

  if (a.target === 'activity') {
    const data = await gql.executeMultipart(ADD_ACTIVITY_ATTACHMENT_MUTATION, {
      input: { id: String(a.target_id), reason: String(a.reason).trim(), archives: files.map(() => null) },
    }, files.map((file, i) => ({ at: `variables.input.archives.${i}`, file })));
    const payload = data?.addActivityAttachment;
    if (payload?.errors?.length) {
      throw publicError(422, `The Platform did not take the evidence: ${payload.errors.join('; ')}`);
    }
    if (!payload?.activity) throw publicError(502, 'The Platform did not confirm the upload');
    return { ...done, uploaded: files.map((f) => ({ filename: f.filename, size: f.size })), activity: payload.activity };
  }

  // One request per file: createAttachment takes a single archive.
  const uploaded = [];
  for (const file of files) {
    const input = { companyId: String(a.company_id) };
    if (a.target === 'issue') input.issueId = a.target_id;
    else input.projectId = a.target_id;
    if (a.description) input.description = a.description;
    if (a.retest_evidence) input.retestEvidence = true;
    input.archive = null;
    try {
      const data = await gql.executeMultipart(CREATE_ATTACHMENT_MUTATION, { input }, [{ at: 'variables.input.archive', file }]);
      const attachment = data?.createAttachment?.attachment;
      if (!attachment) throw publicError(502, 'The Platform did not confirm the upload');
      uploaded.push({ attachment_id: attachment.id, filename: attachment.archiveFilename || file.filename, size: attachment.archiveSize ?? file.size });
    } catch (err) {
      // Say what already went through, so a retry does not upload it twice.
      if (uploaded.length) {
        err.publicData = { ...(err.publicData || {}), uploaded, not_uploaded: files.slice(uploaded.length).map((f) => f.filename) };
      }
      throw err;
    }
  }
  return { ...done, uploaded };
}

/**
 * Send files to storage as evidence for a status change of an issue; returns the blob ids
 * changeIssueStatus takes in evidenceBlobSignedIds. Every file is read before any is sent.
 */
export async function uploadIssueEvidence(gql, issueId, filePaths, deps = {}) {
  const files = await (deps.readFiles || readUploadFiles)(filePaths, deps);
  const put = deps.putToStorage || putToStorage;
  const blobs = [];
  for (const file of files) {
    const data = await gql.execute(GENERATE_UPLOAD_URL_MUTATION, {
      input: {
        entityType: 'ISSUE',
        entityId: String(issueId),
        filename: file.filename,
        // Always sent: without it the Platform stores the file as application/json.
        contentType: file.contentType,
        byteSize: file.size,
        checksum: md5Base64(file.bytes),
      },
    });
    const target = data?.generateEntityFileUploadUrl;
    if (!target?.uploadUrl || !target?.blobSignedId) throw publicError(502, 'The Platform did not return an upload URL');
    await put(target.uploadUrl, target.uploadHeaders, file.bytes, deps);
    blobs.push({ id: target.blobSignedId, filename: file.filename, size: file.size });
  }
  return blobs;
}
