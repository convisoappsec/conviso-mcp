import dotenv from 'dotenv';

// A .env is read from the directory the server starts in, and a client that launches it
// through npx (Cursor, Claude Code) starts it in whatever project is open. So a .env may
// only supply the API key and the attachment size limit. The settings that decide where
// the key is sent (CONVISO_BASE_URL), who can reach the server (PORT, CONVISO_MCP_HOST) and
// whether it accepts browser sessions (CONVISO_MCP_ALLOW_SESSION_AUTH) come from the real
// environment only: a cloned repository's .env must not choose them.
export const DOTENV_KEYS = ['CONVISO_API_KEY', 'CONVISO_MCP_ATTACHMENT_MAX_MB'];

/**
 * Copy the allowed keys from .env into env, without overriding what env already has.
 * Returns the names of the server settings the file tried to set and that were ignored.
 */
export function loadDotenv(env = process.env, { path } = {}) {
  const parsed = {};
  dotenv.config({ processEnv: parsed, quiet: true, ...(path ? { path } : {}) });
  for (const key of DOTENV_KEYS) {
    if (env[key] === undefined && parsed[key] !== undefined) env[key] = parsed[key];
  }
  return Object.keys(parsed).filter((key) =>
    !DOTENV_KEYS.includes(key) && (key === 'PORT' || key.startsWith('CONVISO_')));
}

export const DEFAULT_BASE_URL = 'https://app.convisoappsec.com';

// Plain http only reaches a platform on the developer's own machine: from the host itself,
// or from a container through Docker's name for the host.
const LOCAL_PLATFORM_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', 'host.docker.internal']);

/**
 * CONVISO_BASE_URL, checked: every request carries the API key or the session cookie, so
 * anything but https to a remote host is refused. Returns it without a trailing slash.
 */
export function platformBaseUrl(value) {
  const raw = String(value ?? '').trim() || DEFAULT_BASE_URL;
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`CONVISO_BASE_URL is not a valid URL: ${raw}`);
  }
  const local = LOCAL_PLATFORM_HOSTS.has(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    throw new Error(`CONVISO_BASE_URL must use https (plain http only for localhost or host.docker.internal): ${raw}`);
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error('CONVISO_BASE_URL must not carry credentials, a query or a fragment');
  }
  return `${url.origin}${url.pathname}`.replace(/\/+$/, '');
}

const LOOPBACK_HOSTNAMES = new Set(['localhost', '127.0.0.1', '[::1]']);

/** Whether a bind address (CONVISO_MCP_HOST) only accepts connections from this machine. */
export function isLoopbackBind(host) {
  if (!host) return false;
  const h = host.trim().toLowerCase();
  return h === 'localhost' || h === '::1' || h === '[::1]' || /^127(\.\d{1,3}){3}$/.test(h);
}

/** Whether a Host or Origin hostname, as new URL() gives it, names this machine. */
export function isLoopbackHostname(hostname) {
  return LOOPBACK_HOSTNAMES.has(String(hostname || '').toLowerCase());
}
