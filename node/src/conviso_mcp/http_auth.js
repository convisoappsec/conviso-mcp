import { isValidSessionCookie } from './graphql_client.js';
import { isLoopbackHostname } from './settings.js';

export const API_KEY_HEADER = 'x-api-key';
export const SESSION_HEADER = 'x-conviso-session';

export function sessionAuthAllowed(env = process.env) {
  return ['1', 'true', 'yes'].includes(String(env.CONVISO_MCP_ALLOW_SESSION_AUTH || '').trim().toLowerCase());
}

/**
 * Whose identity an HTTP request carries to the Platform.
 *
 *   X-Api-Key           a Conviso Platform API key, like CONVISO_API_KEY on stdio.
 *   X-Conviso-Session   the value of a signed-in user's Platform session cookie. Only the
 *                       Conviso chat sends it, from a sidecar that listens on localhost, and
 *                       only a server started with CONVISO_MCP_ALLOW_SESSION_AUTH=true takes
 *                       it: a session is a whole browser login, not a scoped key, so no
 *                       deployment should accept one without saying so.
 *
 * A header that is present but empty is refused, not read as absent: the client meant to
 * send someone's identity, and running the call as anyone else would be wrong.
 *
 * A request with neither header falls back to CONVISO_API_KEY from the environment, which
 * is how HTTP mode has always worked for a single-tenant deployment. A server that accepts
 * sessions has no such fallback: it serves many users, and a request that names none of
 * them must not run as the server's own key.
 *
 * Returns { credentials } or { error: { status, message } }.
 */
export function credentialsFromRequest(headers = {}, env = process.env) {
  const apiKey = headerValue(headers[API_KEY_HEADER]);
  const session = headerValue(headers[SESSION_HEADER]);

  if (apiKey !== undefined && session !== undefined) {
    return { error: { status: 400, message: 'Send X-Api-Key or X-Conviso-Session, not both.' } };
  }

  if (session !== undefined) {
    // 403, not 401: the request is fine, this server is not configured to take it. A 401
    // would send MCP SDK clients off to look for OAuth.
    if (!sessionAuthAllowed(env)) {
      return { error: { status: 403, message: 'Session authentication is not enabled on this server.' } };
    }
    if (session === '') {
      return { error: { status: 400, message: 'X-Conviso-Session is empty.' } };
    }
    if (!isValidSessionCookie(session)) {
      return { error: { status: 400, message: 'X-Conviso-Session is not a valid session cookie value.' } };
    }
    return { credentials: { sessionCookie: session } };
  }

  if (apiKey !== undefined) {
    if (apiKey === '') {
      return { error: { status: 400, message: 'X-Api-Key is empty.' } };
    }
    return { credentials: { apiKey, source: 'header' } };
  }

  if (sessionAuthAllowed(env)) return { credentials: {} };

  return { credentials: { apiKey: env.CONVISO_API_KEY || '', source: 'env' } };
}

/**
 * DNS rebinding and cross-site requests (the MCP spec asks servers to check both).
 *
 * A browser request carries an Origin: none of this server's clients is a page on
 * another site, so an Origin that is not this machine is refused on any bind. When the
 * server listens on loopback only, the Host must name this machine too: a page whose
 * domain was rebound to 127.0.0.1 still sends its own name as the Host.
 *
 * Returns null, or { status, message } to refuse the request with.
 */
export function hostOrOriginError(headers = {}, { loopbackBind = false } = {}) {
  const origin = headerValue(headers.origin);
  if (origin !== undefined && !isLoopbackHostname(hostnameOf(origin))) {
    return { status: 403, message: 'Requests from another origin are not accepted.' };
  }
  if (loopbackBind && !isLoopbackHostname(hostnameOf(`http://${headerValue(headers.host) ?? ''}`))) {
    return { status: 403, message: 'This server only answers requests addressed to localhost.' };
  }
  return null;
}

function hostnameOf(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return '';
  }
}

// undefined when the header is absent; the trimmed value, possibly '', when it is present.
function headerValue(value) {
  if (Array.isArray(value)) value = value.join(', ');
  return typeof value === 'string' ? value.trim() : undefined;
}
