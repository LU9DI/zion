import { isIP } from 'node:net';

/**
 * Only validated IP literals count as loopback. Hostnames such as
 * "localhost" depend on resolver/hosts-file configuration and can be
 * redirected off-loopback, which would silently expose plaintext HTTP
 * APIs and bearer tokens. Mirrors the peer transport's rule.
 * Accepts 127.0.0.0/8, ::1, and IPv4-mapped ::ffff:127.x.y.z, with
 * optional brackets as produced by URL.hostname for IPv6 literals.
 */
export function isLoopbackHostLiteral(host) {
  if (typeof host !== 'string') return false;
  let normalized = host.trim().toLowerCase();
  if (normalized.startsWith('[') && normalized.endsWith(']')) normalized = normalized.slice(1, -1);
  if (normalized === '::1') return true;
  if (normalized.startsWith('::ffff:')) return isLoopbackHostLiteral(normalized.slice('::ffff:'.length));
  return isIP(normalized) === 4 && normalized.split('.')[0] === '127';
}
