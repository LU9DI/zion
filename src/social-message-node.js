import { isLoopbackHostLiteral } from './loopback-host.js';
import { createServer } from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import { SocialMessageInbox } from './social-message-inbox.js';
import { verifySocialEnvelopeSignature, verifySocialMessageAcknowledgement } from './social-message-protocol.js';
import { SocialSessionAuthority } from './social-session-authority.js';

const MAX_BODY_BYTES = 128 * 1024;

function sameSecret(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

function send(res, status, body) {
  const bytes = Buffer.from(JSON.stringify(body));
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': bytes.length,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
  });
  res.end(bytes);
}

async function readJson(req) {
  const contentType = String(req.headers['content-type'] ?? '').split(';', 1)[0].trim().toLowerCase();
  if (contentType !== 'application/json') {
    throw Object.assign(new Error('content_type_must_be_application_json'), { statusCode: 415 });
  }
  const declaredLength = req.headers['content-length'];
  if (declaredLength !== undefined && (!/^\d+$/u.test(declaredLength) || Number(declaredLength) > MAX_BODY_BYTES)) {
    throw Object.assign(new Error('request body too large'), { statusCode: 413 });
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) throw Object.assign(new Error('request body too large'), { statusCode: 413 });
    chunks.push(chunk);
  }
  try {
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('body must be an object');
    return body;
  } catch { throw Object.assign(new Error('invalid JSON body'), { statusCode: 400 }); }
}

function queryParams(url, allowed) {
  const keys = [...url.searchParams.keys()];
  if (keys.some(key => !allowed.includes(key)) || new Set(keys).size !== keys.length) return null;
  return url.searchParams;
}
function boundedIntegerParam(params, name, fallback, min, max) {
  const raw = params.get(name);
  if (raw === null) return fallback;
  if (!/^(0|[1-9]\d*)$/u.test(raw)) return null;
  const value = Number(raw);
  return Number.isSafeInteger(value) && value >= min && value <= max ? value : null;
}

/**
 * Minimal authenticated HTTP adapter around the durable inbox. Defaults to loopback.
 * The bearer secret is a deployment gate, not a replacement for per-peer authorization,
 * TLS, identity trust management, or a production P2P transport.
 */
export class SocialMessageNode {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !['inbox','filePath','bearerToken','host','port','allowRemoteBinding','authorizeSender','authorizeRecipient','verifyEnvelope','verifyAcknowledgement','identityDirectory','authorizeInboxAccess','sessionAuthority','maxRequestsPerMinute','dualSignaturePolicy','revokedIdentityIds'].includes(k))) throw new TypeError('Unknown social message node option');
    const { inbox, filePath, bearerToken, host = '127.0.0.1', port = 0, allowRemoteBinding = false,
    authorizeSender = async () => false, authorizeRecipient = async () => false,
    verifyEnvelope = verifySocialEnvelopeSignature, verifyAcknowledgement, identityDirectory = null, authorizeInboxAccess = async () => false, sessionAuthority = null, maxRequestsPerMinute = 120, dualSignaturePolicy = 'off', revokedIdentityIds = null } = options;
    if (!inbox && !filePath) throw new TypeError('inbox or filePath is required');
    if (typeof bearerToken !== 'string' || Buffer.byteLength(bearerToken) < 32 || Buffer.byteLength(bearerToken) > 4096) throw new TypeError('bearerToken must contain 32-4096 bytes');
    if (typeof authorizeSender !== 'function' || typeof authorizeRecipient !== 'function' || typeof verifyEnvelope !== 'function' || typeof authorizeInboxAccess !== 'function' || (verifyAcknowledgement !== undefined && typeof verifyAcknowledgement !== 'function')) throw new TypeError('authorization and verification callbacks are required');
    if (identityDirectory !== null && (typeof identityDirectory.getById !== 'function' || typeof identityDirectory.getByUsername !== 'function')) throw new TypeError('identityDirectory must expose getById and getByUsername');
    if (sessionAuthority !== null && (!(sessionAuthority instanceof SocialSessionAuthority) || !identityDirectory)) throw new TypeError('sessionAuthority requires a SocialSessionAuthority and identityDirectory');
    // Directory dual policy (opt-in): the sender/recipient directory
    // record decides dual vs plain per identity, so a v2-registered
    // identity cannot downgrade to Ed25519-only at this node. Custom
    // verification callbacks could ignore the policy, so they are
    // refused in this mode instead of becoming a silent bypass.
    if (!['off', 'directory'].includes(dualSignaturePolicy)) throw new TypeError("dualSignaturePolicy must be 'off' or 'directory'");
    if (dualSignaturePolicy === 'directory') {
      if (!identityDirectory) throw new TypeError('dualSignaturePolicy directory requires identityDirectory');
      if (options.verifyEnvelope !== undefined || options.verifyAcknowledgement !== undefined) {
        throw new TypeError('dualSignaturePolicy directory forbids custom verifyEnvelope/verifyAcknowledgement callbacks');
      }
      if (inbox?.dualEnvelopePolicy === 'forbid') throw new TypeError('dualSignaturePolicy directory conflicts with a forbid dualEnvelopePolicy inbox');
    }
    this.dualSignaturePolicy = dualSignaturePolicy;
    // Optional identity tombstones (array snapshot or live Set,
    // docs/social-node-revocation-recheck.md): win over authorizers,
    // session and directory admission on send/list/ack.
    if (revokedIdentityIds !== null) {
      const ids = revokedIdentityIds instanceof Set ? [...revokedIdentityIds] : revokedIdentityIds;
      if (!Array.isArray(ids) || ids.length > 4096 ||
          ids.some(id => typeof id !== 'string' || id.length > 256)) {
        throw new TypeError('revokedIdentityIds must be an array/Set of at most 4096 bounded strings');
      }
    }
    this.revokedIdentityIds = revokedIdentityIds instanceof Set ? revokedIdentityIds
      : revokedIdentityIds === null ? null : new Set(revokedIdentityIds);
    // Plain HTTP: bearer/session tokens are only safe on loopback or behind a
    // trusted TLS ingress the operator explicitly opts into, mirroring the
    // inactivity HTTP APIs. Silently accepting 0.0.0.0 exposed tokens in clear.
    if (typeof host !== 'string' || !host.trim() || (!allowRemoteBinding && !isLoopbackHostLiteral(host))) {
      throw new TypeError('Remote binding requires allowRemoteBinding=true and a trusted TLS ingress');
    }
    if (!Number.isSafeInteger(port) || port < 0 || port > 65535) throw new RangeError('invalid port');
    if (!Number.isSafeInteger(maxRequestsPerMinute) || maxRequestsPerMinute < 1 || maxRequestsPerMinute > 10000) throw new RangeError('invalid rate limit');
    this.inbox = inbox ?? new SocialMessageInbox({ filePath });
    this.bearerToken = bearerToken;
    this.host = host;
    this.port = port;
    this.authorizeSender = authorizeSender;
    this.authorizeRecipient = authorizeRecipient;
    this.verifyEnvelope = verifyEnvelope;
    this.identityDirectory = identityDirectory;
    this.sessionAuthority = sessionAuthority;
    this.authorizeInboxAccess = authorizeInboxAccess;
    this.verifyAcknowledgement = verifyAcknowledgement ?? (identityDirectory
      ? async ack => {
          const profile = await identityDirectory.getById(ack?.recipientId);
          if (!profile) return false;
          if (dualSignaturePolicy !== 'directory') {
            return verifySocialMessageAcknowledgement(ack, { trustedRecipientSigningPublicKeyPem: profile.signingPublicKeyPem });
          }
          // Directory mode: v2 recipient must ack dual under the pinned
          // ML-DSA key; v1 recipient must ack non-dual.
          return profile.version === 2
            ? ack?.recipientMlDsaPublicKeyPem === profile.mlDsaPublicKeyPem &&
              ack?.recipientMlDsaKeyId === profile.mlDsaKeyId &&
              verifySocialMessageAcknowledgement(ack, {
                trustedRecipientSigningPublicKeyPem: profile.signingPublicKeyPem,
                requireDualSignature: true,
                trustedRecipientMlDsaKeyId: profile.mlDsaKeyId })
            : verifySocialMessageAcknowledgement(ack, {
                trustedRecipientSigningPublicKeyPem: profile.signingPublicKeyPem,
                allowDualSignature: false });
        }
      : async () => false);
    this.maxRequestsPerMinute = maxRequestsPerMinute;
    this.requests = new Map();
    this.server = createServer((req, res) => { void this.#handle(req, res); });
    // Bound slow-header/slow-body clients like the other HTTP APIs; Node's
    // defaults (60s/300s) let a trickling client hold sockets far longer.
    this.server.headersTimeout = 10_000;
    this.server.requestTimeout = 15_000;
    this.server.maxHeadersCount = 50;
  }

  #revoked(id) { return this.revokedIdentityIds?.has(id) === true; }

  #rateLimited(req) {
    const ip = req.socket.remoteAddress ?? 'unknown';
    const now = Date.now();
    const recent = (this.requests.get(ip) ?? []).filter(t => now - t < 60_000);
    if (recent.length >= this.maxRequestsPerMinute) return true;
    recent.push(now); this.requests.set(ip, recent);
    if (this.requests.size > 2048) this.requests.delete(this.requests.keys().next().value);
    return false;
  }

  async listen() {
    await this.inbox.init();
    await new Promise((resolve, reject) => {
      const onError = error => { this.server.off('listening', onListening); reject(error); };
      const onListening = () => { this.server.off('error', onError); resolve(); };
      this.server.once('error', onError);
      this.server.once('listening', onListening);
      this.server.listen(this.port, this.host);
    });
    const address = this.server.address();
    return Object.freeze({ host: this.host, port: address.port });
  }

  async close() {
    if (!this.server.listening) return;
    await new Promise((resolve, reject) => this.server.close(error => error ? reject(error) : resolve()));
  }

  async #handle(req, res) {
    try {
      if (req.method === 'GET' && req.url === '/api/v1/health') return send(res, 200, { ok: true, service: 'zion-social-messages', protocol: 1 });
      if (req.method === 'GET' && this.identityDirectory) {
        const profileUrl = new URL(req.url, 'http://zion.local');
        if ((profileUrl.pathname === '/api/v1/profiles' || /^\/api\/v1\/profiles\//.test(profileUrl.pathname)) && this.#rateLimited(req)) {
          return send(res, 429, { error: 'rate_limit_exceeded' });
        }
        if (profileUrl.pathname === '/api/v1/profiles') {
          const params = queryParams(profileUrl, ['username', 'limit', 'after']);
          if (!params) return send(res, 400, { error: 'invalid_query' });
          const username = params.get('username');
          if (username !== null) {
            if (params.has('limit') || params.has('after') || username.length < 1 || username.length > 64) {
              return send(res, 400, { error: 'invalid_query' });
            }
            const profile = await this.identityDirectory.getByUsername(username);
            return profile ? send(res, 200, { profile }) : send(res, 404, { error: 'profile_not_found' });
          }
          const limit = boundedIntegerParam(params, 'limit', 50, 1, 100);
          const after = params.get('after') ?? '';
          if (limit === null || after.length > 128) return send(res, 400, { error: 'invalid_query' });
          return send(res, 200, { profiles: await this.identityDirectory.list({ limit, after }) });
        }
        const profileMatch = profileUrl.pathname.match(/^\/api\/v1\/profiles\/(zion:[a-f0-9]{64})$/);
        if (profileMatch && profileUrl.search) return send(res, 400, { error: 'invalid_query' });
        if (profileMatch) {
          const profile = await this.identityDirectory.getById(profileMatch[1]);
          return profile ? send(res, 200, { profile }) : send(res, 404, { error: 'profile_not_found' });
        }
      }
      const url = new URL(req.url, 'http://zion.local');
      const isAuthRoute = req.method === 'POST' && (url.pathname === '/api/v1/auth/challenge' || url.pathname === '/api/v1/auth/session');
      if ((isAuthRoute || (req.method === 'POST' && ['/api/v1/messages', '/api/v1/inbox/ack'].includes(url.pathname))) && url.search) {
        return send(res, 400, { error: 'invalid_query' });
      }
      if (this.sessionAuthority && isAuthRoute && this.#rateLimited(req)) {
        return send(res, 429, { error: 'rate_limit_exceeded' });
      }
      if (this.sessionAuthority && req.method === 'POST' && url.pathname === '/api/v1/auth/challenge') {
        const body = await readJson(req);
        try { return send(res, 200, { challenge: await this.sessionAuthority.issueChallenge(body?.identityId) }); }
        catch (error) {
          if (error.code === 'IDENTITY_NOT_FOUND') return send(res, 404, { error: 'identity_not_found' });
          if (error.code === 'CAPACITY') return send(res, 429, { error: 'authentication_capacity_reached' });
          throw error;
        }
      }
      if (this.sessionAuthority && req.method === 'POST' && url.pathname === '/api/v1/auth/session') {
        const body = await readJson(req);
        try { return send(res, 200, await this.sessionAuthority.createSession(body)); }
        catch (error) {
          if (error.code === 'INVALID_PROOF') return send(res, 401, { error: 'invalid_or_expired_challenge' });
          if (error.code === 'CAPACITY') return send(res, 429, { error: 'authentication_capacity_reached' });
          throw error;
        }
      }
      const auth = req.headers.authorization ?? '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
      const session = this.sessionAuthority ? this.sessionAuthority.authenticateToken(token) : null;
      if (this.sessionAuthority ? !session : !sameSecret(token, this.bearerToken)) return send(res, 401, { error: 'unauthorized' });
      if (this.#rateLimited(req)) return send(res, 429, { error: 'rate_limit_exceeded' });

      if (req.method === 'POST' && url.pathname === '/api/v1/messages') {
        const envelope = await readJson(req);
        if (this.#revoked(envelope?.senderId)) return send(res, 403, { error: 'sender_forbidden' });
        if (this.#revoked(envelope?.recipientId)) return send(res, 403, { error: 'recipient_forbidden' });
        const senderProfile = this.identityDirectory ? await this.identityDirectory.getById(envelope?.senderId) : null;
        const checkSender = async profile => this.sessionAuthority
          ? Boolean(session.identityId === envelope?.senderId && profile && profile.signingPublicKeyPem === envelope?.senderSigningPublicKeyPem)
          : this.identityDirectory
            ? Boolean(profile && profile.signingPublicKeyPem === envelope?.senderSigningPublicKeyPem)
            : Boolean(await this.authorizeSender({ senderId: envelope?.senderId, token, envelope }));
        const checkRecipient = async () => this.identityDirectory
          ? Boolean(await this.identityDirectory.getById(envelope?.recipientId))
          : Boolean(await this.authorizeRecipient({ recipientId: envelope?.recipientId, token, envelope }));
        if (!await checkSender(senderProfile)) return send(res, 403, { error: 'sender_forbidden' });
        if (!await checkRecipient()) return send(res, 403, { error: 'recipient_forbidden' });
        const envelopeVerified = this.dualSignaturePolicy === 'directory'
          ? Boolean(senderProfile && (senderProfile.version === 2
            ? envelope?.senderMlDsaPublicKeyPem === senderProfile.mlDsaPublicKeyPem &&
              envelope?.senderMlDsaKeyId === senderProfile.mlDsaKeyId &&
              verifySocialEnvelopeSignature(envelope, {
                trustedSenderSigningPublicKeyPem: senderProfile.signingPublicKeyPem,
                requireDualSignature: true,
                trustedSenderMlDsaKeyId: senderProfile.mlDsaKeyId })
            : verifySocialEnvelopeSignature(envelope, {
                trustedSenderSigningPublicKeyPem: senderProfile.signingPublicKeyPem,
                allowDualSignature: false })))
          : await this.verifyEnvelope(envelope);
        if (!envelopeVerified) return send(res, 400, { error: 'invalid_signature' });
        // Revocation re-check: withdrawal/tombstone/directory deletion
        // landing during the awaits above must not deliver. Fail closed.
        try {
          if (this.#revoked(envelope?.senderId)) return send(res, 403, { error: 'sender_forbidden' });
          if (this.#revoked(envelope?.recipientId)) return send(res, 403, { error: 'recipient_forbidden' });
          const freshProfile = this.identityDirectory ? await this.identityDirectory.getById(envelope?.senderId) : null;
          if (!await checkSender(freshProfile)) return send(res, 403, { error: 'sender_forbidden' });
          if (!await checkRecipient()) return send(res, 403, { error: 'recipient_forbidden' });
        } catch { return send(res, 403, { error: 'sender_forbidden' }); }
        const result = await this.inbox.enqueue(envelope);
        return send(res, result.duplicate ? 200 : 202, result);
      }
      if (req.method === 'GET' && url.pathname === '/api/v1/inbox') {
        const params = queryParams(url, ['recipient', 'limit', 'after']);
        if (!params) return send(res, 400, { error: 'invalid_query' });
        const recipientId = params.get('recipient');
        if (!recipientId || recipientId.length > 256) return send(res, 400, { error: 'invalid_query' });
        const limit = boundedIntegerParam(params, 'limit', 100, 1, 500);
        const after = boundedIntegerParam(params, 'after', 0, 0, Number.MAX_SAFE_INTEGER);
        if (limit === null || after === null) return send(res, 400, { error: 'invalid_query' });
        if (this.#revoked(recipientId)) return send(res, 403, { error: 'recipient_forbidden' });
        const checkInboxAccess = async () => Boolean(recipientId && (this.sessionAuthority
          ? session.identityId === recipientId
          : this.identityDirectory
            ? Boolean(await this.identityDirectory.getById(recipientId)) && await this.authorizeInboxAccess({ recipientId, token, request: req })
            : await this.authorizeRecipient({ recipientId, token })));
        if (!await checkInboxAccess()) return send(res, 403, { error: 'recipient_forbidden' });
        try {
          if (this.#revoked(recipientId) || !await checkInboxAccess()) return send(res, 403, { error: 'recipient_forbidden' });
        } catch { return send(res, 403, { error: 'recipient_forbidden' }); }
        return send(res, 200, { messages: await this.inbox.list(recipientId, { limit, after }) });
      }
      if (req.method === 'POST' && url.pathname === '/api/v1/inbox/ack') {
        const body = await readJson(req);
        if (this.#revoked(body?.recipientId)) return send(res, 403, { error: 'recipient_forbidden' });
        const checkAckAccess = async () => Boolean(body?.recipientId && (this.sessionAuthority
          ? session.identityId === body.recipientId && Boolean(await this.identityDirectory.getById(body.recipientId))
          : this.identityDirectory
            ? Boolean(await this.identityDirectory.getById(body.recipientId))
            : await this.authorizeRecipient({ recipientId: body.recipientId, token })));
        if (!await checkAckAccess()) return send(res, 403, { error: 'recipient_forbidden' });
        if (!await this.verifyAcknowledgement(body)) return send(res, 400, { error: 'invalid_recipient_acknowledgement' });
        try {
          if (this.#revoked(body?.recipientId) || !await checkAckAccess()) return send(res, 403, { error: 'recipient_forbidden' });
        } catch { return send(res, 403, { error: 'recipient_forbidden' }); }
        return send(res, 200, await this.inbox.acknowledge(body.recipientId, body.queueIds));
      }
      if (!['GET', 'POST', 'HEAD'].includes(req.method)) return send(res, 405, { error: 'method_not_allowed' });
      return send(res, 404, { error: 'not_found' });
    } catch (error) {
      if (res.headersSent) { res.destroy(); return; }
      const status = error.statusCode ?? (error instanceof RangeError ? 413 : error instanceof TypeError ? 400 : 500);
      send(res, status, { error: status === 500 ? 'internal_error' : error.message });
    }
  }
}
