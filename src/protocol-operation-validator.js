const HEX32 = /^[a-f0-9]{32}$/;
const HEX64 = /^[a-f0-9]{64}$/;
const TYPES = new Set(['PING', 'PONG', 'STORE_CHUNK', 'GET_CHUNK', 'CHUNK_DATA', 'MANIFEST', 'STORE_REQUEST', 'STORE_RECEIPT', 'STORE_REJECTED', 'HAVE_CHUNK', 'HAVE_CHUNK_RESULT', 'CONTENT_REVOCATION', 'PEER_ANNOUNCE', 'PEER_EXCHANGE_REQUEST', 'PEER_EXCHANGE_RESPONSE', 'NAT_PROBE_REQUEST', 'NAT_PROBE_RESPONSE', 'GOSSIP_EVENT']);

function int(value, min, max) { return Number.isSafeInteger(value) && value >= min && value <= max; }
function text(value, max = 256) { return typeof value === 'string' && value.length > 0 && value.length <= max; }
function canonicalBase64(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return false;
  return Buffer.from(value, 'base64').toString('base64') === value;
}
const exactKeys = (value, keys) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
function validRequest(r, now, limits) {
  return exactKeys(r, ['type', 'requestId', 'chunkId', 'targetNodeId', 'bytes', 'createdAt', 'expiresAt']) &&
    r.type === 'STORE_REQUEST' && HEX32.test(r.requestId ?? '') && HEX64.test(r.chunkId ?? '') &&
    HEX64.test(r.targetNodeId ?? '') && int(r.bytes, 33, 64 * 1024 * 1024) && int(r.createdAt, 0, now + limits.maxClockSkewMs) &&
    int(r.expiresAt, r.createdAt, r.createdAt + limits.maxTtlMs) && r.expiresAt >= now;
}


function validAnnouncement(a, now, limits) {
  // Shape only: signature, identity binding and address policy belong to
  // verifyPeerAnnouncement()/PeerBook on the receiving node.
  return exactKeys(a, ['schemaVersion', 'protocol', 'nodeId', 'publicKeyPem', 'host', 'port', 'issuedAt', 'expiresAt', 'nonce', 'signature']) &&
    a.schemaVersion === 1 && a.protocol === 'zion-peer-announcement-v1' &&
    HEX64.test(a.nodeId ?? '') && text(a.publicKeyPem, 512) && text(a.host, 64) &&
    int(a.port, 1, 65535) && int(a.issuedAt, 0, now + limits.maxClockSkewMs) &&
    int(a.expiresAt, a.issuedAt + 1, a.issuedAt + 3600000) && a.expiresAt >= now &&
    typeof a.nonce === 'string' && /^[a-f0-9]{32,128}$/.test(a.nonce) &&
    text(a.signature, 128) && canonicalBase64(a.signature);
}

/** Protocol-level shape checks. Domain handlers must still verify authorization, state and persistence. */
export function validateProtocolOperation(payload, { genesis, now = Date.now() } = {}) {
  if (!Number.isFinite(now)) return { ok: false, reason: 'invalid-clock' };
  if (!payload || typeof payload !== 'object' || Array.isArray(payload) || !TYPES.has(payload.type)) return { ok: false, reason: 'unsupported-operation' };
  // Fail closed on a malformed genesis instead of throwing into the
  // transport handler: limits are part of the trust boundary.
  if (!genesis || typeof genesis !== 'object' || !genesis.limits || typeof genesis.limits !== 'object' ||
      !genesis.replay || typeof genesis.replay !== 'object' ||
      !int(genesis.limits.maxMessageBytes, 256, 16 * 1024 * 1024) ||
      !int(genesis.limits.maxTtlMs, 1, 7 * 24 * 60 * 60 * 1000) ||
      !int(genesis.replay.maxClockSkewMs, 0, 24 * 60 * 60 * 1000)) return { ok: false, reason: 'invalid-genesis' };
  const limits = { ...genesis.limits, maxClockSkewMs: genesis.replay.maxClockSkewMs };
  const fail = reason => ({ ok: false, reason });
  switch (payload.type) {
    case 'PING': case 'PONG':
      return exactKeys(payload, ['type', 'nonce']) && text(payload.nonce, 128) ? { ok: true } : fail('invalid-ping-nonce');
    case 'GET_CHUNK':
      return exactKeys(payload, ['type', 'requestId', 'chunkId']) &&
        HEX64.test(payload.chunkId ?? '') && HEX32.test(payload.requestId ?? '') ? { ok: true } : fail('invalid-get-chunk');
    case 'STORE_CHUNK': case 'CHUNK_DATA': {
      if (!HEX32.test(payload.transferId ?? '') || !HEX64.test(payload.chunkId ?? '') ||
        !int(payload.totalBytes, 33, 64 * 1024 * 1024) || !int(payload.partCount, 1, 65536) ||
        !int(payload.partIndex, 0, payload.partCount - 1) || !text(payload.data, Math.ceil(limits.maxMessageBytes * 4 / 3)) || !canonicalBase64(payload.data)) return fail('invalid-chunk-segment');
      if (payload.type === 'CHUNK_DATA' &&
          (!exactKeys(payload, ['type', 'transferId', 'requestId', 'chunkId', 'totalBytes', 'partIndex', 'partCount', 'data']) ||
           !HEX32.test(payload.requestId ?? ''))) return fail('invalid-chunk-request-id');
      if (payload.type === 'STORE_CHUNK' &&
          !exactKeys(payload, payload.partIndex === 0
            ? ['type', 'transferId', 'chunkId', 'totalBytes', 'partIndex', 'partCount', 'data', 'request']
            : ['type', 'transferId', 'chunkId', 'totalBytes', 'partIndex', 'partCount', 'data'])) return fail('invalid-chunk-segment');
      if (payload.type === 'STORE_CHUNK' && payload.partIndex === 0 && !validRequest(payload.request, now, limits)) return fail('invalid-store-request');
      if (payload.type === 'STORE_CHUNK' && payload.request !== undefined && payload.partIndex !== 0) return fail('unexpected-store-request');
      return { ok: true };
    }
    case 'STORE_REQUEST':
      return validRequest(payload, now, limits) ? { ok: true } : fail('invalid-store-request');
    case 'STORE_RECEIPT':
      return exactKeys(payload, ['type', 'requestId', 'chunkId', 'storedBytes', 'storedAt']) &&
        HEX32.test(payload.requestId ?? '') && HEX64.test(payload.chunkId ?? '') &&
        int(payload.storedBytes, 33, 64 * 1024 * 1024) && int(payload.storedAt, 0, now + limits.maxClockSkewMs) ? { ok: true } : fail('invalid-store-receipt');
    case 'STORE_REJECTED':
      return (exactKeys(payload, ['type', 'chunkId', 'code', 'availableBytes']) ||
          (exactKeys(payload, ['type', 'requestId', 'chunkId', 'code', 'availableBytes']) && HEX32.test(payload.requestId ?? ''))) &&
        HEX64.test(payload.chunkId ?? '') &&
        ['CAPACITY_EXHAUSTED', 'FAIR_USE_LIMIT', 'CONTENT_REVOKED'].includes(payload.code) && int(payload.availableBytes, 0, Number.MAX_SAFE_INTEGER) ? { ok: true } : fail('invalid-store-rejected');
    case 'MANIFEST': {
      // Closed schema mirroring the signed-manifest v1 shape (B8): exact field
      // sets, bounded chunk list, no duplicate chunk ids, totalBytes must be
      // the chunk sum. This is shape validation only -- it does NOT verify
      // the signature or authorize the manifest. There is currently no
      // MANIFEST handler in src/; any future handler must run
      // verifySignedManifest() and its own authorization before trusting
      // chunk ids or the claimed owner.
      const m = payload.manifest;
      if (!exactKeys(payload, ['type', 'manifest']) ||
        !exactKeys(m, ['version', 'ownerNodeId', 'publicKeyPem', 'createdAt', 'fileId', 'totalBytes', 'chunks', 'signature']) ||
        m.version !== 1 || !HEX64.test(m.ownerNodeId ?? '') || !text(m.publicKeyPem, 512) ||
        !int(m.createdAt, 0, now + limits.maxClockSkewMs) || !HEX64.test(m.fileId ?? '') ||
        !int(m.totalBytes, 0, Number.MAX_SAFE_INTEGER) || !Array.isArray(m.chunks) || m.chunks.length > 4096 ||
        !text(m.signature, 128) || !canonicalBase64(m.signature)) return fail('invalid-manifest-envelope');
      const seen = new Set(); let total = 0;
      for (const chunk of m.chunks) {
        if (!exactKeys(chunk, ['id', 'bytes']) || !HEX64.test(chunk.id ?? '') ||
          !int(chunk.bytes, 0, 64 * 1024 * 1024) || seen.has(chunk.id)) return fail('invalid-manifest-chunk');
        seen.add(chunk.id); total += chunk.bytes;
        if (!Number.isSafeInteger(total)) return fail('invalid-manifest-size');
      }
      return total === m.totalBytes ? { ok: true } : fail('invalid-manifest-size');
    }
    case 'HAVE_CHUNK':
      return exactKeys(payload, ['type', 'requestId', 'chunkId']) &&
        HEX32.test(payload.requestId ?? '') && HEX64.test(payload.chunkId ?? '')
        ? { ok: true } : fail('invalid-have-chunk');
    case 'HAVE_CHUNK_RESULT':
      return exactKeys(payload, ['type', 'requestId', 'chunkId', 'present']) &&
        HEX32.test(payload.requestId ?? '') && HEX64.test(payload.chunkId ?? '') &&
        typeof payload.present === 'boolean' ? { ok: true } : fail('invalid-have-chunk-result');
    case 'CONTENT_REVOCATION': {
      // Shape only: signature, trusted-revoker and replay checks belong to
      // ContentRevocationRegistry.apply() on the receiving node.
      const r = payload.revocation;
      return exactKeys(payload, ['type', 'revocation']) &&
        exactKeys(r, ['schemaVersion', 'protocol', 'cid', 'contentSha256', 'scope',
          'reasonCode', 'issuedAt', 'expiresAt', 'nonce', 'revokerPublicKeyPem', 'signature']) &&
        r.schemaVersion === 1 && r.protocol === 'zion-content-revocation-v1' &&
        r.scope === 'local-node' &&
        (r.cid === null || HEX64.test(r.cid ?? '')) &&
        (r.contentSha256 === null || HEX64.test(r.contentSha256 ?? '')) &&
        (r.cid !== null || r.contentSha256 !== null) &&
        typeof r.reasonCode === 'string' && /^[a-z0-9-]{1,64}$/.test(r.reasonCode) &&
        int(r.issuedAt, 0, now + limits.maxClockSkewMs) &&
        int(r.expiresAt, r.issuedAt + 1, Number.MAX_SAFE_INTEGER) && r.expiresAt >= now &&
        typeof r.nonce === 'string' && /^[a-f0-9]{32,128}$/.test(r.nonce) &&
        text(r.revokerPublicKeyPem, 512) && text(r.signature, 128) &&
        canonicalBase64(r.signature) ? { ok: true } : fail('invalid-content-revocation');
    }
    case 'PEER_ANNOUNCE':
      return exactKeys(payload, ['type', 'announcement']) &&
        validAnnouncement(payload.announcement, now, limits)
        ? { ok: true } : fail('invalid-peer-announce');
    case 'PEER_EXCHANGE_REQUEST':
      return exactKeys(payload, ['type', 'requestId', 'want']) &&
        HEX32.test(payload.requestId ?? '') && int(payload.want, 1, 32)
        ? { ok: true } : fail('invalid-peer-exchange-request');
    case 'PEER_EXCHANGE_RESPONSE':
      return exactKeys(payload, ['type', 'requestId', 'announcements']) &&
        HEX32.test(payload.requestId ?? '') && Array.isArray(payload.announcements) &&
        payload.announcements.length <= 32 &&
        payload.announcements.every(a => validAnnouncement(a, now, limits))
        ? { ok: true } : fail('invalid-peer-exchange-response');
    case 'NAT_PROBE_REQUEST':
      return exactKeys(payload, ['type', 'requestId', 'listenPort', 'wantDialback']) &&
        HEX32.test(payload.requestId ?? '') &&
        (payload.listenPort === null || int(payload.listenPort, 1, 65535)) &&
        typeof payload.wantDialback === 'boolean' &&
        (!payload.wantDialback || payload.listenPort !== null)
        ? { ok: true } : fail('invalid-nat-probe-request');
    case 'NAT_PROBE_RESPONSE':
      return exactKeys(payload, ['type', 'requestId', 'observedHost', 'observedPort', 'dialback', 'reason']) &&
        HEX32.test(payload.requestId ?? '') && text(payload.observedHost, 64) &&
        int(payload.observedPort, 1, 65535) &&
        ['not-requested', 'verified', 'failed', 'refused-private-observed',
          'refused-privileged-port', 'rate-limited', 'disabled']
          .includes(payload.dialback) &&
        (payload.reason === null ||
          (typeof payload.reason === 'string' && /^[a-z0-9-]{1,64}$/.test(payload.reason)))
        ? { ok: true } : fail('invalid-nat-probe-response');
    case 'GOSSIP_EVENT': {
      // Shape only: origin signature, event-id derivation, dedup and
      // transition ordering belong to GossipRelay.accept() on the receiver.
      const e = payload.event;
      const keys = e && typeof e === 'object' && !Array.isArray(e)
        ? Reflect.ownKeys(e) : [];
      const required = ['originId', 'type', 'createdAt', 'ttlMs', 'eventId',
        'hopsRemaining', 'originPublicKeyPem', 'originSignature'];
      const allowed = new Set([...required, 'chunkId', 'peerId']);
      return exactKeys(payload, ['type', 'event']) &&
        keys.every(k => allowed.has(k)) &&
        required.every(k => Object.hasOwn(e, k)) &&
        HEX64.test(e.originId ?? '') && HEX64.test(e.eventId ?? '') &&
        ['peer-seen', 'peer-expired', 'chunk-available', 'chunk-unavailable']
          .includes(e.type) &&
        int(e.createdAt, 1, now + limits.maxClockSkewMs) &&
        int(e.ttlMs, 1, 600000) && int(e.hopsRemaining, 0, 16) &&
        (e.chunkId === undefined || HEX64.test(e.chunkId)) &&
        (e.peerId === undefined || HEX64.test(e.peerId)) &&
        text(e.originPublicKeyPem, 512) && text(e.originSignature, 128) &&
        canonicalBase64(e.originSignature)
        ? { ok: true } : fail('invalid-gossip-event');
    }
    default: return fail('unsupported-operation');
  }
}
