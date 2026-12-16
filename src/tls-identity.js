// mTLS identity binding + certificate lifecycle (docs/PEER_DISCOVERY.md
// companion; transport gate in peer-transport.js).
//
// Gap closed here: mutual TLS previously proved only "some certificate
// signed by the configured CA". The Ed25519 message signature proved the
// nodeId, but the TLS principal and the node identity were unrelated, so
// revoking/rotating a certificate said nothing about the nodeId it could
// speak for, and an expired own certificate was only discovered when
// peers started rejecting handshakes.
//
// Binding convention: the certificate carries the nodeId it may speak
// for, either as URI SAN `zion:node:<nodeId>` (preferred) or as CN equal
// to the nodeId. A CA issuing such a certificate is asserting that
// binding; this module only reads and enforces it, it does not issue
// certificates and does not replace CA trust or message signatures.
import { X509Certificate, createPrivateKey } from 'node:crypto';

const NODE_ID = /^[a-f0-9]{64}$/;
const URI_SAN = /(?:^|,\s*)URI:zion:node:([a-f0-9]{64})(?=$|,)/;
const CN = /(?:^|\n)CN=([a-f0-9]{64})(?=$|\n)/;
export const DEFAULT_ROTATE_WITHIN_MS = 7 * 24 * 3_600_000;

/** NodeId a certificate is bound to, or null when it carries no binding. */
export function certificateNodeId(cert) {
  if (!(cert instanceof X509Certificate)) return null;
  const uri = typeof cert.subjectAltName === 'string'
    ? cert.subjectAltName.match(URI_SAN)?.[1] : undefined;
  const cn = typeof cert.subject === 'string'
    ? cert.subject.match(CN)?.[1] : undefined;
  // Conflicting bindings are ambiguous: fail closed, trust neither.
  if (uri && cn && uri !== cn) return null;
  return uri ?? cn ?? null;
}

/**
 * Inspect one certificate (PEM/DER Buffer|string or X509Certificate).
 * Returns a frozen lifecycle report; never throws on bad material.
 * status: 'valid' | 'rotate-soon' | 'expired' | 'not-yet-valid' | 'unparseable'
 */
export function inspectCertificate(material, { now = Date.now(),
  rotateWithinMs = DEFAULT_ROTATE_WITHIN_MS } = {}) {
  const bad = reason => Object.freeze({ ok: false, status: 'unparseable',
    reason, nodeId: null, fingerprint256: null, validFrom: null,
    validTo: null, msUntilExpiry: null });
  if (!Number.isSafeInteger(now) || !Number.isSafeInteger(rotateWithinMs) ||
      rotateWithinMs < 0) return bad('invalid-options');
  let cert;
  try {
    cert = material instanceof X509Certificate
      ? material : new X509Certificate(material);
  } catch { return bad('unparseable-certificate'); }
  const validFrom = Date.parse(cert.validFrom);
  const validTo = Date.parse(cert.validTo);
  if (!Number.isSafeInteger(validFrom) || !Number.isSafeInteger(validTo)) {
    return bad('unparseable-validity');
  }
  const status = now < validFrom ? 'not-yet-valid'
    : now >= validTo ? 'expired'
    : validTo - now <= rotateWithinMs ? 'rotate-soon' : 'valid';
  return Object.freeze({
    ok: status === 'valid' || status === 'rotate-soon',
    status,
    nodeId: certificateNodeId(cert),
    fingerprint256: cert.fingerprint256 ?? null,
    validFrom, validTo, msUntilExpiry: validTo - now,
  });
}

/**
 * Full lifecycle assessment of local mTLS material before it is used:
 * certificate parses, is inside its validity window, the private key
 * matches it, and (when expectedNodeId is given) it is bound to that
 * nodeId. `action`: 'use' | 'rotate-soon' | 'rotate-now' (do not use).
 */
export function assessTlsMaterial(tlsOptions, { expectedNodeId = null,
  now = Date.now(), rotateWithinMs = DEFAULT_ROTATE_WITHIN_MS } = {}) {
  const report = inspectCertificate(tlsOptions?.cert, { now, rotateWithinMs });
  const problems = [];
  if (!report.ok) problems.push(report.status);
  let keyMatches = null;
  if (report.status !== 'unparseable' && tlsOptions?.key) {
    try {
      const cert = tlsOptions.cert instanceof X509Certificate
        ? tlsOptions.cert : new X509Certificate(tlsOptions.cert);
      keyMatches = cert.checkPrivateKey(createPrivateKey(tlsOptions.key));
    } catch { keyMatches = false; }
    if (!keyMatches) problems.push('key-mismatch');
  }
  if (expectedNodeId !== null) {
    if (!NODE_ID.test(expectedNodeId ?? '')) problems.push('invalid-expected-node-id');
    else if (report.nodeId !== expectedNodeId) problems.push('node-binding-mismatch');
  }
  const action = problems.length ? 'rotate-now'
    : report.status === 'rotate-soon' ? 'rotate-soon' : 'use';
  return Object.freeze({ ...report, keyMatches,
    problems: Object.freeze(problems), action });
}

/**
 * NodeId bound to the peer certificate on an established TLS socket, or
 * null for plaintext sockets / unbound / unparseable peer certificates.
 */
export function peerCertificateNodeId(socket) {
  if (!socket || typeof socket.getPeerCertificate !== 'function') return null;
  try {
    const peer = socket.getPeerCertificate(true);
    if (!peer?.raw?.length) return null;
    return certificateNodeId(new X509Certificate(peer.raw));
  } catch { return null; }
}

/** Normalize a SHA-256 cert fingerprint (colon/space separated or bare hex). */
export function normalizeTlsFingerprint(value) {
  if (typeof value !== 'string') return null;
  const hex = value.replace(/[:\s]/g, '').toUpperCase();
  return /^[A-F0-9]{64}$/.test(hex) ? hex : null;
}

/** Normalized SHA-256 fingerprint of the peer certificate, or null. */
export function peerCertificateFingerprint(socket) {
  if (!socket || typeof socket.getPeerCertificate !== 'function') return null;
  try {
    const peer = socket.getPeerCertificate(true);
    return normalizeTlsFingerprint(peer?.fingerprint256 ?? null);
  } catch { return null; }
}
