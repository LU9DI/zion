import { constants as fsConstants, closeSync, fstatSync, openSync, readSync, writeFileSync, fsyncSync, linkSync, unlinkSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { randomUUID, createPublicKey } from 'node:crypto';
import { NotificationRecoveryAuditAnchor } from '../src/notification-recovery-audit-anchor.js';
import { createNotificationRecoveryAnchorWitnessChallenge, verifyNotificationRecoveryAnchorWitnessChallengeResponse } from '../src/notification-recovery-anchor-witness-challenge.js';
import { isLoopbackHostLiteral } from '../src/loopback-host.js';

const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
function readRegular(path, maxBytes) {
  let fd;
  try {
    fd = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw new Error('Input must be a regular file');
    if (stat.size > maxBytes) throw new Error('Input exceeds size limit');
    const chunks = [];
    let total = 0;
    for (;;) {
      const buffer = Buffer.alloc(Math.min(64 * 1024, maxBytes + 1 - total));
      const bytesRead = readSync(fd, buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) throw new Error('Input exceeds size limit');
      chunks.push(buffer.subarray(0, bytesRead));
    }
    return Buffer.concat(chunks, total);
  } finally { if (fd !== undefined) closeSync(fd); }
}
function readHistory(path) {
  const parsed = JSON.parse(readRegular(path, 64 * 1024 * 1024).toString('utf8'));
  if (!Array.isArray(parsed) || parsed.length === 0 || parsed.length > 100_000 || !parsed.every(NotificationRecoveryAuditAnchor.verifyCheckpointShape)) throw new Error('History must be a non-empty array of valid checkpoints');
  return parsed;
}
function readToken(path, clientId) {
  const raw = readRegular(path, 8 * 1024 * 1024).toString('utf8').trim();
  let token = raw;
  if (raw.startsWith('{')) {
    const doc = JSON.parse(raw);
    if (!exactFields(doc, ['schemaVersion', 'clients']) || doc.schemaVersion !== 1 || !Array.isArray(doc.clients) ||
        doc.clients.length > 1000 || !clientId ||
        doc.clients.some(item => !exactFields(item, ['id', 'token', 'enabled']) ||
          typeof item.id !== 'string' || !/^[a-zA-Z0-9._-]{1,64}$/.test(item.id) ||
          typeof item.token !== 'string' || typeof item.enabled !== 'boolean') ||
        new Set(doc.clients.map(item => item.id)).size !== doc.clients.length) {
      throw new Error('JSON credential file requires --client-id and schemaVersion 1');
    }
    const client = doc.clients.find(item => item.id === clientId && item.enabled === true);
    if (!client) throw new Error('Enabled client credential not found');
    token = client.token;
  }
  if (Buffer.byteLength(token) < 32 || Buffer.byteLength(token) > 4096 || /[\r\n]/.test(token)) throw new Error('Token must be 32-4096 bytes and contain no line breaks');
  return token;
}
function writeNewPrivateJson(path, value) {
  const target = resolve(path);
  const tmp = `${target}.${randomUUID()}.tmp`;
  let fd;
  try {
    fd = openSync(tmp, 'wx', 0o600);
    writeFileSync(fd, `${JSON.stringify(value, null, 2)}\n`);
    fsyncSync(fd); closeSync(fd); fd = undefined;
    // Commit atomically without replacement: the complete, fsynced inode becomes visible
    // at the destination in one link operation. A crash cannot expose a partially-written target.
    // linkSync also fails with EEXIST, preserving any prior evidence.
    linkSync(tmp, target);
    const dirFd = openSync(dirname(target), fsConstants.O_RDONLY);
    try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
    unlinkSync(tmp);
    const cleanupDirFd = openSync(dirname(target), fsConstants.O_RDONLY);
    try { fsyncSync(cleanupDirFd); } finally { closeSync(cleanupDirFd); }
  } catch (error) {
    // Once linked, do not roll back the target: the commit may already be durable and
    // deleting it after a directory-sync error could destroy valid evidence.
    throw error;
  } finally {
    if (fd !== undefined) try { closeSync(fd); } catch {}
    try { unlinkSync(tmp); } catch {}
  }
}

export async function requestRemoteWitness({ endpoint, historyPath, tokenFile, publicKeyPath, expectedWitnessId, expectedWitnessKeyId, outputPath, clientId, fetchImpl = fetch, now = Date.now() } = {}) {
  const url = new URL(endpoint);
  if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.hash || url.search || url.pathname !== '/v1/witness/challenge') throw new Error('Endpoint must be an HTTP(S) URL ending exactly in /v1/witness/challenge, without credentials, query, or fragment');
  if (url.protocol !== 'https:' && !isLoopbackHostLiteral(url.hostname)) throw new Error('Plain HTTP is permitted only for loopback witness endpoints');
  if (!expectedWitnessId || !expectedWitnessKeyId || !outputPath) throw new Error('Expected witness ID, key ID, and output path are required');
  const history = readHistory(resolve(historyPath));
  const expectedHistoryHeadSha256 = NotificationRecoveryAuditAnchor.checkpointSha256(history.at(-1));
  const challenge = createNotificationRecoveryAnchorWitnessChallenge({ expectedHistoryHeadSha256, now });
  const token = readToken(resolve(tokenFile), clientId);
  const keyText = readRegular(resolve(publicKeyPath), 64 * 1024).toString('utf8');
  const publicKey = createPublicKey(keyText);
  const response = await fetchImpl(url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10_000), headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(challenge) });
  if (!response.ok) throw new Error(`Witness request failed with HTTP ${response.status}`);
  const contentType = response.headers?.get?.('content-type') ?? '';
  if (!contentType.toLowerCase().startsWith('application/json')) throw new Error('Witness response is not JSON');
  const responseBody = await response.text();
  if (Buffer.byteLength(responseBody) > 16 * 1024) throw new Error('Witness response exceeds 16 KiB');
  let signedResponse;
  try { signedResponse = JSON.parse(responseBody); } catch { throw new Error('Witness response contains invalid JSON'); }
  const verification = verifyNotificationRecoveryAnchorWitnessChallengeResponse({ response: signedResponse, publicKey, expectedWitnessId, expectedWitnessKeyId, expectedNonce: challenge.nonce, expectedHistoryHeadSha256, now: Date.now() });
  if (!verification.valid) throw new Error(`Witness response verification failed: ${verification.code}`);
  writeNewPrivateJson(outputPath, signedResponse);
  return { valid: true, witnessId: verification.witnessId, witnessKeyId: verification.witnessKeyId, sequence: verification.sequence, historyHeadSha256: verification.historyHeadSha256, outputPath: resolve(outputPath) };
}

const args = process.argv.slice(2);
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [endpoint, historyPath, tokenFile, publicKeyPath, expectedWitnessId, expectedWitnessKeyId, outputPath, clientId] = args;
  if (!endpoint || !historyPath || !tokenFile || !publicKeyPath || !expectedWitnessId || !expectedWitnessKeyId || !outputPath || args.length > 8) {
    console.error('Usage: node scripts/request-remote-witness.js <endpoint> <history.json> <token-file> <public-key.pem> <witness-id> <key-id> <output.json> [client-id]');
    process.exitCode = 2;
  } else {
    try { console.log(JSON.stringify(await requestRemoteWitness({ endpoint, historyPath, tokenFile, publicKeyPath, expectedWitnessId, expectedWitnessKeyId, outputPath, clientId }), null, 2)); }
    catch (error) { console.error(`Remote witness request failed: ${error.message}`); process.exitCode = 1; }
  }
}
