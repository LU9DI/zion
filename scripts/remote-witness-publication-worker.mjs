import { constants as fsConstants, closeSync, fstatSync, openSync, readSync } from 'node:fs';
import { createPrivateKey } from 'node:crypto';
import { requestRemoteWitness } from './request-remote-witness.js';
import { createNotificationRecoveryAnchorWitnessChallengeResponse } from '../src/notification-recovery-anchor-witness-challenge.js';

const args = process.argv.slice(2);
const [historyPath, tokenFile, publicKeyPath, privateKeyPath, outputPath] = args;
if (args.length !== 5 || args.some(value => typeof value !== 'string' || !value || value.length > 4096)) {
  process.stderr.write('Usage: remote-witness-publication-worker.mjs <history> <token-file> <public-key> <private-key> <output>\n');
  process.exit(2);
}
function readBoundedRegularFile(path, maxBytes = 64 * 1024) {
  const fd = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > maxBytes) throw new Error('private key must be a bounded regular non-symlink file');
    const chunks = [];
    let total = 0;
    while (total <= maxBytes) {
      const buffer = Buffer.alloc(Math.min(64 * 1024, maxBytes + 1 - total));
      const bytesRead = readSync(fd, buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) throw new Error('private key exceeds size limit');
      chunks.push(buffer.subarray(0, bytesRead));
    }
    return Buffer.concat(chunks, total);
  } finally { closeSync(fd); }
}
const privateKey = createPrivateKey(readBoundedRegularFile(privateKeyPath));
if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('witness private key must be Ed25519');
const fetchImpl = async (_url, options) => {
  if (typeof options?.body !== 'string' || Buffer.byteLength(options.body, 'utf8') > 64 * 1024) throw new Error('challenge body too large');
  const challenge = JSON.parse(options.body);
  const signedResponse = createNotificationRecoveryAnchorWitnessChallengeResponse({
    challenge,
    witnessId: 'witness-process-race',
    witnessKeyId: 'process-race-key',
    sequence: 1,
    issuedAt: challenge.issuedAt,
    privateKey,
  });
  return {
    ok: true,
    status: 200,
    headers: new Headers({ 'content-type': 'application/json' }),
    text: async () => JSON.stringify(signedResponse),
  };
};

try {
  const result = await requestRemoteWitness({
    endpoint: 'https://witness.example/v1/witness/challenge',
    historyPath, tokenFile, publicKeyPath,
    expectedWitnessId: 'witness-process-race',
    expectedWitnessKeyId: 'process-race-key',
    outputPath, fetchImpl,
  });
  process.stdout.write(JSON.stringify({ ok: true, result }));
} catch (error) {
  process.stderr.write(`${String(error?.code ?? error?.name ?? 'ERROR').slice(0, 128)}: ${String(error?.message ?? 'worker failed').slice(0, 512)}`);
  process.exitCode = 1;
}
