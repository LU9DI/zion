// Worker for test/voucher-admission-store.test.js (T1/T2): redeem one
// voucher from a job file against a shared admission store dir, after an
// optional go-file barrier so all workers contend at once.
//   node voucher-redeem-worker.mjs <jobFile> [goFile]
import { existsSync, readFileSync } from 'node:fs';
import { VoucherStoreAdmission } from '../../src/voucher-store-admission.js';

const [jobFile, goFile] = process.argv.slice(2);
const job = JSON.parse(readFileSync(jobFile, 'utf8'));
if (goFile) {
  const deadline = Date.now() + 30_000;
  while (!existsSync(goFile)) {
    if (Date.now() > deadline) { console.error('barrier timeout'); process.exit(2); }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
  }
}
const admission = new VoucherStoreAdmission({
  enabled: true,
  trustedIssuers: [job.issuer],
  now: () => job.now,
  admissionStoreDir: job.storeDir,
  admissionLockWaitMs: job.lockWaitMs ?? 10_000,
});
const result = admission.redeem({
  voucher: job.voucher,
  subjectPublicKeyPem: job.subjectPublicKeyPem,
  challenge: job.challenge,
  proof: job.proof,
  failureDomain: job.failureDomain,
});
console.log(JSON.stringify({
  ok: result.ok, reason: result.reason ?? null, leaseId: result.lease?.leaseId ?? null,
}));
