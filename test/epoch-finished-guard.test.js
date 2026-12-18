import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochFinishedGuard } from '../src/epoch-finished-guard.js';

const H32A = 'aa'.repeat(32);
const H32B = 'bb'.repeat(32);
const H48A = 'cc'.repeat(48);
const H48B = 'dd'.repeat(48);
const begin = (over = {}) => ({
  hash: 'sha256', authMode: 'certificate', clientAuth: 'requested', ...over,
});
const fin = (over = {}) => ({
  sender: 'server', verifyDataBytes: 32, macValid: true,
  protectionLevel: 'handshake', transcriptHash: H32A,
  certificatePresent: true, certificateVerifyValid: true, ...over,
});
const clientFin = (over = {}) => fin({ sender: 'client', transcriptHash: H32B, ...over });

function deniedUnmutated(g, fn, reason) {
  const before = g.snapshot();
  assert.deepEqual(fn(), { admitted: false, reason });
  assert.deepEqual(g.snapshot(), { ...before, denials: before.denials + 1 });
}

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochFinishedGuard();
  assert.deepEqual(g.noteBegin(begin({ hash: 'md5' })), { admitted: true, reason: null });
  assert.deepEqual(g.noteFinished(fin({ macValid: false })), { admitted: true, reason: null });
  assert.equal(g.snapshot().enabled, false);
  assert.equal(g.snapshot().admissions, 0);
  assert.equal(g.snapshot().begun, false);
  assert.throws(() => g.reset());
});

test('constructor validation', () => {
  assert.throws(() => new EpochFinishedGuard(null), TypeError);
  assert.throws(() => new EpochFinishedGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochFinishedGuard({ bogus: true }), TypeError);
  assert.throws(() => new EpochFinishedGuard({ enabled: true, allowPsk: 1 }), TypeError);
  assert.equal(new EpochFinishedGuard({ enabled: true }).snapshot().enabled, true);
});

test('happy paths: certificate+client cert, psk_dhe without, sha384 lengths', () => {
  const g = new EpochFinishedGuard({ enabled: true });
  assert.deepEqual(g.noteBegin(begin()), { admitted: true, reason: null });
  assert.deepEqual(g.noteFinished(fin()), { admitted: true, reason: null });
  assert.equal(g.snapshot().complete, false);
  assert.deepEqual(g.noteFinished(clientFin()), { admitted: true, reason: null });
  assert.equal(g.snapshot().complete, true);
  assert.equal(g.snapshot().admissions, 3);

  const p = new EpochFinishedGuard({ enabled: true, requireDheWithPsk: true });
  p.noteBegin(begin({ hash: 'sha384', authMode: 'psk_dhe', clientAuth: 'none' }));
  assert.deepEqual(p.noteFinished(fin({
    verifyDataBytes: 48, transcriptHash: H48A,
    certificatePresent: false, certificateVerifyValid: false,
  })), { admitted: true, reason: null });
  assert.deepEqual(p.noteFinished(clientFin({
    verifyDataBytes: 48, transcriptHash: H48B,
    certificatePresent: false, certificateVerifyValid: false,
  })), { admitted: true, reason: null });
  assert.equal(p.snapshot().hashBytes, 48);
  assert.equal(p.snapshot().pskAuth, true);
});

test('begin denial table, unmutated', () => {
  const g = new EpochFinishedGuard({ enabled: true });
  deniedUnmutated(g, () => g.noteBegin(begin({ hash: 'sha512' })), 'unknown-hash');
  deniedUnmutated(g, () => g.noteBegin(begin({ authMode: 'anon' })), 'unknown-auth-mode');
  deniedUnmutated(g, () => g.noteBegin(begin({ clientAuth: 'maybe' })), 'unknown-client-auth');
  g.noteBegin(begin());
  deniedUnmutated(g, () => g.noteBegin(begin()), 'already-begun');

  const noPsk = new EpochFinishedGuard({ enabled: true, allowPsk: false });
  deniedUnmutated(noPsk, () => noPsk.noteBegin(begin({ authMode: 'psk_dhe' })), 'psk-not-allowed');
  const dhe = new EpochFinishedGuard({ enabled: true, requireDheWithPsk: true });
  deniedUnmutated(dhe, () => dhe.noteBegin(begin({ authMode: 'psk' })), 'dhe-required-with-psk');
  const mutual = new EpochFinishedGuard({ enabled: true, requireMutualAuth: true });
  deniedUnmutated(mutual, () => mutual.noteBegin(begin()), 'mutual-auth-required');
  assert.deepEqual(
    mutual.noteBegin(begin({ clientAuth: 'required' })),
    { admitted: true, reason: null },
  );
});

test('finished denial table, unmutated', () => {
  const g = new EpochFinishedGuard({ enabled: true });
  deniedUnmutated(g, () => g.noteFinished(fin()), 'not-begun');
  g.noteBegin(begin({ clientAuth: 'required' }));
  deniedUnmutated(g, () => g.noteFinished(fin({ sender: 'peer' })), 'unknown-sender');
  deniedUnmutated(g, () => g.noteFinished(clientFin()), 'client-before-server');
  deniedUnmutated(g, () => g.noteFinished(fin({ verifyDataBytes: 48 })),
    'verify-data-length-mismatch');
  deniedUnmutated(g, () => g.noteFinished(fin({ verifyDataBytes: 0 })),
    'verify-data-length-mismatch');
  deniedUnmutated(g, () => g.noteFinished(fin({ macValid: false })), 'mac-invalid');
  deniedUnmutated(g, () => g.noteFinished(fin({ protectionLevel: 'application' })),
    'protection-level-invalid');
  deniedUnmutated(g, () => g.noteFinished(fin({ protectionLevel: 'plaintext' })),
    'protection-level-invalid');
  deniedUnmutated(g, () => g.noteFinished(fin({ transcriptHash: 'zz'.repeat(32) })),
    'transcript-hash-invalid');
  deniedUnmutated(g, () => g.noteFinished(fin({ transcriptHash: H48A })),
    'transcript-hash-invalid');
  deniedUnmutated(g, () => g.noteFinished(fin({
    certificatePresent: false, certificateVerifyValid: false,
  })), 'server-certificate-missing');
  deniedUnmutated(g, () => g.noteFinished(fin({ certificateVerifyValid: false })),
    'certificate-verify-invalid');
  g.noteFinished(fin());
  deniedUnmutated(g, () => g.noteFinished(fin()), 'duplicate-finished');
  // Client transcript identical to server's (case-insensitive): stale.
  deniedUnmutated(g, () => g.noteFinished(clientFin({ transcriptHash: H32A.toUpperCase() })),
    'transcript-not-progressed');
  deniedUnmutated(g, () => g.noteFinished(clientFin({
    certificatePresent: false, certificateVerifyValid: false,
  })), 'client-certificate-missing');
  deniedUnmutated(g, () => g.noteFinished(clientFin({ certificateVerifyValid: false })),
    'certificate-verify-invalid');
  g.noteFinished(clientFin());
  deniedUnmutated(g, () => g.noteFinished(clientFin()), 'duplicate-finished');

  const psk = new EpochFinishedGuard({ enabled: true });
  psk.noteBegin(begin({ authMode: 'psk', clientAuth: 'none' }));
  deniedUnmutated(psk, () => psk.noteFinished(fin()), 'spurious-server-certificate');
  deniedUnmutated(psk, () => psk.noteFinished(fin({
    certificatePresent: false, certificateVerifyValid: true,
  })), 'spurious-certificate-verify');
  psk.noteFinished(fin({ certificatePresent: false, certificateVerifyValid: false }));
  deniedUnmutated(psk, () => psk.noteFinished(clientFin()), 'spurious-client-certificate');
  // Requested-but-absent client certificate is admitted (server decides).
  const req = new EpochFinishedGuard({ enabled: true });
  req.noteBegin(begin());
  req.noteFinished(fin());
  assert.deepEqual(req.noteFinished(clientFin({
    certificatePresent: false, certificateVerifyValid: false,
  })), { admitted: true, reason: null });
});

test('invalid shape throws unmutated, even when disabled', () => {
  const g = new EpochFinishedGuard({ enabled: true });
  g.noteBegin(begin());
  const before = g.snapshot();
  assert.throws(() => g.noteBegin({ hash: 'sha256' }), TypeError);
  assert.throws(() => g.noteFinished(fin({ macValid: 'yes' })), TypeError);
  assert.throws(() => g.noteFinished(fin({ verifyDataBytes: -1 })), TypeError);
  assert.throws(() => g.noteFinished({ ...fin(), extra: 1 }), TypeError);
  assert.throws(() => g.noteFinished(null), TypeError);
  assert.deepEqual(g.snapshot(), before);
  const off = new EpochFinishedGuard();
  assert.throws(() => off.noteBegin({}), TypeError);
});

test('reset restores initial state; snapshot never exposes transcript hash', () => {
  const g = new EpochFinishedGuard({ enabled: true });
  g.noteBegin(begin());
  g.noteFinished(fin());
  assert.ok(!JSON.stringify(g.snapshot()).includes(H32A));
  g.reset();
  assert.deepEqual(g.snapshot(), {
    enabled: true, begun: false, hashBytes: 0, certificateAuth: false,
    pskAuth: false, clientAuthRequested: false, clientAuthRequired: false,
    serverFinished: false, clientFinished: false, complete: false,
    admissions: 0, denials: 0,
  });
  assert.deepEqual(g.noteBegin(begin({ authMode: 'psk', clientAuth: 'none' })),
    { admitted: true, reason: null });
});

// Independent plain-object model of the same spec, for the seeded
// randomized comparison below.
function makeModel(opts) {
  return {
    opts, begin: null, server: null, client: null, admissions: 0, denials: 0,
  };
}
function modelBegin(m, input) {
  const deny = (reason) => { m.denials += 1; return { admitted: false, reason }; };
  if (m.begin) return deny('already-begun');
  const bytes = { sha256: 32, sha384: 48 }[input.hash];
  if (bytes === undefined) return deny('unknown-hash');
  if (!['certificate', 'psk', 'psk_dhe'].includes(input.authMode)) {
    return deny('unknown-auth-mode');
  }
  if (!['none', 'requested', 'required'].includes(input.clientAuth)) {
    return deny('unknown-client-auth');
  }
  if (!m.opts.allowPsk && input.authMode !== 'certificate') return deny('psk-not-allowed');
  if (m.opts.requireDheWithPsk && input.authMode === 'psk') return deny('dhe-required-with-psk');
  if (m.opts.requireMutualAuth && input.clientAuth !== 'required') {
    return deny('mutual-auth-required');
  }
  m.begin = { bytes, authMode: input.authMode, clientAuth: input.clientAuth };
  m.admissions += 1;
  return { admitted: true, reason: null };
}
function modelFinished(m, input) {
  const deny = (reason) => { m.denials += 1; return { admitted: false, reason }; };
  if (!m.begin) return deny('not-begun');
  if (!['server', 'client'].includes(input.sender)) return deny('unknown-sender');
  if (m[input.sender]) return deny('duplicate-finished');
  if (input.sender === 'client' && !m.server) return deny('client-before-server');
  if (input.verifyDataBytes !== m.begin.bytes) return deny('verify-data-length-mismatch');
  if (!input.macValid) return deny('mac-invalid');
  if (input.protectionLevel !== 'handshake') return deny('protection-level-invalid');
  const th = input.transcriptHash;
  if (th.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(th) || th.length / 2 !== m.begin.bytes) {
    return deny('transcript-hash-invalid');
  }
  if (input.sender === 'client' && th.toLowerCase() === m.server) {
    return deny('transcript-not-progressed');
  }
  if (input.sender === 'server') {
    if (m.begin.authMode === 'certificate' && !input.certificatePresent) {
      return deny('server-certificate-missing');
    }
    if (m.begin.authMode !== 'certificate' && input.certificatePresent) {
      return deny('spurious-server-certificate');
    }
  } else {
    if (m.begin.clientAuth === 'required' && !input.certificatePresent) {
      return deny('client-certificate-missing');
    }
    if (m.begin.clientAuth === 'none' && input.certificatePresent) {
      return deny('spurious-client-certificate');
    }
  }
  if (input.certificatePresent && !input.certificateVerifyValid) {
    return deny('certificate-verify-invalid');
  }
  if (!input.certificatePresent && input.certificateVerifyValid) {
    return deny('spurious-certificate-verify');
  }
  m[input.sender] = th.toLowerCase();
  m.admissions += 1;
  return { admitted: true, reason: null };
}

test('seeded randomized model: 30,000 steps across two configs', () => {
  let seed = 0x85f101 >>> 0; // fixed seed, deterministic
  const rnd = () => { // mulberry32
    seed = (seed + 0x6d2b79f5) >>> 0;
    let t = seed;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const configs = [
    { allowPsk: true, requireDheWithPsk: false, requireMutualAuth: false },
    { allowPsk: true, requireDheWithPsk: true, requireMutualAuth: true },
  ];
  const reasons = new Set();
  let admissions = 0;
  for (const cfg of configs) {
    const g = new EpochFinishedGuard({ enabled: true, ...cfg });
    const m = makeModel(cfg);
    for (let step = 0; step < 15000; step += 1) {
      const roll = rnd();
      if (roll < 0.03) { // reset both
        g.reset();
        Object.assign(m, makeModel(cfg));
        continue;
      }
      let got; let want;
      if (roll < 0.72) { // plausible next step, biased by model state
        if (!m.begin) {
          const input = {
            hash: pick(['sha256', 'sha384']),
            authMode: cfg.requireDheWithPsk
              ? pick(['certificate', 'psk_dhe']) : pick(['certificate', 'psk', 'psk_dhe']),
            clientAuth: cfg.requireMutualAuth
              ? 'required' : pick(['none', 'requested', 'required']),
          };
          got = g.noteBegin(input); want = modelBegin(m, input);
        } else if (!m.server || !m.client) {
          const sender = !m.server ? 'server' : 'client';
          const cert = sender === 'server'
            ? m.begin.authMode === 'certificate'
            : m.begin.clientAuth !== 'none' && rnd() < 0.8;
          const input = {
            sender,
            verifyDataBytes: m.begin.bytes,
            macValid: true,
            protectionLevel: 'handshake',
            transcriptHash: (sender === 'server' ? 'aa' : 'bb').repeat(m.begin.bytes),
            certificatePresent: cert || (sender === 'client' && m.begin.clientAuth === 'required'),
            certificateVerifyValid: false,
          };
          input.certificateVerifyValid = input.certificatePresent;
          got = g.noteFinished(input); want = modelFinished(m, input);
        } else {
          g.reset();
          Object.assign(m, makeModel(cfg));
          continue;
        }
      } else if (rnd() < 0.35) { // noise begin
        const input = {
          hash: pick(['sha256', 'sha384', 'sha512', 'md5']),
          authMode: pick(['certificate', 'psk', 'psk_dhe', 'anon']),
          clientAuth: pick(['none', 'requested', 'required', 'maybe']),
        };
        got = g.noteBegin(input); want = modelBegin(m, input);
      } else { // noise finished
        const input = {
          sender: pick(['server', 'client', 'peer']),
          verifyDataBytes: pick([0, 16, 32, 48, 64]),
          macValid: rnd() < 0.8,
          protectionLevel: pick(['handshake', 'handshake', 'application', 'early', 'plaintext']),
          transcriptHash: pick([H32A, H32B, H48A, H48B, 'zz'.repeat(32), 'abc', '']),
          certificatePresent: rnd() < 0.5,
          certificateVerifyValid: rnd() < 0.5,
        };
        got = g.noteFinished(input); want = modelFinished(m, input);
      }
      assert.deepEqual(got, want, `step ${step} cfg ${JSON.stringify(cfg)}`);
      if (got.admitted) admissions += 1; else reasons.add(got.reason);
    }
    assert.equal(g.snapshot().admissions, m.admissions);
    assert.equal(g.snapshot().denials, m.denials);
    assert.equal(g.snapshot().complete, Boolean(m.server && m.client));
  }
  assert.ok(admissions > 1000, `admissions=${admissions}`);
  assert.ok(reasons.size >= 15, `reasons=${[...reasons].join(',')}`);
});
