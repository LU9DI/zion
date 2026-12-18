import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochOcspStaplingGuard } from '../src/epoch-ocsp-stapling-guard.js';

const req = (over = {}) => ({
  phase: 'initial', types: ['ocsp'], responderIds: ['aabb'], extensionTypes: [5],
  nonceRequested: true, ...over,
});
const resp = (over = {}) => ({
  stapled: true, statusType: 'ocsp', responseCount: 1, responseBytes: 512,
  certStatus: 'good', signatureValid: true, responderAuthorized: true,
  thisUpdateAgeSec: 60, nextUpdateInSec: 3600, nonceMatches: true, ...over,
});
const emptyResp = (over = {}) => ({
  stapled: false, statusType: null, responseCount: 0, responseBytes: 0,
  certStatus: null, signatureValid: false, responderAuthorized: false,
  thisUpdateAgeSec: null, nextUpdateInSec: null, nonceMatches: null, ...over,
});

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochOcspStaplingGuard();
  assert.deepEqual(g.noteRequest(req({ types: ['bogus'] })), { admitted: true, reason: null });
  assert.deepEqual(g.noteResponse(resp({ certStatus: 'revoked' })), { admitted: true, reason: null });
  assert.equal(g.snapshot().enabled, false);
  assert.equal(g.snapshot().admissions, 0);
  assert.throws(() => g.reset());
});

test('constructor validation', () => {
  assert.throws(() => new EpochOcspStaplingGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochOcspStaplingGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochOcspStaplingGuard({ allowMulti: 1 }), TypeError);
  assert.throws(() => new EpochOcspStaplingGuard({ maxAgeSec: -1 }), TypeError);
  assert.throws(() => new EpochOcspStaplingGuard({ maxResponses: 0 }), TypeError);
  assert.throws(() => new EpochOcspStaplingGuard(null), TypeError);
});

test('happy path: request -> retry -> stapled good response', () => {
  const g = new EpochOcspStaplingGuard({ enabled: true, requireStapling: true });
  assert.equal(g.noteRequest(req()).admitted, true);
  assert.equal(g.noteRequest(req({ phase: 'retry', responderIds: ['AABB'] })).admitted, true);
  assert.equal(g.noteResponse(resp()).admitted, true);
  const s = g.snapshot();
  assert.deepEqual([s.requested, s.retryRequested, s.stapled, s.admissions, s.denials],
    [true, true, true, 3, 0]);
  assert.ok(!JSON.stringify(s).includes('aabb'));
});

test('no request + no staple admitted; unsolicited staple denied', () => {
  const g = new EpochOcspStaplingGuard({ enabled: true, requireStapling: true });
  assert.equal(g.noteResponse(resp()).reason, 'unsolicited-staple');
  assert.equal(g.noteResponse(emptyResp()).admitted, true);
  assert.equal(g.noteResponse(emptyResp()).reason, 'duplicate-response');
});

test('request denials are fail-closed and unmutated', () => {
  const cases = [
    [{ allowStapling: false }, req(), 'stapling-not-allowed'],
    [{}, req({ phase: 'retry' }), 'retry-without-request'],
    [{}, req({ types: [] }), 'types-empty'],
    [{}, req({ types: ['ocsp', 'ocsp'] }), 'duplicate-type'],
    [{}, req({ types: ['bogus'] }), 'unknown-type'],
    [{}, req({ types: ['ocsp_multi'] }), 'multi-not-allowed'],
    [{ maxResponderIds: 1 }, req({ responderIds: ['aa', 'bb'] }), 'too-many-responder-ids'],
    [{}, req({ responderIds: ['zz'] }), 'invalid-responder-id'],
    [{}, req({ responderIds: [''] }), 'invalid-responder-id'],
    [{ maxResponderIdBytes: 1 }, req({ responderIds: ['aabb'] }), 'responder-id-too-long'],
    [{}, req({ responderIds: ['aa', 'AA'] }), 'duplicate-responder-id'],
    [{ maxExtensions: 0 }, req(), 'too-many-extensions'],
    [{}, req({ extensionTypes: [65536] }), 'invalid-extension-type'],
    [{}, req({ extensionTypes: [5, 5] }), 'duplicate-extension'],
  ];
  for (const [opts, input, reason] of cases) {
    const g = new EpochOcspStaplingGuard({ enabled: true, ...opts });
    const before = g.snapshot();
    assert.deepEqual(g.noteRequest(input), { admitted: false, reason }, reason);
    const after = g.snapshot();
    assert.equal(after.requested, before.requested, reason);
    assert.equal(after.denials, 1, reason);
    assert.equal(after.admissions, 0, reason);
  }
  // stateful denials
  const g = new EpochOcspStaplingGuard({ enabled: true, allowMulti: true });
  g.noteRequest(req({ types: ['ocsp', 'ocsp_multi'] }));
  assert.equal(g.noteRequest(req()).reason, 'duplicate-request');
  assert.equal(g.noteRequest(req({ phase: 'retry', types: ['ocsp'] })).reason, 'retry-type-mismatch');
  assert.equal(g.noteRequest(req({ phase: 'retry', types: ['ocsp_multi', 'ocsp'], responderIds: ['cc'] })).reason, 'retry-responder-mismatch');
  assert.equal(g.noteRequest(req({ phase: 'retry', types: ['ocsp', 'ocsp_multi'], nonceRequested: false })).reason, 'retry-nonce-mismatch');
  assert.equal(g.noteRequest(req({ phase: 'retry', types: ['ocsp_multi', 'ocsp'] })).admitted, true);
  assert.equal(g.noteRequest(req({ phase: 'retry', types: ['ocsp', 'ocsp_multi'] })).reason, 'duplicate-retry-request');
  g.noteResponse(resp());
  assert.equal(g.noteRequest(req({ phase: 'retry', types: ['ocsp', 'ocsp_multi'] })).reason, 'request-after-response');
});

test('response denials are fail-closed and unmutated', () => {
  const cases = [
    [{ requireStapling: true }, emptyResp(), 'staple-required'],
    [{}, emptyResp({ responseBytes: 10 }), 'spurious-staple-fields'],
    [{}, resp({ statusType: 'bogus' }), 'unknown-type'],
    [{ allowMulti: true }, resp({ statusType: 'ocsp_multi', responseCount: 2 }), 'type-not-requested'],
    [{}, resp({ responseBytes: 0 }), 'response-empty'],
    [{ maxResponseBytes: 100 }, resp(), 'response-too-large'],
    [{}, resp({ responseCount: 0 }), 'response-count-empty'],
    [{}, resp({ responseCount: 2 }), 'response-count-mismatch'],
    [{}, resp({ certStatus: 'bogus' }), 'unknown-cert-status'],
    [{ requireGood: false }, resp({ certStatus: 'revoked' }), 'cert-revoked'],
    [{}, resp({ certStatus: 'unknown' }), 'cert-status-unknown'],
    [{}, resp({ signatureValid: false }), 'signature-invalid'],
    [{}, resp({ responderAuthorized: false }), 'responder-unauthorized'],
    [{}, resp({ thisUpdateAgeSec: null }), 'this-update-missing'],
    [{ maxAgeSec: 30 }, resp(), 'stale-response'],
    [{}, resp({ nextUpdateInSec: 0 }), 'expired-response'],
    [{}, resp({ nonceMatches: false }), 'nonce-mismatch'],
    [{}, resp({ nonceMatches: null }), 'nonce-mismatch'],
  ];
  for (const [opts, input, reason] of cases) {
    const g = new EpochOcspStaplingGuard({ enabled: true, ...opts });
    g.noteRequest(req());
    assert.deepEqual(g.noteResponse(input), { admitted: false, reason }, reason);
    assert.equal(g.snapshot().responseMade, false, reason);
    assert.equal(g.snapshot().admissions, 1, reason);
  }
  // spurious nonce + multi happy + unknown allowed when requireGood=false
  const g = new EpochOcspStaplingGuard({ enabled: true, allowMulti: true, requireGood: false, maxResponses: 2 });
  g.noteRequest(req({ types: ['ocsp_multi'], nonceRequested: false }));
  assert.equal(g.noteResponse(resp({ statusType: 'ocsp_multi', responseCount: 3, nonceMatches: null })).reason, 'too-many-responses');
  assert.equal(g.noteResponse(resp({ statusType: 'ocsp_multi', responseCount: 2 })).reason, 'spurious-nonce');
  assert.equal(g.noteResponse(resp({ statusType: 'ocsp_multi', responseCount: 2, certStatus: 'unknown', nonceMatches: null, nextUpdateInSec: null })).admitted, true);
});

test('invalid shape throws unmutated', () => {
  const g = new EpochOcspStaplingGuard({ enabled: true });
  assert.throws(() => g.noteRequest({ phase: 'initial' }), TypeError);
  assert.throws(() => g.noteRequest(req({ phase: 'later' })), TypeError);
  assert.throws(() => g.noteRequest(req({ types: 'ocsp' })), TypeError);
  assert.throws(() => g.noteRequest(req({ extensionTypes: [1.5] })), TypeError);
  assert.throws(() => g.noteResponse(resp({ responseBytes: -1 })), TypeError);
  assert.throws(() => g.noteResponse(resp({ thisUpdateAgeSec: -5 })), TypeError);
  assert.throws(() => g.noteResponse({ ...resp(), extra: 1 }), TypeError);
  assert.deepEqual([g.snapshot().admissions, g.snapshot().denials], [0, 0]);
});

test('reset restores initial state', () => {
  const g = new EpochOcspStaplingGuard({ enabled: true });
  g.noteRequest(req()); g.noteResponse(resp());
  g.reset();
  assert.deepEqual([g.snapshot().requested, g.snapshot().admissions], [false, 0]);
  assert.equal(g.noteRequest(req()).admitted, true);
});

// Independent plain-object model + seeded randomized comparison.
function makeModel(opts) {
  const o = { allowStapling: true, allowMulti: false, requireStapling: false,
    requireGood: true, maxResponderIds: 8, maxResponderIdBytes: 64, maxExtensions: 8,
    maxResponseBytes: 65536, maxResponses: 8, maxAgeSec: 86400, ...opts };
  let request = null; let retry = false; let response = null;
  let admissions = 0; let denials = 0;
  const deny = (reason) => { denials += 1; return { admitted: false, reason }; };
  const admit = () => { admissions += 1; return { admitted: true, reason: null }; };
  return {
    counters: () => [admissions, denials],
    request(i) {
      if (!o.allowStapling) return deny('stapling-not-allowed');
      if (response) return deny('request-after-response');
      if (i.phase === 'initial' && request) return deny('duplicate-request');
      if (i.phase === 'retry' && !request) return deny('retry-without-request');
      if (i.phase === 'retry' && retry) return deny('duplicate-retry-request');
      if (!i.types.length) return deny('types-empty');
      if (new Set(i.types).size !== i.types.length) return deny('duplicate-type');
      if (i.types.some((t) => !['ocsp', 'ocsp_multi'].includes(t))) return deny('unknown-type');
      if (!o.allowMulti && i.types.includes('ocsp_multi')) return deny('multi-not-allowed');
      if (i.responderIds.length > o.maxResponderIds) return deny('too-many-responder-ids');
      const low = i.responderIds.map((r) => r.toLowerCase());
      for (const id of i.responderIds) {
        if (!id || id.length % 2 || !/^[0-9a-fA-F]+$/.test(id)) return deny('invalid-responder-id');
        if (id.length / 2 > o.maxResponderIdBytes) return deny('responder-id-too-long');
      }
      if (new Set(low).size !== low.length) return deny('duplicate-responder-id');
      if (i.extensionTypes.length > o.maxExtensions) return deny('too-many-extensions');
      if (i.extensionTypes.some((n) => n < 0 || n > 65535)) return deny('invalid-extension-type');
      if (new Set(i.extensionTypes).size !== i.extensionTypes.length) return deny('duplicate-extension');
      if (i.phase === 'retry') {
        if (i.types.length !== request.types.size || i.types.some((t) => !request.types.has(t))) return deny('retry-type-mismatch');
        if (low.length !== request.ids.length || low.some((id, k) => id !== request.ids[k])) return deny('retry-responder-mismatch');
        if (i.nonceRequested !== request.nonce) return deny('retry-nonce-mismatch');
        retry = true;
      } else request = { types: new Set(i.types), ids: low, nonce: i.nonceRequested };
      return admit();
    },
    response(i) {
      if (response) return deny('duplicate-response');
      if (i.stapled && !request) return deny('unsolicited-staple');
      if (!i.stapled) {
        if (request && o.requireStapling) return deny('staple-required');
        if (i.statusType !== null || i.responseCount || i.responseBytes || i.certStatus !== null
          || i.signatureValid || i.responderAuthorized || i.thisUpdateAgeSec !== null
          || i.nextUpdateInSec !== null || i.nonceMatches !== null) return deny('spurious-staple-fields');
      } else {
        if (!['ocsp', 'ocsp_multi'].includes(i.statusType)) return deny('unknown-type');
        if (!request.types.has(i.statusType)) return deny('type-not-requested');
        if (!i.responseBytes) return deny('response-empty');
        if (i.responseBytes > o.maxResponseBytes) return deny('response-too-large');
        if (!i.responseCount) return deny('response-count-empty');
        if (i.statusType === 'ocsp' && i.responseCount !== 1) return deny('response-count-mismatch');
        if (i.responseCount > o.maxResponses) return deny('too-many-responses');
        if (!['good', 'revoked', 'unknown'].includes(i.certStatus)) return deny('unknown-cert-status');
        if (i.certStatus === 'revoked') return deny('cert-revoked');
        if (i.certStatus === 'unknown' && o.requireGood) return deny('cert-status-unknown');
        if (!i.signatureValid) return deny('signature-invalid');
        if (!i.responderAuthorized) return deny('responder-unauthorized');
        if (i.thisUpdateAgeSec === null) return deny('this-update-missing');
        if (i.thisUpdateAgeSec > o.maxAgeSec) return deny('stale-response');
        if (i.nextUpdateInSec !== null && i.nextUpdateInSec <= 0) return deny('expired-response');
        if (request.nonce && i.nonceMatches !== true) return deny('nonce-mismatch');
        if (!request.nonce && i.nonceMatches === true) return deny('spurious-nonce');
      }
      response = { stapled: i.stapled };
      return admit();
    },
    reset() { request = null; retry = false; response = null; admissions = 0; denials = 0; },
  };
}

test('seeded randomized model vs independent model (30000 steps, 2 configs)', () => {
  let seed = 0x84c0ffee;
  const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
  const pick = (a) => a[Math.floor(rnd() * a.length)];
  const configs = [
    { allowMulti: true },
    { requireStapling: true, maxResponderIds: 1, maxExtensions: 1, maxResponseBytes: 600,
      maxResponses: 2, maxAgeSec: 120, maxResponderIdBytes: 2 },
  ];
  const reasons = new Set(); let admissions = 0;
  for (const cfg of configs) {
    let g = new EpochOcspStaplingGuard({ enabled: true, ...cfg });
    let m = makeModel(cfg);
    for (let step = 0; step < 15000; step += 1) {
      const roll = rnd();
      if (roll < 0.05) { g.reset(); m.reset(); continue; }
      let got; let want;
      if (roll < 0.5) {
        const plausible = rnd() < 0.55;
        const input = plausible
          ? req({ phase: pick(['initial', 'initial', 'retry']),
              types: pick([['ocsp'], ['ocsp'], ['ocsp', 'ocsp_multi'], ['ocsp_multi']]),
              responderIds: pick([[], ['aabb'], ['AABB'], ['aa']]),
              extensionTypes: pick([[], [5]]),
              nonceRequested: pick([true, false]) })
          : req({ phase: pick(['initial', 'retry']),
              types: pick([[], ['bogus'], ['ocsp', 'ocsp'], ['ocsp_multi'], ['ocsp']]),
              responderIds: pick([['zz'], ['aa', 'AA'], ['aabbcc'], [], ['aabb']]),
              extensionTypes: pick([[5, 5], [70000], [1, 2], []]),
              nonceRequested: pick([true, false]) });
        got = g.noteRequest(input); want = m.request(input);
      } else {
        const plausible = rnd() < 0.55;
        const input = plausible
          ? (rnd() < 0.2 ? emptyResp() : resp({
              statusType: pick(['ocsp', 'ocsp', 'ocsp_multi']),
              responseCount: pick([1, 1, 2]),
              nonceMatches: pick([true, null, false]),
            }))
          : resp({
              stapled: pick([true, true, false]),
              statusType: pick(['ocsp', 'ocsp_multi', 'bogus', null]),
              responseCount: pick([0, 1, 2, 9]),
              responseBytes: pick([0, 512, 70000]),
              certStatus: pick(['good', 'revoked', 'unknown', 'bogus', null]),
              signatureValid: pick([true, false]),
              responderAuthorized: pick([true, false]),
              thisUpdateAgeSec: pick([60, 999999, null]),
              nextUpdateInSec: pick([3600, 0, -1, null]),
              nonceMatches: pick([true, false, null]),
            });
        got = g.noteResponse(input); want = m.response(input);
      }
      assert.deepEqual(got, want, `step ${step}`);
      if (got.admitted) admissions += 1; else reasons.add(got.reason);
    }
    assert.deepEqual([g.snapshot().admissions, g.snapshot().denials], m.counters());
  }
  assert.ok(admissions > 1000, `admissions=${admissions}`);
  assert.ok(reasons.size >= 15, `reasons=${[...reasons].join(',')}`);
});
