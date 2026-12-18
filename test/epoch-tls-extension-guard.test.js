
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochTlsExtensionGuard } from '../src/epoch-tls-extension-guard.js';

function enabled(opts = {}) {
  return new EpochTlsExtensionGuard({ enabled: true, ...opts });
}
const CH = ['server_name', 'supported_versions', 'supported_groups',
  'key_share', 'signature_algorithms', 'alpn', 'quic_transport_parameters'];
const CH_PSK = [...CH, 'early_data', 'psk_key_exchange_modes', 'pre_shared_key'];
function toEe(g, ch = CH) {
  assert.equal(g.noteMessage({ message: 'client-hello', extensions: ch }).admitted, true);
  assert.equal(g.noteMessage({
    message: 'server-hello', extensions: ['supported_versions', 'key_share'],
  }).admitted, true);
  assert.equal(g.noteMessage({
    message: 'encrypted-extensions', extensions: ['server_name', 'alpn'],
  }).admitted, true);
}

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochTlsExtensionGuard();
  assert.deepEqual(g.noteMessage({}), { admitted: true, disabled: true });
  assert.deepEqual(g.noteMessage({ message: 'x', extensions: 'y' }),
    { admitted: true, disabled: true });
  assert.throws(() => g.reset(), /disabled/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.counters.messages, 0);
  assert.equal(s.counters.denials, 0);
});

test('constructor validation', () => {
  assert.throws(() => new EpochTlsExtensionGuard(null), TypeError);
  assert.throws(() => new EpochTlsExtensionGuard({ enabled: 1 }), TypeError);
  assert.throws(() => new EpochTlsExtensionGuard({ bogus: 1 }), TypeError);
  assert.throws(() => enabled({ maxExtensionsPerMessage: 3 }), TypeError);
  assert.throws(() => enabled({ maxExtensionsPerMessage: 65 }), TypeError);
  assert.throws(() => enabled({ maxGreasePerMessage: -1 }), TypeError);
  assert.throws(() => enabled({ maxSessionTickets: 0 }), TypeError);
  assert.throws(() => enabled({ maxSessionTickets: 1.5 }), TypeError);
  const s = enabled({ maxGreasePerMessage: 0 }).snapshot();
  assert.equal(s.maxExtensionsPerMessage, 32);
  assert.equal(s.maxGreasePerMessage, 0);
  assert.equal(s.maxSessionTickets, 8);
});

test('happy path: PSK + HRR + second hello to tickets', () => {
  const g = enabled();
  assert.equal(g.noteMessage({
    message: 'client-hello', extensions: ['grease', ...CH_PSK],
  }).admitted, true);
  assert.equal(g.noteMessage({
    message: 'hello-retry-request',
    extensions: ['supported_versions', 'key_share', 'cookie'],
  }).admitted, true);
  // Second hello: key_share replaced (same name), cookie added,
  // early_data dropped, pre_shared_key still last.
  const ch2 = [...CH, 'cookie', 'psk_key_exchange_modes', 'pre_shared_key'];
  assert.equal(g.noteMessage({ message: 'client-hello', extensions: ch2 }).admitted, true);
  assert.equal(g.noteMessage({
    message: 'server-hello',
    extensions: ['supported_versions', 'key_share', 'pre_shared_key'],
  }).admitted, true);
  assert.equal(g.noteMessage({
    message: 'encrypted-extensions',
    extensions: ['server_name', 'alpn', 'quic_transport_parameters'],
  }).admitted, true);
  assert.equal(g.noteMessage({
    message: 'certificate-request',
    extensions: ['signature_algorithms', 'certificate_authorities', 'oid_filters'],
  }).admitted, true);
  assert.equal(g.noteMessage({
    message: 'certificate', extensions: [],
  }).admitted, true);
  assert.equal(g.noteMessage({
    message: 'new-session-ticket', extensions: ['early_data'],
  }).admitted, true);
  const s = g.snapshot();
  assert.equal(s.complete, true);
  assert.equal(s.clientHellos, 2);
  assert.equal(s.sessionTickets, 1);
  assert.equal(s.pskOffered, true);
  assert.equal(s.earlyDataOffered, false); // dropped in second hello
  assert.equal(s.counters.grease, 1);
  assert.equal(s.counters.denials, 0);
});

test('sequence denials are unmutated', () => {
  const g = enabled();
  const deny = (message, extensions, reason) => {
    const before = g.snapshot();
    assert.deepEqual(g.noteMessage({ message, extensions }),
      { admitted: false, reason }, `${message} ${reason}`);
    const after = g.snapshot();
    assert.equal(after.counters.denials, before.counters.denials + 1);
    assert.equal(after.counters.messages, before.counters.messages);
    assert.equal(after.offeredCount, before.offeredCount);
  };
  deny('server-hello', ['supported_versions', 'key_share'], 'client-hello-pending');
  deny('new-session-ticket', [], 'client-hello-pending');
  assert.equal(g.noteMessage({ message: 'client-hello', extensions: CH }).admitted, true);
  deny('client-hello', CH, 'message-out-of-order'); // second hello without HRR
  deny('encrypted-extensions', [], 'message-out-of-order'); // EE before SH
  deny('certificate', [], 'message-out-of-order');
  assert.equal(g.noteMessage({
    message: 'server-hello', extensions: ['supported_versions', 'key_share'],
  }).admitted, true);
  deny('hello-retry-request', ['supported_versions', 'cookie'], 'message-out-of-order');
  deny('server-hello', ['supported_versions', 'key_share'], 'message-out-of-order');
  deny('certificate-request', ['signature_algorithms'], 'message-out-of-order');
  assert.equal(g.noteMessage({ message: 'encrypted-extensions', extensions: [] }).admitted, true);
  deny('encrypted-extensions', [], 'message-out-of-order');
  assert.equal(g.noteMessage({ message: 'certificate', extensions: [] }).admitted, true);
  deny('certificate-request', ['signature_algorithms'], 'message-out-of-order');
  deny('certificate', [], 'message-out-of-order');
});

test('placement, duplicate, unknown, grease and count denials', () => {
  const g = enabled({ maxExtensionsPerMessage: 8, maxGreasePerMessage: 2 });
  const deny = (message, extensions, reason) => assert.deepEqual(
    g.noteMessage({ message, extensions }), { admitted: false, reason }, reason);
  deny('client-hello', [...CH, 'alpn', 'server_name'], 'too-many-extensions');
  deny('client-hello', [...CH, 'made_up_extension'], 'unknown-extension');
  deny('client-hello', [...CH, 'oid_filters'], 'extension-not-allowed-in-message');
  deny('client-hello', [...CH.slice(0, 6), 'alpn'], 'duplicate-extension');
  deny('client-hello', ['grease', 'grease', 'grease', ...CH.slice(0, 5)], 'grease-limit');
  // Grease duplicates within the cap are fine.
  assert.equal(g.noteMessage({
    message: 'client-hello', extensions: ['grease', 'grease', ...CH.slice(0, 6)],
  }).admitted, true);
  // GREASE / client-only extensions must never be selected back.
  deny('server-hello', ['supported_versions', 'key_share', 'grease'],
    'extension-not-allowed-in-message');
  deny('server-hello', ['supported_versions', 'psk_key_exchange_modes'],
    'extension-not-allowed-in-message');
});

test('unsolicited selections denied; certificate-request exempt', () => {
  const g = enabled();
  assert.equal(g.noteMessage({ message: 'client-hello', extensions: CH }).admitted, true);
  assert.deepEqual(g.noteMessage({
    message: 'server-hello',
    extensions: ['supported_versions', 'pre_shared_key'],
  }), { admitted: false, reason: 'unsolicited-extension' }); // PSK never offered
  assert.equal(g.noteMessage({
    message: 'server-hello', extensions: ['supported_versions', 'key_share'],
  }).admitted, true);
  assert.deepEqual(g.noteMessage({
    message: 'encrypted-extensions', extensions: ['record_size_limit'],
  }), { admitted: false, reason: 'unsolicited-extension' });
  assert.equal(g.noteMessage({ message: 'encrypted-extensions', extensions: [] }).admitted, true);
  // CR carries server requirements, not selections: oid_filters and
  // certificate_authorities were never offered, still admitted.
  assert.equal(g.noteMessage({
    message: 'certificate-request',
    extensions: ['signature_algorithms', 'oid_filters', 'certificate_authorities'],
  }).admitted, true);
  assert.deepEqual(g.noteMessage({
    message: 'certificate', extensions: ['status_request'],
  }), { admitted: false, reason: 'unsolicited-extension' });
  // NST early_data signals future 0-RTT use of the ticket, not
  // acceptance of this connection's offer: admitted unoffered.
  assert.equal(g.noteMessage({
    message: 'new-session-ticket', extensions: ['early_data'],
  }).admitted, true);
});

test('coherence denials: versions, PSK position/modes, early data, cookie', () => {
  const g = enabled();
  const deny = (extensions, reason) => assert.deepEqual(
    g.noteMessage({ message: 'client-hello', extensions }),
    { admitted: false, reason }, reason);
  deny(CH.filter((e) => e !== 'supported_versions'), 'supported-versions-missing');
  deny([...CH, 'psk_key_exchange_modes', 'pre_shared_key', 'record_size_limit'],
    'pre-shared-key-not-last');
  deny([...CH, 'pre_shared_key'], 'psk-modes-missing');
  deny([...CH, 'early_data'], 'early-data-without-psk');
  deny([...CH, 'cookie'], 'cookie-in-first-hello');
  assert.equal(g.noteMessage({ message: 'client-hello', extensions: CH_PSK }).admitted, true);
  assert.deepEqual(g.noteMessage({
    message: 'server-hello', extensions: ['key_share'],
  }), { admitted: false, reason: 'supported-versions-missing' });
  assert.deepEqual(g.noteMessage({
    message: 'server-hello', extensions: ['supported_versions'],
  }), { admitted: false, reason: 'server-hello-key-exchange-missing' });
  assert.deepEqual(g.noteMessage({
    message: 'hello-retry-request', extensions: ['supported_versions'],
  }), { admitted: false, reason: 'hello-retry-empty' });
});

test('second hello may only change cookie/key_share/early_data', () => {
  const g = enabled();
  assert.equal(g.noteMessage({ message: 'client-hello', extensions: CH_PSK }).admitted, true);
  assert.equal(g.noteMessage({
    message: 'hello-retry-request', extensions: ['supported_versions', 'cookie'],
  }).admitted, true);
  assert.deepEqual(g.noteMessage({
    message: 'client-hello', extensions: CH_PSK,
  }), { admitted: false, reason: 'early-data-in-second-hello' });
  const dropped = CH.filter((e) => e !== 'alpn')
    .concat(['cookie', 'psk_key_exchange_modes', 'pre_shared_key']);
  assert.deepEqual(g.noteMessage({ message: 'client-hello', extensions: dropped }),
    { admitted: false, reason: 'second-hello-extension-changed' });
  const added = [...CH, 'record_size_limit', 'cookie',
    'psk_key_exchange_modes', 'pre_shared_key'];
  assert.deepEqual(g.noteMessage({ message: 'client-hello', extensions: added }),
    { admitted: false, reason: 'second-hello-extension-changed' });
  const ok = [...CH, 'cookie', 'psk_key_exchange_modes', 'pre_shared_key'];
  assert.equal(g.noteMessage({ message: 'client-hello', extensions: ok }).admitted, true);
});

test('certificate-request needs signature_algorithms; ticket cap', () => {
  const g = enabled({ maxSessionTickets: 2 });
  toEe(g);
  assert.deepEqual(g.noteMessage({
    message: 'certificate-request', extensions: ['oid_filters'],
  }), { admitted: false, reason: 'signature-algorithms-missing' });
  assert.equal(g.noteMessage({ message: 'new-session-ticket', extensions: [] }).admitted, true);
  assert.equal(g.noteMessage({ message: 'new-session-ticket', extensions: [] }).admitted, true);
  assert.deepEqual(g.noteMessage({ message: 'new-session-ticket', extensions: [] }),
    { admitted: false, reason: 'session-ticket-limit' });
});

test('invalid shape throws unmutated; reset restores', () => {
  const g = enabled();
  toEe(g);
  const before = g.snapshot();
  for (const bad of [
    null, [], {}, { message: 'client-hello' },
    { message: 'client-hello', extensions: [], extra: 1 },
    { message: 'nope', extensions: [] },
    { message: 'client-hello', extensions: 'alpn' },
    { message: 'client-hello', extensions: ['ALPN'] },
    { message: 'client-hello', extensions: [42] },
    { message: 'client-hello', extensions: Array(129).fill('grease') },
  ]) {
    assert.throws(() => g.noteMessage(bad), TypeError, JSON.stringify(bad));
  }
  assert.deepEqual(g.snapshot(), before);
  g.reset();
  const s = g.snapshot();
  assert.equal(s.clientHellos, 0);
  assert.equal(s.counters.messages, 0);
  assert.equal(s.offeredCount, 0);
  assert.equal(g.noteMessage({ message: 'client-hello', extensions: CH }).admitted, true);
});

test('snapshot exposes counts/flags only', () => {
  const g = enabled();
  toEe(g, CH_PSK);
  const s = g.snapshot();
  assert.deepEqual(Object.keys(s).sort(), [
    'certificate', 'certificateRequest', 'clientHellos', 'complete', 'counters',
    'earlyDataOffered', 'enabled', 'encryptedExtensions', 'helloRetryRequest',
    'maxExtensionsPerMessage', 'maxGreasePerMessage', 'maxSessionTickets',
    'offeredCount', 'pskOffered', 'serverHello', 'sessionTickets',
  ]);
  assert.equal(JSON.stringify(s).includes('pre_shared_key'), false);
});

// --- Independent plain-object model (same spec, separate code) ---
const MODEL_PLACEMENT = {
  server_name: 'client-hello encrypted-extensions',
  supported_versions: 'client-hello server-hello hello-retry-request',
  supported_groups: 'client-hello encrypted-extensions',
  key_share: 'client-hello server-hello hello-retry-request',
  signature_algorithms: 'client-hello certificate-request',
  signature_algorithms_cert: 'client-hello certificate-request',
  alpn: 'client-hello encrypted-extensions',
  early_data: 'client-hello encrypted-extensions new-session-ticket',
  pre_shared_key: 'client-hello server-hello',
  psk_key_exchange_modes: 'client-hello',
  cookie: 'client-hello hello-retry-request',
  certificate_authorities: 'client-hello certificate-request',
  oid_filters: 'certificate-request',
  post_handshake_auth: 'client-hello',
  status_request: 'client-hello certificate-request certificate',
  signed_certificate_timestamp: 'client-hello certificate',
  record_size_limit: 'client-hello encrypted-extensions',
  quic_transport_parameters: 'client-hello encrypted-extensions',
  grease: 'client-hello',
};
function modelNew(cfg) {
  return {
    cfg, ch: 0, hrr: false, sh: false, ee: false, cr: false, cert: false,
    tickets: 0, offered: [], first: [], messages: 0, extensions: 0,
    grease: 0, denials: 0,
  };
}
function modelNote(m, message, exts) {
  const deny = (reason) => { m.denials += 1; return { admitted: false, reason }; };
  if (message !== 'client-hello' && m.ch === 0) return deny('client-hello-pending');
  const seqOk = {
    'client-hello': m.ch === 0 || (m.ch === 1 && m.hrr && !m.sh),
    'hello-retry-request': !m.hrr && !m.sh && m.ch === 1,
    'server-hello': !m.sh && !m.ee && !(m.hrr && m.ch < 2),
    'encrypted-extensions': m.sh && !m.ee,
    'certificate-request': m.ee && !m.cr && !m.cert,
    certificate: m.ee && !m.cert,
    'new-session-ticket': m.ee,
  }[message];
  if (!seqOk) return deny('message-out-of-order');
  if (message === 'new-session-ticket' && m.tickets >= m.cfg.maxSessionTickets) {
    return deny('session-ticket-limit');
  }
  if (exts.length > m.cfg.maxExtensionsPerMessage) return deny('too-many-extensions');
  if (exts.some((e) => !(e in MODEL_PLACEMENT))) return deny('unknown-extension');
  if (exts.some((e) => !MODEL_PLACEMENT[e].split(' ').includes(message))) {
    return deny('extension-not-allowed-in-message');
  }
  const named = exts.filter((e) => e !== 'grease');
  if (new Set(named).size !== named.length) return deny('duplicate-extension');
  const grease = exts.length - named.length;
  if (grease > m.cfg.maxGreasePerMessage) return deny('grease-limit');
  const set = new Set(named);
  if (['server-hello', 'hello-retry-request', 'encrypted-extensions',
    'certificate'].includes(message)) {
    for (const e of set) {
      if (message === 'hello-retry-request' && e === 'cookie') continue;
      if (!m.offered.includes(e)) return deny('unsolicited-extension');
    }
  }
  if (message === 'client-hello' && set.has('pre_shared_key')
      && exts[exts.length - 1] !== 'pre_shared_key') return deny('pre-shared-key-not-last');
  if (['client-hello', 'server-hello', 'hello-retry-request'].includes(message)
      && !set.has('supported_versions')) return deny('supported-versions-missing');
  if (message === 'client-hello' && set.has('pre_shared_key')
      && !set.has('psk_key_exchange_modes')) return deny('psk-modes-missing');
  if (message === 'client-hello' && set.has('early_data')
      && !set.has('pre_shared_key')) return deny('early-data-without-psk');
  if (message === 'client-hello' && m.ch === 1 && set.has('early_data')) {
    return deny('early-data-in-second-hello');
  }
  if (message === 'client-hello' && m.ch === 0 && set.has('cookie')) {
    return deny('cookie-in-first-hello');
  }
  if (message === 'client-hello' && m.ch === 1) {
    const mutable = ['cookie', 'key_share', 'early_data'];
    for (const e of new Set([...set, ...m.first])) {
      if (set.has(e) !== m.first.includes(e) && !mutable.includes(e)) {
        return deny('second-hello-extension-changed');
      }
    }
  }
  if (message === 'server-hello' && !set.has('key_share') && !set.has('pre_shared_key')) {
    return deny('server-hello-key-exchange-missing');
  }
  if (message === 'hello-retry-request' && !set.has('key_share') && !set.has('cookie')) {
    return deny('hello-retry-empty');
  }
  if (message === 'certificate-request' && !set.has('signature_algorithms')) {
    return deny('signature-algorithms-missing');
  }
  if (message === 'client-hello') {
    m.ch += 1;
    if (m.ch === 1) m.first = [...set];
    m.offered = [...set];
  } else if (message === 'hello-retry-request') m.hrr = true;
  else if (message === 'server-hello') m.sh = true;
  else if (message === 'encrypted-extensions') m.ee = true;
  else if (message === 'certificate-request') m.cr = true;
  else if (message === 'certificate') m.cert = true;
  else m.tickets += 1;
  m.messages += 1;
  m.extensions += exts.length;
  m.grease += grease;
  return { admitted: true, message, extensions: exts.length };
}
function modelSnapshot(m) {
  return {
    enabled: true,
    maxExtensionsPerMessage: m.cfg.maxExtensionsPerMessage,
    maxGreasePerMessage: m.cfg.maxGreasePerMessage,
    maxSessionTickets: m.cfg.maxSessionTickets,
    clientHellos: m.ch,
    helloRetryRequest: m.hrr,
    serverHello: m.sh,
    encryptedExtensions: m.ee,
    certificateRequest: m.cr,
    certificate: m.cert,
    sessionTickets: m.tickets,
    offeredCount: m.offered.length,
    pskOffered: m.offered.includes('pre_shared_key'),
    earlyDataOffered: m.offered.includes('early_data'),
    complete: m.ee,
    counters: {
      messages: m.messages, extensions: m.extensions,
      grease: m.grease, denials: m.denials,
    },
  };
}

test('seeded randomized model vs independent model', () => {
  const MESSAGES = ['client-hello', 'hello-retry-request', 'server-hello',
    'encrypted-extensions', 'certificate-request', 'certificate',
    'new-session-ticket'];
  const NAMES = [...Object.keys(MODEL_PLACEMENT), 'made_up_extension', 'tls13_only'];
  const PLAUSIBLE = [
    ['client-hello', CH], ['client-hello', CH_PSK],
    ['client-hello', ['grease', ...CH]],
    ['hello-retry-request', ['supported_versions', 'cookie']],
    ['hello-retry-request', ['supported_versions', 'key_share']],
    ['client-hello', [...CH, 'cookie']],
    ['client-hello', [...CH, 'cookie', 'psk_key_exchange_modes', 'pre_shared_key']],
    ['server-hello', ['supported_versions', 'key_share']],
    ['server-hello', ['supported_versions', 'pre_shared_key']],
    ['encrypted-extensions', ['server_name', 'alpn']],
    ['encrypted-extensions', []],
    ['certificate-request', ['signature_algorithms', 'oid_filters']],
    ['certificate', []],
    ['new-session-ticket', []],
    ['new-session-ticket', ['early_data']],
  ];
  let admitted = 0;
  const reasons = new Set();
  for (const cfg of [
    { maxExtensionsPerMessage: 32, maxGreasePerMessage: 4, maxSessionTickets: 8 },
    { maxExtensionsPerMessage: 8, maxGreasePerMessage: 1, maxSessionTickets: 2 },
  ]) {
    const g = enabled(cfg);
    let m = modelNew(cfg);
    let seed = 0x9e3779b9 ^ cfg.maxSessionTickets;
    const rnd = () => { // mulberry32
      seed = (seed + 0x6d2b79f5) >>> 0;
      let t = seed;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    for (let step = 0; step < 15000; step += 1) {
      if (rnd() < 0.02) { g.reset(); m = modelNew(cfg); continue; }
      let message; let extensions;
      if (rnd() < 0.55) {
        [message, extensions] = PLAUSIBLE[Math.floor(rnd() * PLAUSIBLE.length)];
        extensions = [...extensions];
        if (rnd() < 0.25 && extensions.length) { // mutate: drop/duplicate/add
          const i = Math.floor(rnd() * extensions.length);
          const kind = rnd();
          if (kind < 0.4) extensions.splice(i, 1);
          else if (kind < 0.7) extensions.splice(i, 0, extensions[i]);
          else extensions.push(NAMES[Math.floor(rnd() * NAMES.length)]);
        }
      } else {
        message = MESSAGES[Math.floor(rnd() * MESSAGES.length)];
        const n = Math.floor(rnd() * 12);
        extensions = Array.from({ length: n },
          () => NAMES[Math.floor(rnd() * NAMES.length)]);
      }
      const got = g.noteMessage({ message, extensions });
      const want = modelNote(m, message, extensions);
      assert.deepEqual(got, want, `step ${step} ${message} ${extensions}`);
      if (got.admitted) admitted += 1;
      else reasons.add(got.reason);
    }
    assert.deepEqual(g.snapshot(), modelSnapshot(m));
  }
  assert.ok(admitted > 1000, `admissions exercised: ${admitted}`);
  assert.ok(reasons.size >= 14, `denial reasons exercised: ${[...reasons]}`);
});
