
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochTicketAgeGuard } from '../src/epoch-ticket-age-guard.js';

const ok = { admitted: true, reason: null };
const no = (reason) => ({ admitted: false, reason });
const on = (extra = {}) => new EpochTicketAgeGuard({ enabled: true, ...extra });
const issued = (ticketLifetimeMs = 3600000, ticketAgeAdd = 1000) => ({
  ticketLifetimeMs,
  ticketAgeAdd,
});
// claimed age = (obfuscated - ageAdd) mod 2^32; default ageAdd 1000.
const hello = (claimedAgeMs, serverElapsedMs, earlyDataOffered = true) => ({
  obfuscatedTicketAge: (claimedAgeMs + 1000) >>> 0,
  serverElapsedMs,
  earlyDataOffered,
});
const decision = (accepted) => ({ accepted });

test('disabled by default: admits everything, records nothing, reset throws', () => {
  const g = new EpochTicketAgeGuard();
  assert.deepEqual(g.noteEarlyDataDecision(decision(true)), ok);
  assert.deepEqual(g.noteClientHello(hello(999999999, 999999999)), ok);
  assert.deepEqual(g.noteTicketIssued(issued(0)), ok);
  assert.deepEqual(g.noteTicketIssued(issued()), ok);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.admitted + s.denied, 0);
  assert.equal(s.ticketIssued, false);
  assert.equal(s.clientHelloSeen, false);
  assert.throws(() => g.reset(), /disabled/);
});

test('constructor validation', () => {
  for (const bad of [
    { enabled: 'yes' },
    { maxTicketLifetimeMs: 0 },
    { maxTicketLifetimeMs: 604800001 },
    { maxTicketLifetimeMs: 1.5 },
    { freshnessToleranceMs: -1 },
    { freshnessToleranceMs: 3600001 },
    { unknown: true },
    null,
    [],
  ]) {
    assert.throws(() => new EpochTicketAgeGuard(bad), TypeError);
  }
  assert.equal(on().snapshot().enabled, true);
});

test('happy paths: fresh accept, stale reject but PSK admitted, no offer', () => {
  let g = on();
  assert.deepEqual(g.noteTicketIssued(issued()), ok);
  assert.deepEqual(g.noteClientHello(hello(60000, 60500)), ok);
  assert.equal(g.snapshot().fresh, true);
  assert.deepEqual(g.noteEarlyDataDecision(decision(true)), ok);
  assert.equal(g.snapshot().earlyDataAccepted, true);

  // Replay-shaped: claimed age far behind server observation.
  // Hello admitted (PSK may serve 1-RTT), flagged not fresh,
  // early data must be rejected.
  g = on();
  g.noteTicketIssued(issued());
  assert.deepEqual(g.noteClientHello(hello(60000, 600000)), ok);
  assert.equal(g.snapshot().fresh, false);
  assert.deepEqual(
    g.noteEarlyDataDecision(decision(true)),
    no('early-data-accepted-when-not-fresh'),
  );
  assert.deepEqual(g.noteEarlyDataDecision(decision(false)), ok);
  assert.equal(g.snapshot().earlyDataAccepted, false);

  g = on();
  g.noteTicketIssued(issued());
  assert.deepEqual(g.noteClientHello(hello(1000, 1000, false)), ok);
  assert.deepEqual(g.noteEarlyDataDecision(decision(false)), ok);
});

test('tolerance and lifetime edges are exact', () => {
  // |claimed - elapsed| == tolerance is fresh; tolerance+1 is not.
  for (const [claimed, elapsed, fresh] of [
    [60000, 70000, true],
    [60000, 70001, false],
    [70000, 60000, true],
    [70001, 60000, false],
    [0, 0, true],
  ]) {
    const g = on();
    g.noteTicketIssued(issued());
    assert.deepEqual(g.noteClientHello(hello(claimed, elapsed)), ok);
    assert.equal(g.snapshot().fresh, fresh, `${claimed}/${elapsed}`);
  }
  // Age at lifetime-1 admitted; at lifetime denied, both sides.
  let g = on();
  g.noteTicketIssued(issued(3600000));
  assert.deepEqual(g.noteClientHello(hello(3599999, 3599999)), ok);
  g = on();
  g.noteTicketIssued(issued(3600000));
  assert.deepEqual(
    g.noteClientHello(hello(3600000, 1000)),
    no('ticket-age-exceeds-lifetime'),
  );
  g = on();
  g.noteTicketIssued(issued(3600000));
  assert.deepEqual(
    g.noteClientHello(hello(1000, 3600000)),
    no('ticket-expired-server-side'),
  );
  // Custom tolerance 0: only exact agreement is fresh.
  g = on({ freshnessToleranceMs: 0 });
  g.noteTicketIssued(issued());
  g.noteClientHello(hello(5000, 5001));
  assert.equal(g.snapshot().fresh, false);
});

test('modulo-2^32 wrap: de-obfuscation wraps, wrap cannot launder age', () => {
  const g = on();
  // ageAdd near 2^32: obfuscated wraps past zero.
  assert.deepEqual(g.noteTicketIssued(issued(3600000, 4294967000)), ok);
  const obfuscated = (60000 + 4294967000) >>> 0;
  assert.ok(obfuscated < 60000);
  assert.deepEqual(
    g.noteClientHello({
      obfuscatedTicketAge: obfuscated,
      serverElapsedMs: 60000,
      earlyDataOffered: true,
    }),
    ok,
  );
  assert.equal(g.snapshot().fresh, true);
  // A claim just under 2^32 ms (wrap-ambiguous old ticket) is
  // far past any allowed lifetime: denied, not read as young.
  const g2 = on();
  g2.noteTicketIssued(issued(604800000, 0));
  assert.deepEqual(
    g2.noteClientHello({
      obfuscatedTicketAge: 4294967295,
      serverElapsedMs: 1000,
      earlyDataOffered: true,
    }),
    no('ticket-age-exceeds-lifetime'),
  );
});

test('denial table: fail-closed, unmutated, denied events do not pin state', () => {
  const cases = [
    // [setup, event, reason, retryAfterDenial]
    [(g) => g.noteTicketIssued(issued()), (g) => g.noteTicketIssued(issued()), 'duplicate-ticket-issued', null],
    [() => {}, (g) => g.noteTicketIssued(issued(0)), 'ticket-lifetime-zero', (g) => g.noteTicketIssued(issued())],
    [() => {}, (g) => g.noteTicketIssued(issued(604800001)), 'ticket-lifetime-exceeds-max', (g) => g.noteTicketIssued(issued(604800000))],
    [() => {}, (g) => g.noteClientHello(hello(1, 1)), 'client-hello-before-ticket-issued', (g) => { g.noteTicketIssued(issued()); return g.noteClientHello(hello(1, 1)); }],
    [(g) => { g.noteTicketIssued(issued()); g.noteClientHello(hello(1, 1)); }, (g) => g.noteClientHello(hello(2, 2)), 'duplicate-client-hello', null],
    [(g) => g.noteTicketIssued(issued()), (g) => g.noteClientHello(hello(3600000, 1)), 'ticket-age-exceeds-lifetime', (g) => g.noteClientHello(hello(1, 1))],
    [(g) => g.noteTicketIssued(issued()), (g) => g.noteClientHello(hello(1, 3600000)), 'ticket-expired-server-side', (g) => g.noteClientHello(hello(1, 1))],
    [() => {}, (g) => g.noteEarlyDataDecision(decision(false)), 'early-data-decision-before-client-hello', (g) => { g.noteTicketIssued(issued()); g.noteClientHello(hello(1, 1)); return g.noteEarlyDataDecision(decision(false)); }],
    [(g) => { g.noteTicketIssued(issued()); g.noteClientHello(hello(1, 1)); g.noteEarlyDataDecision(decision(true)); }, (g) => g.noteEarlyDataDecision(decision(false)), 'duplicate-early-data-decision', null],
    [(g) => { g.noteTicketIssued(issued()); g.noteClientHello(hello(1, 1, false)); }, (g) => g.noteEarlyDataDecision(decision(true)), 'early-data-accepted-without-offer', (g) => g.noteEarlyDataDecision(decision(false))],
    [(g) => { g.noteTicketIssued(issued()); g.noteClientHello(hello(1, 999999)); }, (g) => g.noteEarlyDataDecision(decision(true)), 'early-data-accepted-when-not-fresh', (g) => g.noteEarlyDataDecision(decision(false))],
  ];
  for (const [setup, event, reason, retry] of cases) {
    const g = on();
    setup(g);
    const before = g.snapshot();
    assert.deepEqual(event(g), no(reason), reason);
    const after = g.snapshot();
    assert.deepEqual(
      { ...after, denied: before.denied },
      before,
      `${reason} mutated state`,
    );
    assert.equal(after.denied, before.denied + 1);
    if (retry) assert.deepEqual(retry(g), ok, `${reason} pinned state`);
  }
});

test('invalid shape throws unmutated, even when disabled; snapshot leaks no ages', () => {
  for (const g of [on(), new EpochTicketAgeGuard()]) {
    const before = g.snapshot();
    for (const bad of [
      () => g.noteTicketIssued({ ticketLifetimeMs: 1 }),
      () => g.noteTicketIssued({ ...issued(), extra: 1 }),
      () => g.noteTicketIssued(issued(-1)),
      () => g.noteTicketIssued(issued(1000, 4294967296)),
      () => g.noteTicketIssued(issued(1000, 1.5)),
      () => g.noteClientHello({ obfuscatedTicketAge: -1, serverElapsedMs: 0, earlyDataOffered: true }),
      () => g.noteClientHello({ obfuscatedTicketAge: 0, serverElapsedMs: 0, earlyDataOffered: 'yes' }),
      () => g.noteClientHello(null),
      () => g.noteEarlyDataDecision({ accepted: 1 }),
      () => g.noteEarlyDataDecision({}),
    ]) {
      assert.throws(bad, TypeError);
    }
    assert.deepEqual(g.snapshot(), before);
  }
  const g = on();
  g.noteTicketIssued(issued(3600000, 3735928559));
  g.noteClientHello({
    obfuscatedTicketAge: (60000 + 3735928559) >>> 0,
    serverElapsedMs: 60000,
    earlyDataOffered: true,
  });
  const s = g.snapshot();
  assert.deepEqual(Object.keys(s).sort(), [
    'admitted', 'clientHelloSeen', 'decisionSeen', 'denied',
    'earlyDataAccepted', 'earlyDataOffered', 'enabled', 'fresh',
    'ticketIssued',
  ]);
  assert.ok(!JSON.stringify(s).includes('3735928559'));
  assert.ok(!JSON.stringify(s).includes('60000'));
});

test('reset restores initial state and allows a fresh attempt', () => {
  const g = on();
  g.noteTicketIssued(issued());
  g.noteClientHello(hello(1, 999999));
  g.noteEarlyDataDecision(decision(true));
  g.reset();
  assert.deepEqual(g.snapshot(), on().snapshot());
  assert.deepEqual(g.noteTicketIssued(issued()), ok);
  assert.deepEqual(g.noteClientHello(hello(5000, 5000)), ok);
  assert.deepEqual(g.noteEarlyDataDecision(decision(true)), ok);
});

// Independent model of the same contract, written from the
// spec rather than the implementation's structure.
function makeModel(cfg) {
  return {
    cfg, ticket: null, helloSeen: false, offered: false, fresh: false,
    decisionSeen: false, accepted: false, admitted: 0, denied: 0,
  };
}
function modelStep(m, ev) {
  const deny = (reason) => { m.denied += 1; return no(reason); };
  const admit = () => { m.admitted += 1; return ok; };
  if (ev.kind === 'issued') {
    if (m.ticket) return deny('duplicate-ticket-issued');
    if (ev.lifetime === 0) return deny('ticket-lifetime-zero');
    if (ev.lifetime > m.cfg.maxTicketLifetimeMs) return deny('ticket-lifetime-exceeds-max');
    m.ticket = { lifetime: ev.lifetime, ageAdd: ev.ageAdd };
    return admit();
  }
  if (ev.kind === 'hello') {
    if (!m.ticket) return deny('client-hello-before-ticket-issued');
    if (m.helloSeen) return deny('duplicate-client-hello');
    let claimed = ev.obfuscated - m.ticket.ageAdd;
    claimed %= 4294967296;
    if (claimed < 0) claimed += 4294967296;
    if (claimed >= m.ticket.lifetime) return deny('ticket-age-exceeds-lifetime');
    if (ev.elapsed >= m.ticket.lifetime) return deny('ticket-expired-server-side');
    m.helloSeen = true;
    m.offered = ev.offered;
    m.fresh = Math.abs(claimed - ev.elapsed) <= m.cfg.freshnessToleranceMs;
    return admit();
  }
  if (!m.helloSeen) return deny('early-data-decision-before-client-hello');
  if (m.decisionSeen) return deny('duplicate-early-data-decision');
  if (ev.accepted && !m.offered) return deny('early-data-accepted-without-offer');
  if (ev.accepted && !m.fresh) return deny('early-data-accepted-when-not-fresh');
  m.decisionSeen = true;
  m.accepted = ev.accepted;
  return admit();
}
function modelSnapshot(m) {
  return {
    enabled: true,
    admitted: m.admitted,
    denied: m.denied,
    ticketIssued: m.ticket !== null,
    clientHelloSeen: m.helloSeen,
    earlyDataOffered: m.offered,
    fresh: m.helloSeen && m.fresh,
    decisionSeen: m.decisionSeen,
    earlyDataAccepted: m.decisionSeen && m.accepted,
  };
}

test('seeded randomized model vs independent model', () => {
  let seed = 0x97e97;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 4294967296;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const configs = [
    { maxTicketLifetimeMs: 604800000, freshnessToleranceMs: 10000 },
    { maxTicketLifetimeMs: 3600000, freshnessToleranceMs: 0 },
    { maxTicketLifetimeMs: 60000, freshnessToleranceMs: 500 },
  ];
  const lifetimes = [0, 1, 60000, 3600000, 604800000, 604800001, 4294967295];
  const ages = [0, 1, 500, 59999, 60000, 70000, 3599999, 3600000, 604800000, 4294967295];
  let steps = 0;
  for (let round = 0; round < 400; round += 1) {
    const cfg = pick(configs);
    const g = on(cfg);
    const m = makeModel(cfg);
    for (let i = 0; i < 60; i += 1) {
      const kind = pick(['issued', 'hello', 'hello', 'decision', 'decision']);
      let ev;
      let got;
      if (kind === 'issued') {
        ev = { kind, lifetime: pick(lifetimes), ageAdd: pick([0, 1000, 4294967000, 3735928559]) };
        got = g.noteTicketIssued({ ticketLifetimeMs: ev.lifetime, ticketAgeAdd: ev.ageAdd });
      } else if (kind === 'hello') {
        const claimed = pick(ages);
        const ageAdd = m.ticket ? m.ticket.ageAdd : 1000;
        ev = {
          kind,
          obfuscated: (claimed + ageAdd) >>> 0,
          elapsed: pick(ages),
          offered: rnd() < 0.7,
        };
        got = g.noteClientHello({
          obfuscatedTicketAge: ev.obfuscated,
          serverElapsedMs: ev.elapsed,
          earlyDataOffered: ev.offered,
        });
      } else {
        ev = { kind, accepted: rnd() < 0.5 };
        got = g.noteEarlyDataDecision({ accepted: ev.accepted });
      }
      assert.deepEqual(got, modelStep(m, ev), `round ${round} step ${i} ${JSON.stringify(ev)}`);
      assert.deepEqual(g.snapshot(), modelSnapshot(m), `snapshot round ${round} step ${i}`);
      steps += 1;
    }
  }
  assert.equal(steps, 24000);
});
