import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochAdmissionWaitlist }
  from '../src/epoch-admission-waitlist.js';

const peer = n => n.toString(16).padStart(64, '0');
const A = peer(1), B = peer(2), C = peer(3), D = peer(4);

function make(options = {}) {
  let at = 1000;
  const offered = [];
  const waitlist = new EpochAdmissionWaitlist({
    enabled: true, waitTtlMs: 60000, offerTtlMs: 10000,
    onOffer: id => offered.push(id), now: () => at, ...options });
  return { waitlist, offered, advance: ms => { at += ms; },
    set: v => { at = v; } };
}

test('disabled by default: enqueue rejects, actions throw', () => {
  const w = new EpochAdmissionWaitlist();
  assert.deepEqual(w.enqueue(A),
    { accepted: false, position: null, reason: 'disabled' });
  for (const fn of [() => w.offerNext(), () => w.claim(A),
      () => w.cancel(A), () => w.poll()]) {
    assert.throws(fn, /disabled/);
  }
  assert.equal(w.snapshot().waiting, 0);
  assert.equal(w.snapshot().stats.rejectedDisabled, 1);
});

test('constructor validation fails closed', () => {
  for (const options of [{ bogus: 1 }, { enabled: 'yes' },
      { maxWaiting: 0 }, { maxWaiting: 1025 },
      { waitTtlMs: 0 }, { offerTtlMs: Infinity },
      { onOffer: 1 }, { now: 1 }]) {
    assert.throws(() => new EpochAdmissionWaitlist(options),
      TypeError);
  }
  const { waitlist } = make();
  assert.throws(() => waitlist.enqueue('not-a-peer'), TypeError);
  assert.throws(() => waitlist.claim(null), TypeError);
});

test('FIFO order, offer to head only, claim by offered peer', () => {
  const { waitlist, offered } = make();
  assert.deepEqual(waitlist.enqueue(A),
    { accepted: true, position: 1, reason: null });
  assert.equal(waitlist.enqueue(B).position, 2);
  assert.equal(waitlist.enqueue(C).position, 3);
  assert.equal(waitlist.offerNext(), A);
  assert.deepEqual(offered, [A]);
  assert.deepEqual(waitlist.status(A),
    { state: 'offered', position: 1 });
  // A faster racer cannot steal the slot, and changes nothing.
  assert.equal(waitlist.claim(B), false);
  assert.equal(waitlist.status(A).state, 'offered');
  assert.equal(waitlist.claim(A), true);
  assert.deepEqual(waitlist.status(A),
    { state: 'absent', position: null });
  assert.equal(waitlist.offerNext(), B);
  assert.deepEqual(offered, [A, B]);
});

test('one outstanding offer: offerNext idempotent, no extension',
  () => {
    const { waitlist, offered, advance } = make();
    waitlist.enqueue(A); waitlist.enqueue(B);
    assert.equal(waitlist.offerNext(), A);
    advance(9000);
    assert.equal(waitlist.offerNext(), A);
    assert.deepEqual(offered, [A]); // onOffer never refires
    advance(1000); // original offer deadline, not extended
    assert.equal(waitlist.claim(A), false);
    assert.equal(waitlist.status(A).state, 'absent');
    // Head unpinned: the next waiter can be offered.
    assert.equal(waitlist.offerNext(), B);
  });

test('duplicate enqueue keeps position and original expiry', () => {
  const { waitlist, advance } = make();
  waitlist.enqueue(A);
  advance(30000);
  waitlist.enqueue(B);
  advance(20000);
  assert.deepEqual(waitlist.enqueue(A),
    { accepted: true, position: 1, reason: 'duplicate' });
  advance(10000); // A's original wait TTL, not refreshed
  assert.equal(waitlist.status(A).state, 'absent');
  assert.equal(waitlist.status(B).position, 1);
  assert.equal(waitlist.snapshot().stats.duplicates, 1);
});

test('waiters expire lazily; expired head does not block offer',
  () => {
    const { waitlist, advance } = make();
    waitlist.enqueue(A);
    advance(30000);
    waitlist.enqueue(B);
    advance(30000); // A expired, B has 30 s left
    assert.equal(waitlist.offerNext(), B);
    const snap = waitlist.poll();
    assert.equal(snap.stats.expiredWaiting, 1);
    assert.equal(snap.offered, 1);
    assert.equal(snap.waiting, 0);
  });

test('offer deadline governs once offered, past wait TTL', () => {
  const { waitlist, advance } = make();
  waitlist.enqueue(A);
  advance(59000);
  assert.equal(waitlist.offerNext(), A);
  advance(9000); // past wait TTL, inside offer window
  assert.equal(waitlist.claim(A), true);
});

test('full waitlist fails closed without evicting waiters', () => {
  const { waitlist } = make({ maxWaiting: 2 });
  waitlist.enqueue(A); waitlist.enqueue(B);
  assert.deepEqual(waitlist.enqueue(C),
    { accepted: false, position: null, reason: 'full' });
  assert.equal(waitlist.status(A).position, 1);
  assert.equal(waitlist.snapshot().stats.rejectedFull, 1);
  // A claim frees queue space again.
  waitlist.offerNext(); waitlist.claim(A);
  assert.equal(waitlist.enqueue(C).accepted, true);
});

test('cancel removes waiting/offered, never auto-offers', () => {
  const { waitlist, offered } = make();
  waitlist.enqueue(A); waitlist.enqueue(B);
  waitlist.offerNext();
  assert.equal(waitlist.cancel(A), true);
  assert.deepEqual(offered, [A]); // B not auto-offered
  assert.equal(waitlist.status(B).state, 'waiting');
  assert.equal(waitlist.cancel(D), false);
  assert.equal(waitlist.offerNext(), B);
  assert.equal(waitlist.cancel(B), true);
  assert.equal(waitlist.offerNext(), null);
});

test('unknown peers create no state; snapshot has no peer IDs',
  () => {
    const { waitlist } = make();
    assert.deepEqual(waitlist.status(D),
      { state: 'absent', position: null });
    assert.equal(waitlist.claim(D), false);
    waitlist.enqueue(A);
    const snap = waitlist.snapshot();
    assert.equal(JSON.stringify(snap).includes(A), false);
    assert.equal(snap.waiting, 1);
    assert.ok(Object.isFrozen(snap));
    assert.ok(Object.isFrozen(snap.stats));
  });

test('backwards clock neither expires nor extends entries', () => {
  const { waitlist, advance, set } = make();
  waitlist.enqueue(A);
  advance(50000);
  waitlist.poll(); // record max-seen clock
  set(0); // clock rewinds: time freezes at max seen
  assert.equal(waitlist.status(A).state, 'waiting');
  advance(10000); // still below max seen + remaining TTL
  assert.equal(waitlist.status(A).state, 'waiting');
  set(1000 + 60000);
  assert.equal(waitlist.status(A).state, 'absent');
});

test('invalid clock fails closed and parks nobody', () => {
  const { waitlist, set } = make();
  set(NaN);
  assert.throws(() => waitlist.enqueue(A), /invalid clock/);
  assert.throws(() => waitlist.offerNext(), /invalid clock/);
  assert.throws(() => waitlist.claim(A), /invalid clock/);
  assert.equal(waitlist.snapshot().waiting, 0);
});

test('onOffer error propagates after commit, offer stands', () => {
  let calls = 0;
  const { waitlist } = make({ onOffer: () => {
    calls++; throw new Error('composer boom'); } });
  waitlist.enqueue(A); waitlist.enqueue(B);
  assert.throws(() => waitlist.offerNext(), /composer boom/);
  assert.equal(waitlist.status(A).state, 'offered');
  assert.equal(waitlist.offerNext(), A); // no refire
  assert.equal(calls, 1);
  assert.equal(waitlist.claim(A), true);
  assert.equal(waitlist.snapshot().stats.callbackErrors, 1);
});

test('enqueue during outstanding offer joins the tail', () => {
  const { waitlist } = make();
  waitlist.enqueue(A);
  waitlist.offerNext();
  assert.equal(waitlist.enqueue(B).position, 2);
  assert.equal(waitlist.claim(A), true);
  assert.equal(waitlist.offerNext(), B);
  assert.equal(waitlist.claim(B), true);
  const { stats } = waitlist.snapshot();
  assert.equal(stats.enqueued, 2);
  assert.equal(stats.offers, 2);
  assert.equal(stats.claims, 2);
});
