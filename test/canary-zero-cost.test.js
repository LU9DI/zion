import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizeSessions, evaluateZeroCostCanary } from '../src/canary-zero-cost.js';

const H = 3600000;
test('accumulated windows are never inflated into continuous', () => {
  const sessions = Array.from({length: 15}, (_, i) => ({startMs: i*6*H, endMs: i*6*H + 5*H}));
  const s = summarizeSessions(sessions);
  assert.equal(s.accumulatedHours, 75);
  assert.equal(s.longestContinuousHours, 5);
  assert.equal(s.accumulated72h, true);
  assert.equal(s.continuous72h, false);
  assert.equal(s.claim, '72h-accumulated-in-windows-not-continuous');
});
test('continuous 72h only from one unbroken session', () => {
  const s = summarizeSessions([{startMs: 0, endMs: 72*H}]);
  assert.equal(s.claim, '72h-continuous');
});
test('blocking gates fail closed', () => {
  const base = {costBrl:0, cardUsed:false, cloudAccountCreated:false, distinctAsns:3,
    corruptedBytes:0, fragmentsSent:10, fragmentsRecovered:10,
    dropOrIpChangeDrills:2, dropOrIpChangeRecovered:2, unauthenticatedAdmitted:0,
    sessions:[{startMs:0,endMs:5*H}], claim:'below-72h', trafficBytes:26_000_000, trafficCapBytes:500_000_000, renderExistingWorkspace:true, newAccountCreated:false, hubSpokeDeclared:true};
  assert.equal(evaluateZeroCostCanary(base).pass, true);
  assert.equal(evaluateZeroCostCanary({...base, corruptedBytes:1}).pass, false);
  assert.equal(evaluateZeroCostCanary({...base, fragmentsRecovered:9}).pass, false);
  assert.equal(evaluateZeroCostCanary({...base, dropOrIpChangeRecovered:1}).pass, false);
  assert.equal(evaluateZeroCostCanary({...base, claim:'72h-continuous'}).pass, false);
  assert.equal(evaluateZeroCostCanary({...base, costBrl:1}).pass, false);
  assert.equal(evaluateZeroCostCanary({...base, trafficBytes:500_000_001}).pass, false);
  assert.equal(evaluateZeroCostCanary({...base, newAccountCreated:true}).pass, false);
  assert.equal(evaluateZeroCostCanary({...base, hubSpokeDeclared:false}).pass, false);
});
test('cloud-only 2-ASN declared topology passes restricted, 3-ASN claim does not', () => {
  const cloud = {costBrl:0, cardUsed:false, cloudAccountCreated:false, distinctAsns:2, expectedDistinctAsns:2,
    corruptedBytes:0, fragmentsSent:10, fragmentsRecovered:10,
    dropOrIpChangeDrills:1, dropOrIpChangeRecovered:1, unauthenticatedAdmitted:0,
    sessions:[{startMs:0,endMs:5*H}], claim:'below-72h', trafficBytes:1000, trafficCapBytes:500_000_000,
    renderExistingWorkspace:true, newAccountCreated:false, hubSpokeDeclared:true};
  assert.equal(evaluateZeroCostCanary(cloud).verdict, 'pass-with-restrictions');
  assert.equal(evaluateZeroCostCanary({...cloud, expectedDistinctAsns:3}).pass, false);
  assert.equal(evaluateZeroCostCanary({...cloud, dropOrIpChangeDrills:0, dropOrIpChangeRecovered:0}).pass, false);
});
