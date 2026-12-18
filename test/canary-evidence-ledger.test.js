import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validateCanaryEvidenceLedger } from '../src/canary-evidence-ledger.js';
const good = () => Array.from({length:72},(_,h)=>({hour:h,controlOk:100,controlTotal:100,probeOk:100,probeTotal:100,cumulativeCostUsd:(h+1)*0.2,unauthenticatedAdmitted:0}));
test('complete 72h ledger passes',()=>{const r=validateCanaryEvidenceLedger(good(),30);assert.equal(r.ok,true,r.errors.join(';'));assert.equal(r.summary.worstRolling6h,1);});
test('gap/reorder/duplicate hour refuses',()=>{const a=good();a[10].hour=11;assert.equal(validateCanaryEvidenceLedger(a,30).ok,false);assert.equal(validateCanaryEvidenceLedger(good().slice(0,71),30).ok,false);});
test('cost decrease or above cap / cap above 60 refuses',()=>{const a=good();a[50].cumulativeCostUsd=1;assert.equal(validateCanaryEvidenceLedger(a,30).ok,false);assert.equal(validateCanaryEvidenceLedger(good(),10).ok,false);assert.equal(validateCanaryEvidenceLedger(good(),61).ok,false);});
test('rolling-6h dip below 0.99 refuses even if aggregate ok',()=>{const a=good();for(let h=30;h<36;h++){a[h].controlOk=97;}const r=validateCanaryEvidenceLedger(a,30);assert.equal(r.ok,false);assert.ok(r.summary.availability>0.99);});
test('unauthenticated / zero-attempt hour refuses; malformed no-throw',()=>{const a=good();a[3].unauthenticatedAdmitted=1;assert.equal(validateCanaryEvidenceLedger(a,30).ok,false);const b=good();b[3].probeTotal=0;b[3].probeOk=0;assert.equal(validateCanaryEvidenceLedger(b,30).ok,false);assert.equal(validateCanaryEvidenceLedger(null,30).ok,false);});
