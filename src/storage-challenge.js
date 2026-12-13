import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

const HASH = /^[a-f0-9]{64}$/;
// Strict v1 wire conformance (docs/WHITEPAPER.md section 12 and Fase D
// storage proofs; AUDIT_CURRENT_ZION P2-17): closed field sets for
// commitment/challenge/response/sample/proof-step, internally consistent
// commitment geometry, and canonical base64 sample bytes.
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const COMMITMENT_FIELDS = ['version', 'root', 'byteLength', 'leafSize', 'leafCount'];
const CHALLENGE_FIELDS = ['version', 'challengeId', 'root', 'byteLength', 'leafSize', 'leafCount', 'indices'];
function validGeometry({ byteLength, leafSize, leafCount }) {
  return Number.isSafeInteger(byteLength) && byteLength >= 1 &&
    Number.isSafeInteger(leafSize) && leafSize >= 256 && leafSize <= 65536 &&
    Number.isSafeInteger(leafCount) && leafCount === Math.ceil(byteLength / leafSize);
}
function validChallengeShape(challenge) {
  return exactFields(challenge, CHALLENGE_FIELDS) && challenge.version === 1 &&
    typeof challenge.challengeId === 'string' && /^[a-f0-9]{32}$/.test(challenge.challengeId) &&
    HASH.test(challenge.root ?? '') && validGeometry(challenge) &&
    Array.isArray(challenge.indices) && challenge.indices.length >= 1 && challenge.indices.length <= 16 &&
    new Set(challenge.indices).size === challenge.indices.length &&
    challenge.indices.every(index => Number.isSafeInteger(index) && index >= 0 && index < challenge.leafCount);
}
/** Closed v1 challenge shape, shared by wire verification and durable audit state. */
export function validStorageChallengeShape(challenge) { return validChallengeShape(challenge); }
const sha = b => createHash('sha256').update(b).digest();
const hex = b => b.toString('hex');
const leafHash = (index, bytes) => sha(Buffer.concat([Buffer.from([0]), Buffer.from(String(index)), Buffer.from([0]), bytes]));
const parentHash = (left, right) => sha(Buffer.concat([Buffer.from([1]), left, right]));
function treeFor(data, leafSize) {
  if (!Buffer.isBuffer(data) || data.length < 1) throw new TypeError('data must be a non-empty Buffer');
  if (!Number.isSafeInteger(leafSize) || leafSize < 256 || leafSize > 64 * 1024) throw new RangeError('leafSize must be 256..65536 bytes');
  const leaves = [];
  for (let offset=0, index=0; offset<data.length; offset+=leafSize,index++) leaves.push(leafHash(index,data.subarray(offset,Math.min(offset+leafSize,data.length))));
  const levels=[leaves];
  while(levels.at(-1).length>1) {
    const prev=levels.at(-1), next=[];
    for(let i=0;i<prev.length;i+=2) next.push(parentHash(prev[i],prev[i+1] ?? prev[i]));
    levels.push(next);
  }
  return { leaves, levels, root:hex(levels.at(-1)[0]) };
}
export function createStorageCommitment(data, options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !['leafSize'].includes(k))) {
    throw new TypeError('Unknown storage commitment option');
  }
  const { leafSize = 4096 } = options;
  const tree=treeFor(data,leafSize);
  return Object.freeze({ version:1, root:tree.root, byteLength:data.length, leafSize, leafCount:tree.leaves.length });
}
export function createStorageChallenge(options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !['commitment', 'sampleCount', 'challengeId'].includes(k))) {
    throw new TypeError('Unknown storage challenge option');
  }
  const { commitment, sampleCount = 3, challengeId = randomBytes(16).toString('hex') } = options;
  if (!exactFields(commitment, COMMITMENT_FIELDS) || commitment.version!==1 || !HASH.test(commitment.root ?? '') ||
      !validGeometry(commitment) ||
      !Number.isSafeInteger(sampleCount) || sampleCount<1 || sampleCount>16 ||
      typeof challengeId!=='string' || !/^[a-f0-9]{32}$/.test(challengeId)) throw new TypeError('Invalid storage challenge');
  const indices=new Set();
  const seed=randomBytes(32);
  let counter=0;
  while(indices.size<Math.min(sampleCount,commitment.leafCount)) {
    const n=sha(Buffer.concat([seed,Buffer.from(String(counter++)),Buffer.from(challengeId)]));
    indices.add(Number(n.readUInt32BE(0))%commitment.leafCount);
  }
  return Object.freeze({ version:1, challengeId, root:commitment.root, byteLength:commitment.byteLength, leafSize:commitment.leafSize,
    leafCount:commitment.leafCount, indices:Object.freeze([...indices].sort((a,b)=>a-b)) });
}
export function answerStorageChallenge(data, challenge) {
  if (!validChallengeShape(challenge)) throw new TypeError('Invalid storage challenge');
  const tree=treeFor(data,challenge.leafSize);
  if (tree.root!==challenge.root || data.length!==challenge.byteLength || tree.leaves.length!==challenge.leafCount) throw Object.assign(new Error('Stored data does not match commitment'),{code:'ZION_STORAGE_COMMITMENT_MISMATCH'});
  const samples=challenge.indices.map(index=>{
    if(!Number.isSafeInteger(index)||index<0||index>=tree.leaves.length) throw new TypeError('Invalid sample index');
    let position=index;
    const proof=[];
    for(let level=0;level<tree.levels.length-1;level++){
      const nodes=tree.levels[level], sibling=position^1;
      proof.push({ side:(position%2===0?'right':'left'), hash:hex(nodes[sibling] ?? nodes[position]) });
      position=Math.floor(position/2);
    }
    const start=index*challenge.leafSize;
    return Object.freeze({ index, bytes:data.subarray(start,Math.min(start+challenge.leafSize,data.length)).toString('base64'), proof:Object.freeze(proof) });
  });
  return Object.freeze({ version:1, challengeId:challenge.challengeId, root:challenge.root, samples:Object.freeze(samples) });
}
export function verifyStorageChallengeResponse(options = {}) {
  const fail=reason=>({ok:false,reason});
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !['challenge', 'response', 'maxResponseBytes'].includes(k))) {
    return fail('challenge-option-unknown');
  }
  const { challenge, response, maxResponseBytes = 1_100_000 } = options;
  if(!validChallengeShape(challenge)||!exactFields(response,['version','challengeId','root','samples'])||
    response.version!==1||response.challengeId!==challenge.challengeId||
    response.root!==challenge.root||!Array.isArray(response.samples)||
    !Number.isSafeInteger(maxResponseBytes)||maxResponseBytes<1||
    response.samples.length!==challenge.indices.length) return fail('challenge-mismatch');
  // Exact proof-depth ceiling before any hashing: a valid proof has
  // ceil(log2(leafCount)) steps, and proof steps are not counted by
  // maxResponseBytes, so a padded peer-supplied proof is a CPU DoS.
  let proofDepth=0;
  for(let levelCount=challenge.leafCount;levelCount>1;levelCount=Math.ceil(levelCount/2))proofDepth++;
  let total=0;
  const seen=new Set();
  for(const sample of response.samples){
    if(!exactFields(sample,['index','bytes','proof'])||!Number.isSafeInteger(sample.index)||!challenge.indices.includes(sample.index)||seen.has(sample.index)||typeof sample.bytes!=='string'||!Array.isArray(sample.proof))return fail('invalid-sample');
    if(sample.proof.length!==proofDepth)return fail('invalid-merkle-proof');
    seen.add(sample.index);
    const bytes=Buffer.from(sample.bytes,'base64');
    if(bytes.toString('base64')!==sample.bytes)return fail('invalid-sample-bytes');
    total+=bytes.length;
    if(total>maxResponseBytes)return fail('response-too-large');
    const expectedLength=sample.index===challenge.leafCount-1 ? challenge.byteLength-sample.index*challenge.leafSize : challenge.leafSize;
    if(bytes.length!==expectedLength)return fail('sample-length-mismatch');
    let hash=leafHash(sample.index,bytes);
    let position=sample.index;
    let levelCount=challenge.leafCount;
    for(const step of sample.proof){
      if(!exactFields(step,['side','hash'])||!['left','right'].includes(step.side)||!HASH.test(step.hash??''))return fail('invalid-merkle-proof');
      const sibling=Buffer.from(step.hash,'hex');
      if(step.side===(position%2===0?'left':'right'))return fail('invalid-merkle-direction');
      hash=step.side==='left'?parentHash(sibling,hash):parentHash(hash,sibling);
      position=Math.floor(position/2);levelCount=Math.ceil(levelCount/2);
    }
    if(levelCount!==1||!timingSafeEqual(hash,Buffer.from(challenge.root,'hex')))return fail('merkle-root-mismatch');
  }
  if(seen.size!==challenge.indices.length)return fail('missing-samples');
  return Object.freeze({ok:true,verifiedSamples:seen.size,challengeId:challenge.challengeId});
}
