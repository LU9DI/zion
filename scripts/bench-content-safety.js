// Reproducible ms/MB cost of content-safety inspection per format
// (optimization cycle 3). Usage: node scripts/bench-content-safety.js
import { inspectContent } from '../src/content-safety.js';
import { SafetyDecisionCache } from '../src/content-safety-decision-cache.js';

function storedZip(entries) {
  const parts = []; const central = []; let off = 0;
  for (const [name, data] of entries) {
    const n = Buffer.from(name); const h = Buffer.alloc(30);
    h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(20, 4);
    h.writeUInt32LE(data.length, 18); h.writeUInt32LE(data.length, 22);
    h.writeUInt16LE(n.length, 26); parts.push(h, n, data);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6);
    c.writeUInt32LE(data.length, 20); c.writeUInt32LE(data.length, 24);
    c.writeUInt16LE(n.length, 28); c.writeUInt32LE(off, 42);
    central.push(c, n); off += 30 + n.length + data.length;
  }
  const cd = Buffer.concat(central); const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return Buffer.concat([...parts, cd, end]);
}

const zip = storedZip(Array.from({ length: 200 },
  (_, i) => [`f${i}.txt`, Buffer.alloc(5120, 97)]));
const cache = new SafetyDecisionCache();
const cases = [
  ['text-1MB', Buffer.from('hello world '.repeat(90_000)), {}],
  ['binary-1MB', Buffer.alloc(1024 * 1024, 7), {}],
  ['zip-200x5KB', zip, {}],
  ['zip-200x5KB-interior', zip, { containerInteriorScan: true }],
  ['zip-interior-cached', zip, { containerInteriorScan: true }, true],
];
for (const [name, buf, options, cached] of cases) {
  const times = []; let result;
  for (let i = 0; i < 30; i++) {
    const t = performance.now();
    result = cached ? cache.inspect(buf, options) : inspectContent(buf, options);
    times.push(performance.now() - t);
  }
  times.sort((a, b) => a - b);
  const median = times[15]; const p95 = times[Math.floor(times.length * 0.95)];
  console.log(`${name} bytes=${buf.length} type=${result.detectedType} ` +
    `findings=[${result.findings}] medianMs=${median.toFixed(3)} ` +
    `p95Ms=${p95.toFixed(3)} msPerMB=${(median / (buf.length / 1048576)).toFixed(3)}`);
}
