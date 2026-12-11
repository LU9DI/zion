#!/usr/bin/env node
import { createHash, createPrivateKey, sign } from 'node:crypto';
import { constants as fsConstants, createReadStream } from 'node:fs';
import { link, lstat, open, unlink } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import path from 'node:path';

const canonical = value => {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') { if (!Number.isSafeInteger(value) || value < 0) throw new TypeError('Manifest numbers must be safe non-negative integers'); return JSON.stringify(value); }
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object' && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  throw new TypeError('Unsupported manifest value');
};
const fail = message => { console.error(message); process.exitCode = 1; };
async function readBoundedRegularFile(path, maxBytes) {
  const handle = await open(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > maxBytes) throw new Error('input must be a bounded regular non-symlink file');
    const chunks = [];
    let total = 0;
    for (;;) {
      const buffer = Buffer.alloc(Math.min(64 * 1024, maxBytes + 1 - total));
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) throw new Error('input exceeds size limit');
      chunks.push(buffer.subarray(0, bytesRead));
    }
    return Buffer.concat(chunks, total);
  } finally { await handle.close(); }
}
async function hashRegularFileNoFollow(path) {
  const handle = await open(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) throw new Error('release file must be a regular non-symlink file');
  } finally { await handle.close(); }
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

const [releaseVersion, ...paths] = process.argv.slice(2);
const keyPath = process.env.ZION_RELEASE_SIGNING_KEY;
if (!releaseVersion || releaseVersion.length > 128 || paths.length === 0 || paths.length > 5000 || !keyPath) {
  fail('Usage: ZION_RELEASE_SIGNING_KEY=/offline/key.pem node scripts/create-release-manifest.js <version> <relative-file>...');
} else {
  try {
    const privateKey = createPrivateKey(await readBoundedRegularFile(keyPath, 64 * 1024));
    if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('Release signing key must be Ed25519');
    const seen = new Set();
    const files = [];
    for (const relative of paths) {
      if (relative.length > 1024 || path.isAbsolute(relative) || relative.includes('\\') || relative.split('/').some(part => !part || part === '.' || part === '..') || seen.has(relative)) throw new Error(`Unsafe or duplicate release path: ${relative}`);
      seen.add(relative);
      // Reject symlinked parents as well as a symlinked final component:
      // the signed manifest must describe bytes inside the release tree.
      let current = process.cwd();
      for (const part of relative.split('/')) {
        current = path.join(current, part);
        if ((await lstat(current)).isSymbolicLink()) throw new Error(`Unsafe or duplicate release path: ${relative}`);
      }
      files.push({ path: relative, sha256: await hashRegularFileNoFollow(path.resolve(process.cwd(), relative)) });
    }
    files.sort((a, b) => a.path.localeCompare(b.path));
    const core = { version: 1, releaseVersion, files };
    const signature = sign(null, Buffer.from(canonical(core)), privateKey).toString('base64');
    const manifestPath = path.resolve(process.cwd(), 'zion-release-manifest.json');
    const tempPath = `${manifestPath}.${randomUUID()}.tmp`;
    const handle = await open(tempPath, 'wx', 0o600);
    try {
      await handle.writeFile(`${JSON.stringify({ ...core, signature }, null, 2)}\n`);
      await handle.sync();
    } finally { await handle.close(); }
    try {
      // No-replace commit: never silently overwrite an existing signed manifest.
      await link(tempPath, manifestPath);
    } finally { await unlink(tempPath).catch(() => {}); }
    console.log(`Wrote signed manifest for ${files.length} files: zion-release-manifest.json`);
    console.log('Keep the private key offline; provision the matching public key independently and pin it in deployment configuration.');
  } catch (error) { fail(`Unable to create release manifest: ${error.message}`); }
}
