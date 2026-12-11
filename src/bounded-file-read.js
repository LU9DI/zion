import { open } from 'node:fs/promises';
import { constants as fsConstants } from 'node:fs';

/**
 * Reads a regular file with a hard byte ceiling enforced before and during
 * the read (B5): the size is checked from fstat on the opened handle, and at
 * most maxBytes + 1 bytes are ever pulled into memory, so a planted,
 * corrupted or concurrently growing file cannot force an unbounded
 * allocation before the caller gets to validate it. Symlinks are not
 * followed where the platform supports O_NOFOLLOW, unless the caller opts
 * out to preserve an existing symlinked-data-file deployment.
 */
export async function readBoundedFile(filePath, maxBytes, { noFollow: refuseSymlink = true } = {}) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new TypeError('Invalid bounded read ceiling');
  const noFollow = refuseSymlink ? (fsConstants.O_NOFOLLOW ?? 0) : 0;
  const handle = await open(filePath, fsConstants.O_RDONLY | noFollow);
  try {
    const info = await handle.stat();
    if (!info.isFile()) throw new Error('Bounded read target is not a regular file');
    if (info.size > maxBytes) {
      const error = new Error(`File exceeds the ${maxBytes}-byte read ceiling`);
      error.code = 'REA_FILE_TOO_LARGE';
      throw error;
    }
    const chunks = [];
    let total = 0;
    for (;;) {
      const buffer = Buffer.alloc(Math.min(64 * 1024, maxBytes + 1 - total));
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        const error = new Error(`File exceeds the ${maxBytes}-byte read ceiling`);
        error.code = 'REA_FILE_TOO_LARGE';
        throw error;
      }
      chunks.push(buffer.subarray(0, bytesRead));
    }
    return Buffer.concat(chunks, total);
  } finally { await handle.close(); }
}
