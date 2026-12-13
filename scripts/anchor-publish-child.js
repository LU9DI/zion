import { PersistentFileNotificationAnchorAdapter } from '../src/notification-recovery-file-anchor-adapter.js';

const args = process.argv.slice(2);
const [anchorPath, encodedCheckpoint, timeoutText = '3000'] = args;
// Strict ASCII decimal: Number() would also accept "0x10", "1e3", "+3000".
const timeoutMs = /^(0|[1-9]\d*)$/.test(timeoutText) ? Number(timeoutText) : Number.NaN;
let checkpoint = null;
try {
  if (typeof encodedCheckpoint === 'string' && encodedCheckpoint.length > 0 && encodedCheckpoint.length <= 8192) {
    const bytes = Buffer.from(encodedCheckpoint, 'base64');
    if (bytes.length > 0 && bytes.length <= 4096 && bytes.toString('base64') === encodedCheckpoint) {
      checkpoint = JSON.parse(bytes.toString('utf8'));
    }
  }
} catch { checkpoint = null; }
if (args.length < 2 || args.length > 3 || typeof anchorPath !== 'string' || !anchorPath || anchorPath.length > 4096 ||
    !checkpoint || typeof checkpoint !== 'object' || Array.isArray(checkpoint) ||
    !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60_000) {
  process.stderr.write('Usage: anchor-publish-child.js <anchorPath> <checkpoint-base64> [timeoutMs]\n');
  process.exit(2);
}
const adapter = new PersistentFileNotificationAnchorAdapter({ anchorPath, lockTimeoutMs: timeoutMs, retryIntervalMs: 5 });
try {
  const result = await adapter.publish(checkpoint);
  process.stdout.write(JSON.stringify({ ok: true, result }) + '\n');
} catch (error) {
  process.stdout.write(JSON.stringify({
    ok: false,
    code: typeof error?.code === 'string' ? error.code.slice(0, 128) : 'UNKNOWN',
    message: typeof error?.message === 'string' ? error.message.slice(0, 512) : 'anchor publish failed',
  }) + '\n');
  process.exitCode = 1;
}
