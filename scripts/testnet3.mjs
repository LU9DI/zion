#!/usr/bin/env node
// CLI for the testnet3 harness (docs/testnet3-harness.md). Prints the
// JSON report; exit 1 when any gate fails. Local processes only --
// nothing binds or dials a public address.
import { runTestnet3Harness } from '../src/testnet3-harness.js';

const intArg = (name, fallback) => {
  const raw = process.argv.find(a => a.startsWith(`--${name}=`));
  if (!raw) return fallback;
  const value = Number(raw.slice(name.length + 3));
  if (!Number.isSafeInteger(value) || value < 1 || value > 10_000) {
    console.error(`--${name} must be an integer in 1..10000`);
    process.exit(2);
  }
  return value;
};

try {
  const report = await runTestnet3Harness({
    handshakeRounds: intArg('handshake-rounds', 5),
    directMessages: intArg('direct-messages', 30),
    relayMessages: intArg('relay-messages', 30),
    payloadBytes: intArg('payload-bytes', 1024),
    soakEpochs: intArg('soak-epochs', 72),
  });
  console.log(JSON.stringify(report, null, 2));
  process.exit(report.ok ? 0 : 1);
} catch (error) {
  console.error(`testnet3 harness failed: ${error?.message ?? error}`);
  process.exit(1);
}
