#!/usr/bin/env node
// Local 3-node rig measurement (docs/rig-3-hosts.md). JSON report,
// exit 1 when any gate fails. Loopback only, nothing public binds.
import { runRigBench } from '../src/rig-bench.js';
try {
  const report = await runRigBench();
  console.log(JSON.stringify(report, null, 2));
  process.exit(report.ok ? 0 : 1);
} catch (error) {
  console.error(`rig bench failed: ${error?.message ?? error}`);
  process.exit(1);
}
