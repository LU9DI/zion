import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { LinuxCgroupV2Adapter, getEnforcementStatus } from '../src/os-enforcement.js';
import { ResourceGovernor } from '../src/resource-governor.js';

const healthy = { telemetryHealthy: true, cpuPercent: 5, memoryPressure: 0.1, diskBusy: 0.1, networkBusy: 0.1, temperatureC: 40, onBattery: false, userActive: false };

function fakeFs(controllers = 'cpu memory pids') {
  const files = new Map([['/virtual/cgroup.controllers', controllers]]);
  const dirs = new Set(['/virtual']);
  return {
    files,
    async access(p) { if (!files.has(p) && !dirs.has(p)) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }); },
    async readFile(p) { if (!files.has(p)) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }); return files.get(p); },
    async mkdir(p) {
      if (dirs.has(p)) throw Object.assign(new Error('EEXIST'), { code: 'EEXIST' });
      dirs.add(p);
      for (const [name, value] of [['cpu.max', '' ], ['memory.max', ''], ['pids.max', ''], ['cgroup.procs', '']]) files.set(path.join(p, name), value);
    },
    async writeFile(p, value) { if (!files.has(p)) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }); files.set(p, String(value)); },
    async rm(p) { dirs.delete(p); for (const key of [...files.keys()]) if (key.startsWith(`${p}/`)) files.delete(key); },
  };
}

test('platform status never reports full enforcement prematurely', () => {
  for (const platform of ['linux', 'win32', 'darwin', 'freebsd']) {
    const status = getEnforcementStatus(platform);
    assert.equal(status.complete, false);
    assert.equal(status.enforced, false);
    assert.ok(status.missing.length > 0);
  }
});

test('partial OS enforcement cannot enable production contribution', () => {
  const decision = new ResourceGovernor({ production: true, enforcementAdapter: { verified: true, complete: false } }).evaluate(healthy);
  assert.equal(decision.enabled, false);
  assert.ok(decision.reasons.includes('os-enforcement-unverified'));
});

test('complete verified adapter is required for production contribution', () => {
  const decision = new ResourceGovernor({ production: true, enforcementAdapter: { verified: true, complete: true } }).evaluate(healthy);
  assert.equal(decision.enabled, true);
});

test('Linux adapter applies and reads back CPU, memory and PID ceilings before attaching worker', async t => {
  if (process.platform !== 'linux') return t.skip('Linux-specific adapter');
  const fs = fakeFs();
  const adapter = new LinuxCgroupV2Adapter({ root: '/virtual', name: 'test-worker', fs });
  const status = await adapter.initialize({ maxCpuPercent: 1, maxMemoryMiB: 64, maxPids: 3 });
  assert.equal(status.verified, true);
  assert.equal(status.complete, false);
  assert.equal(fs.files.get('/virtual/test-worker/cpu.max'), '1000 100000');
  assert.equal(fs.files.get('/virtual/test-worker/memory.max'), String(64 * 1024 * 1024));
  assert.equal(fs.files.get('/virtual/test-worker/pids.max'), '3');
  await adapter.attachPid(1234);
  assert.equal(fs.files.get('/virtual/test-worker/cgroup.procs'), '1234');
  await adapter.close();
});

test('Linux adapter rejects invalid cgroup names and absent controllers', async t => {
  if (process.platform !== 'linux') return t.skip('Linux-specific adapter');
  assert.throws(() => new LinuxCgroupV2Adapter({ root: '/virtual', name: '../escape', fs: fakeFs() }), TypeError);
  const adapter = new LinuxCgroupV2Adapter({ root: '/virtual', name: 'bad-worker', fs: fakeFs('cpu memory') });
  await assert.rejects(adapter.initialize(), /controllers.*unavailable/);
});

test('linux cgroup adapter refuses extra presented option fields', () => {
  const base = { root: '/virtual', name: 'extra-worker', fs: fakeFs() };
  const hidden = { ...base };
  Object.defineProperty(hidden, 'bogus', { value: 1 });
  for (const options of [{ ...base, bogus: 1 }, hidden, { ...base, [Symbol('bogus')]: 1 }]) {
    assert.throws(() => new LinuxCgroupV2Adapter(options),
      /Unknown linux cgroup adapter option/);
  }
});

function fakeFsWithIo() {
  const fs = fakeFs('cpu memory pids io');
  const origMkdir = fs.mkdir.bind(fs);
  fs.mkdir = async p => {
    await origMkdir(p);
    for (const [name, value] of [
      ['io.max', ''], ['cpu.stat', 'usage_usec 123456\nuser_usec 100000\n'],
      ['memory.current', '1048576'], ['memory.peak', '2097152'],
      ['pids.current', '2'],
      ['io.stat', '8:0 rbytes=4096 wbytes=8192 rios=1 wios=2\n8:16 rbytes=1024 wbytes=0\n'],
    ]) fs.files.set(path.join(p, name), value);
  };
  return fs;
}

test('disk I/O quota requires explicit device and io controller, reads back, still not complete', async t => {
  if (process.platform !== 'linux') return t.skip('Linux-specific adapter');
  const noDevice = new LinuxCgroupV2Adapter({ root: '/virtual', name: 'w1', fs: fakeFsWithIo() });
  await assert.rejects(noDevice.initialize({ maxDiskWriteMiBps: 4 }), /ioDevice/);
  const noController = new LinuxCgroupV2Adapter({ root: '/virtual', name: 'w2', fs: fakeFs() });
  await assert.rejects(
    noController.initialize({ ioDevice: '8:0', maxDiskWriteMiBps: 4 }), /io controller/);
  const fs = fakeFsWithIo();
  const adapter = new LinuxCgroupV2Adapter({ root: '/virtual', name: 'w3', fs });
  const status = await adapter.initialize(
    { ioDevice: '8:0', maxDiskReadMiBps: 8, maxDiskWriteMiBps: 4 });
  assert.equal(status.capabilities.diskIo, true);
  assert.equal(status.complete, false, 'network/thermal/user-activity still unenforced');
  assert.equal(fs.files.get('/virtual/w3/io.max'),
    `8:0 rbps=${8 * 1024 * 1024} wbps=${4 * 1024 * 1024}`);
});

test('usage accounting parses kernel counters; drift detection catches tampered ceilings', async t => {
  if (process.platform !== 'linux') return t.skip('Linux-specific adapter');
  const fs = fakeFsWithIo();
  const adapter = new LinuxCgroupV2Adapter({ root: '/virtual', name: 'w4', fs });
  await assert.rejects(adapter.readUsage(), /verified/);
  await adapter.initialize({ ioDevice: '8:0', maxDiskWriteMiBps: 4 });
  assert.deepEqual(await adapter.readUsage(), {
    cpuUsageUsec: 123456, memoryCurrentBytes: 1048576,
    memoryPeakBytes: 2097152, pidsCurrent: 2,
    diskReadBytes: 5120, diskWriteBytes: 8192,
  });
  assert.deepEqual(await adapter.verifyLimits(), { ok: true, drift: [] });
  fs.files.set('/virtual/w4/memory.max', 'max'); // external tampering
  fs.files.set('/virtual/w4/io.max', '8:0 wbps=max');
  const drifted = await adapter.verifyLimits();
  assert.equal(drifted.ok, false);
  assert.deepEqual([...drifted.drift].sort(), ['io.max', 'memory.max']);
});

test('governor limits map only CPU/memory onto cgroup ceilings', () => {
  const mapped = LinuxCgroupV2Adapter.fromGovernorLimits(
    { maxCpuPercent: 1, maxMemoryMiB: 128, maxDiskMiB: 2048, maxUploadKiBps: 128 });
  assert.deepEqual(mapped, { maxCpuPercent: 1, maxMemoryMiB: 128, maxPids: 8 });
  assert.throws(() => LinuxCgroupV2Adapter.fromGovernorLimits(
    { maxCpuPercent: 0, maxMemoryMiB: 128 }), /cannot map/);
});
