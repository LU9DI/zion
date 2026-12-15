import { mkdir, readFile, writeFile, rm, access } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';

const MiB = 1024 * 1024;
const safeComponent = value => {
  if (typeof value !== 'string' || !/^[a-zA-Z0-9_-]{1,48}$/.test(value)) {
    throw new TypeError('Cgroup name must contain only letters, digits, underscore or hyphen');
  }
  return value;
};

/**
 * Partial cgroup v2 enforcement for a separately launched worker process.
 * It enforces CPU, memory and PID ceilings, plus disk I/O bandwidth when
 * the operator explicitly names the block device (io.max is per-device;
 * guessing the device would cap the wrong disk or none). It does NOT
 * enforce network bandwidth, thermal limits, or user-activity policy, so
 * `complete` deliberately remains false and must never authorize
 * production participation. The caller must configure a delegated,
 * writable cgroup parent for this service.
 */
export class LinuxCgroupV2Adapter {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !['root', 'name', 'fs'].includes(k))) {
      throw new TypeError('Unknown linux cgroup adapter option');
    }
    const { root = '/sys/fs/cgroup/rea-cloud', name = `worker-${process.pid}`, fs = { mkdir, readFile, writeFile, rm, access } } = options;
    if (process.platform !== 'linux') throw new Error('Linux cgroup v2 is only available on Linux');
    if (typeof root !== 'string' || !root || root.length > 4096 || root.includes('\0')) throw new TypeError('Invalid cgroup root');
    if (!fs || ['mkdir', 'readFile', 'writeFile', 'rm', 'access'].some(name => typeof fs[name] !== 'function')) throw new TypeError('Invalid cgroup filesystem adapter');
    this.root = path.resolve(root);
    this.name = safeComponent(name);
    this.directory = path.join(this.root, this.name);
    this.fs = fs;
    this.verified = false;
    this.complete = false;
    this.capabilities = Object.freeze({ cpu: false, memory: false, pids: false, diskIo: false, network: false, thermal: false });
  }

  async initialize({ maxCpuPercent = 1, maxMemoryMiB = 128, maxPids = 8,
      ioDevice = null, maxDiskReadMiBps = null, maxDiskWriteMiBps = null } = {}) {
    if (!Number.isFinite(maxCpuPercent) || maxCpuPercent <= 0 || maxCpuPercent > 100 ||
        !Number.isSafeInteger(maxMemoryMiB) || maxMemoryMiB < 1 || maxMemoryMiB > 1024 * 1024 ||
        !Number.isSafeInteger(maxPids) || maxPids < 1 || maxPids > 4096) {
      throw new RangeError('Invalid cgroup resource limits');
    }
    const ioRequested = ioDevice !== null || maxDiskReadMiBps !== null ||
      maxDiskWriteMiBps !== null;
    if (ioRequested && (typeof ioDevice !== 'string' ||
        !/^\d{1,5}:\d{1,7}$/.test(ioDevice) ||
        [maxDiskReadMiBps, maxDiskWriteMiBps].some(v =>
          v !== null && (!Number.isSafeInteger(v) || v < 1 || v > 1024 * 1024)) ||
        (maxDiskReadMiBps === null && maxDiskWriteMiBps === null))) {
      throw new RangeError('Disk I/O quota requires ioDevice "major:minor" and at least one of maxDiskReadMiBps/maxDiskWriteMiBps');
    }
    // Refuse symlink-like path escapes by requiring a direct child name.
    if (path.dirname(this.directory) !== this.root) throw new Error('Invalid cgroup directory');
    await this.fs.access(path.join(this.root, 'cgroup.controllers'));
    const controllersText = await this.fs.readFile(path.join(this.root, 'cgroup.controllers'), 'utf8');
    if (typeof controllersText !== 'string' || controllersText.length > 4096) throw new Error('Required cgroup v2 controllers (cpu, memory, pids) are unavailable');
    const controllers = controllersText.trim().split(/\s+/);
    if (controllers.length > 64 || controllers.some(name => !/^[a-z][a-z0-9_]*$/.test(name))) throw new Error('Required cgroup v2 controllers (cpu, memory, pids) are unavailable');
    if (!controllers.includes('cpu') || !controllers.includes('memory') || !controllers.includes('pids')) {
      throw new Error('Required cgroup v2 controllers (cpu, memory, pids) are unavailable');
    }
    if (ioRequested && !controllers.includes('io')) {
      throw new Error('Disk I/O quota requested but the io controller is unavailable');
    }
    await this.fs.mkdir(this.directory, { recursive: false });
    try {
      const period = 100_000;
      const quota = Math.max(1_000, Math.floor(period * maxCpuPercent / 100));
      await this.fs.writeFile(path.join(this.directory, 'cpu.max'), `${quota} ${period}`);
      await this.fs.writeFile(path.join(this.directory, 'memory.max'), String(maxMemoryMiB * MiB));
      await this.fs.writeFile(path.join(this.directory, 'pids.max'), String(maxPids));
      const [cpu, memory, pids] = await Promise.all([
        this.fs.readFile(path.join(this.directory, 'cpu.max'), 'utf8'),
        this.fs.readFile(path.join(this.directory, 'memory.max'), 'utf8'),
        this.fs.readFile(path.join(this.directory, 'pids.max'), 'utf8'),
      ]);
      if ([cpu, memory, pids].some(value => typeof value !== 'string' || value.length > 256) || cpu.trim() !== `${quota} ${period}` || memory.trim() !== String(maxMemoryMiB * MiB) || pids.trim() !== String(maxPids)) {
        throw new Error('cgroup limits did not read back as configured');
      }
      let ioLine = null;
      if (ioRequested) {
        const parts = [ioDevice];
        if (maxDiskReadMiBps !== null) parts.push(`rbps=${maxDiskReadMiBps * MiB}`);
        if (maxDiskWriteMiBps !== null) parts.push(`wbps=${maxDiskWriteMiBps * MiB}`);
        ioLine = parts.join(' ');
        await this.fs.writeFile(path.join(this.directory, 'io.max'), ioLine);
        const readBack = await this.fs.readFile(path.join(this.directory, 'io.max'), 'utf8');
        // The kernel may expand/reorder keys; require device + exact values.
        const tokens = typeof readBack === 'string' && readBack.length <= 1024
          ? readBack.trim().split(/\s+/) : [];
        if (!tokens.includes(ioDevice) ||
            parts.slice(1).some(part => !tokens.includes(part))) {
          throw new Error('cgroup io.max did not read back as configured');
        }
      }
      this.limits = Object.freeze({ cpuMax: `${quota} ${period}`,
        memoryMax: String(maxMemoryMiB * MiB), pidsMax: String(maxPids),
        ioDevice, ioLine });
      this.verified = true;
      this.capabilities = Object.freeze({ cpu: true, memory: true, pids: true, diskIo: ioRequested, network: false, thermal: false });
      return Object.freeze({ verified: true, complete: false, directory: this.directory, capabilities: this.capabilities });
    } catch (error) {
      this.verified = false;
      await this.fs.rm(this.directory, { recursive: true, force: true }).catch(() => {});
      throw error;
    }
  }

  async attachPid(pid) {
    if (!this.verified) throw new Error('cgroup limits must be verified before attaching a process');
    if (!Number.isSafeInteger(pid) || pid < 2 || pid > 4_194_304) throw new RangeError('Invalid worker PID');
    await this.fs.writeFile(path.join(this.directory, 'cgroup.procs'), String(pid));
  }

  /**
   * Re-read the ceilings and report drift (external tampering, parent
   * reset, controller removal). Enforcement that was verified once at
   * startup is not assumed to still hold.
   */
  async verifyLimits() {
    if (!this.verified || !this.limits) {
      return Object.freeze({ ok: false, drift: Object.freeze(['not-initialized']) });
    }
    const drift = [];
    const check = async (file, expected, label) => {
      try {
        const value = await this.fs.readFile(path.join(this.directory, file), 'utf8');
        if (typeof value !== 'string' || value.trim() !== expected) drift.push(label);
      } catch { drift.push(label); }
    };
    await check('cpu.max', this.limits.cpuMax, 'cpu.max');
    await check('memory.max', this.limits.memoryMax, 'memory.max');
    await check('pids.max', this.limits.pidsMax, 'pids.max');
    if (this.limits.ioLine) {
      try {
        const value = await this.fs.readFile(path.join(this.directory, 'io.max'), 'utf8');
        const tokens = typeof value === 'string' ? value.trim().split(/\s+/) : [];
        if (this.limits.ioLine.split(' ').some(part => !tokens.includes(part))) {
          drift.push('io.max');
        }
      } catch { drift.push('io.max'); }
    }
    return Object.freeze({ ok: drift.length === 0, drift: Object.freeze(drift) });
  }

  /**
   * Kernel accounting for the worker cgroup. Missing files yield null
   * fields (never fabricated zeros); values are bounded-parsed.
   */
  async readUsage() {
    if (!this.verified) throw new Error('cgroup limits must be verified before reading usage');
    const read = async file => {
      try {
        const value = await this.fs.readFile(path.join(this.directory, file), 'utf8');
        return typeof value === 'string' && value.length <= 8192 ? value : null;
      } catch { return null; }
    };
    const int = value => {
      const n = value === null ? NaN : Number(value.trim());
      return Number.isSafeInteger(n) && n >= 0 ? n : null;
    };
    const [cpuStat, memoryCurrent, memoryPeak, pidsCurrent, ioStat] =
      await Promise.all(['cpu.stat', 'memory.current', 'memory.peak',
        'pids.current', 'io.stat'].map(read));
    const cpuUsageUsec = cpuStat?.match(/^usage_usec (\d+)$/m)?.[1] ?? null;
    let diskReadBytes = null; let diskWriteBytes = null;
    if (ioStat) {
      diskReadBytes = 0; diskWriteBytes = 0;
      for (const line of ioStat.trim().split('\n')) {
        diskReadBytes += Number(line.match(/\brbytes=(\d+)/)?.[1] ?? 0);
        diskWriteBytes += Number(line.match(/\bwbytes=(\d+)/)?.[1] ?? 0);
      }
      if (!Number.isSafeInteger(diskReadBytes)) diskReadBytes = null;
      if (!Number.isSafeInteger(diskWriteBytes)) diskWriteBytes = null;
    }
    return Object.freeze({
      cpuUsageUsec: int(cpuUsageUsec),
      memoryCurrentBytes: int(memoryCurrent),
      memoryPeakBytes: int(memoryPeak),
      pidsCurrent: int(pidsCurrent),
      diskReadBytes, diskWriteBytes,
    });
  }

  /**
   * Map ResourceGovernor hard limits onto cgroup ceilings. Only CPU and
   * memory map honestly: governor disk size / network bandwidth are not
   * disk-I/O bandwidth, so they are deliberately not converted into
   * io.max values here.
   */
  static fromGovernorLimits(limits, { maxPids = 8 } = {}) {
    if (!limits || typeof limits !== 'object') throw new TypeError('Governor limits are required');
    const { maxCpuPercent, maxMemoryMiB } = limits;
    if (!Number.isFinite(maxCpuPercent) || maxCpuPercent <= 0 ||
        !Number.isSafeInteger(maxMemoryMiB) || maxMemoryMiB < 1) {
      throw new RangeError('Governor CPU/memory limits cannot map to cgroup ceilings');
    }
    return Object.freeze({ maxCpuPercent, maxMemoryMiB, maxPids });
  }

  async close() {
    this.verified = false;
    // cgroups with active processes cannot be safely removed; don't force-kill them.
    await this.fs.rm(this.directory, { recursive: false }).catch(error => {
      if (error.code !== 'ENOENT' && error.code !== 'ENOTEMPTY' && error.code !== 'EBUSY') throw error;
    });
  }
}

/** Detect support without pretending that detection itself enforces anything. */
export function getEnforcementStatus(platform = os.platform()) {
  if (typeof platform !== 'string' || platform.length > 32) platform = 'unknown';
  if (platform === 'linux') return Object.freeze({ platform, supported: true, complete: false, enforced: false, missing: ['disk-io', 'network-bandwidth', 'thermal-monitoring', 'user-activity-policy'] });
  if (platform === 'win32') return Object.freeze({ platform, supported: false, complete: false, enforced: false, missing: ['Windows Job Objects adapter', 'disk-io', 'network-bandwidth', 'thermal-monitoring', 'user-activity-policy'] });
  if (platform === 'darwin') return Object.freeze({ platform, supported: false, complete: false, enforced: false, missing: ['macOS resource enforcement adapter', 'disk-io', 'network-bandwidth', 'thermal-monitoring', 'user-activity-policy'] });
  return Object.freeze({ platform, supported: false, complete: false, enforced: false, missing: ['platform adapter'] });
}
