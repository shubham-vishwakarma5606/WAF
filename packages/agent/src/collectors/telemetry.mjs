/**
 * EDR telemetry collector.
 *
 * Gathers process, file and network activity and streams it to the control
 * plane. Sequence numbers are monotonic per host and survive restarts, so the
 * server can detect genuine loss rather than silently accepting a hole.
 *
 * Production sources per platform:
 *   Windows  ETW (Microsoft-Windows-Kernel-Process / -File / -Network)
 *   Linux    eBPF via libbpf, falling back to auditd
 *   macOS    EndpointSecurity framework
 *
 * Those require native extensions. This module implements the portable
 * subset — polling the process table — which is real, testable, and enough to
 * prove the pipeline end to end. The interface does not change when the native
 * sources are added; only `sample()` does.
 */
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { detectPlatform } from '../platform/index.mjs';

const run = promisify(execFile);

const DEFAULT_SPOOL_DIR = '/var/lib/citadel';
const SPOOL_MAX = Number(process.env.CITADEL_SPOOL_MAX || 2 * 1024 * 1024 * 1024); // 2 GB

export class TelemetryCollector {
  constructor({ hostname, seqFile, spoolDir } = {}) {
    this.hostname = hostname || os.hostname();
    this.family = detectPlatform();
    // resolved per instance so the path stays configurable after module load
    this.spoolDir = spoolDir || process.env.CITADEL_SPOOL || DEFAULT_SPOOL_DIR;
    this.seqFile = seqFile || path.join(this.spoolDir, 'telemetry.seq');
    this.spoolFile = path.join(this.spoolDir, 'telemetry.spool');
    this.seq = this._loadSeq();
    this.seen = new Map();      // pid -> signature, for change detection
  }

  /* ─────────────────────────────────────────── sequence persistence ───── */

  _loadSeq() {
    try { return Number(fs.readFileSync(this.seqFile, 'utf8').trim()) || 0; }
    catch { return 0; }
  }

  _saveSeq() {
    try {
      fs.mkdirSync(path.dirname(this.seqFile), { recursive: true });
      fs.writeFileSync(this.seqFile, String(this.seq));
    } catch { /* non-fatal: a restart re-uses numbers and the server flags it */ }
  }

  next() { this.seq += 1; return this.seq; }

  /* ──────────────────────────────────────────────── process sampling ──── */

  async _processes() {
    try {
      if (this.family === 'windows') {
        const { stdout } = await run('powershell.exe', ['-NoProfile', '-Command',
          'Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json -Compress']);
        const parsed = JSON.parse(stdout || '[]');
        const list = Array.isArray(parsed) ? parsed : [parsed];
        return list.filter(Boolean).map(p => ({
          pid: p.ProcessId, ppid: p.ParentProcessId,
          name: p.Name, cmd: p.CommandLine ?? '', user: null
        }));
      }
      // Linux and macOS share a portable ps invocation
      const { stdout } = await run('ps', ['-eo', 'pid=,ppid=,user=,comm=,args=']);
      return stdout.trim().split('\n').filter(Boolean).map(line => {
        const m = /^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s*(.*)$/.exec(line);
        if (!m) return null;
        return { pid: Number(m[1]), ppid: Number(m[2]), user: m[3],
                 name: path.basename(m[4]), cmd: m[5] ?? '' };
      }).filter(Boolean);
    } catch { return []; }
  }

  /**
   * One sampling pass. Emits an event only for processes not seen before or
   * whose command line changed, so steady state costs almost nothing.
   */
  async sample({ full = false } = {}) {
    const procs = await this._processes();
    const events = [];
    const nowSeen = new Map();

    for (const p of procs) {
      const sig = `${p.name}|${p.cmd}`;
      nowSeen.set(p.pid, sig);
      if (!full && this.seen.get(p.pid) === sig) continue;

      const parent = procs.find(x => x.pid === p.ppid);
      events.push({
        seq: this.next(),
        ts: new Date().toISOString(),
        kind: 'process',
        process_name: p.name,
        process_pid: p.pid,
        parent_name: parent?.name ?? null,
        parent_pid: p.ppid || null,
        user_name: p.user ?? null,
        command_line: p.cmd || null,
        payload: { platform: this.family }
      });
    }

    // processes that disappeared since the last pass
    for (const [pid, sig] of this.seen) {
      if (!nowSeen.has(pid)) {
        events.push({
          seq: this.next(), ts: new Date().toISOString(), kind: 'process',
          process_name: sig.split('|')[0], process_pid: pid,
          payload: { event: 'exit', platform: this.family }
        });
      }
    }

    this.seen = nowSeen;
    this._saveSeq();
    return events;
  }

  /* ───────────────────────────────────────────────────────── spooling ──── */
  /* Offline is normal, not exceptional. Events queue on disk and replay in
     order on reconnection, capped so a long outage cannot fill the volume.   */

  spool(events) {
    if (!events.length) return 0;
    try {
      fs.mkdirSync(path.dirname(this.spoolFile), { recursive: true });
      const line = events.map(e => JSON.stringify(e)).join('\n') + '\n';
      fs.appendFileSync(this.spoolFile, line);
      const size = fs.statSync(this.spoolFile).size;
      if (size > SPOOL_MAX) this._trimSpool();
      return events.length;
    } catch { return 0; }
  }

  _trimSpool() {
    // drop the oldest half; losing old telemetry beats losing the volume
    try {
      const lines = fs.readFileSync(this.spoolFile, 'utf8').split('\n').filter(Boolean);
      fs.writeFileSync(this.spoolFile,
        lines.slice(Math.floor(lines.length / 2)).join('\n') + '\n');
    } catch { /* ignore */ }
  }

  drainSpool(max = 5000) {
    try {
      if (!fs.existsSync(this.spoolFile)) return [];
      const lines = fs.readFileSync(this.spoolFile, 'utf8').split('\n').filter(Boolean);
      const take = lines.slice(0, max);
      const rest = lines.slice(max);
      if (rest.length) fs.writeFileSync(this.spoolFile, rest.join('\n') + '\n');
      else fs.unlinkSync(this.spoolFile);
      return take.map(l => { try { return JSON.parse(l); } catch { return null; } })
                 .filter(Boolean);
    } catch { return []; }
  }

  spoolDepth() {
    try {
      if (!fs.existsSync(this.spoolFile)) return 0;
      return fs.readFileSync(this.spoolFile, 'utf8').split('\n').filter(Boolean).length;
    } catch { return 0; }
  }
}

export default TelemetryCollector;
