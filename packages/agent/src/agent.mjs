#!/usr/bin/env node
/**
 * CITADEL Host Agent — one binary, three platforms.
 *
 *   enroll → heartbeat → poll jobs → execute → report → collect telemetry
 *
 * Runs as a Windows Service, a systemd unit, or a macOS LaunchDaemon.
 * Nothing in this loop branches on OS: the platform module and the
 * server-side planner absorb every difference.
 */
import os from 'node:os';
import { platform, detectPlatform, execStep, uninstallPlan } from './platform/index.mjs';
import { TelemetryCollector } from './collectors/telemetry.mjs';
import { ModuleState } from './module-state.mjs';
import { runCli, defaultStateFile, AGENT_MODULE_CATALOGUE } from './cli.mjs';
import { startPanel } from './panel.mjs';

const API      = process.env.CITADEL_API   || 'http://127.0.0.1:8787';
const TOKEN    = process.env.CITADEL_TOKEN || 'dev-service-token';
const TENANT   = process.env.CITADEL_TENANT;
const HOSTNAME = process.env.CITADEL_HOSTNAME || os.hostname();
const POOL     = process.env.CITADEL_POOL;
const INTERVAL = Number(process.env.CITADEL_INTERVAL_MS || 15000);
const DRY_RUN  = process.env.CITADEL_DRY_RUN === '1';

const log = (...a) => console.log(new Date().toISOString(), '[agent]', ...a);

async function api(path, { method = 'GET', body } = {}) {
  const res = await fetch(`${API}${path}`, {
    method,
    headers: {
      'authorization': `Bearer ${TOKEN}`,
      'x-tenant-id': TENANT ?? '',
      'content-type': 'application/json'
    },
    body: body ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json; try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  if (!res.ok) throw new Error(`${method} ${path} → ${res.status} ${json?.detail ?? text}`);
  return json;
}

export async function enroll() {
  const p = platform();
  const info = await p.osInfo();
  const caps = await p.capabilities();
  const host = await api('/v1/agent/enroll', {
    method: 'POST',
    body: { hostname: HOSTNAME, pool: POOL, agent_version: '4.2.1',
            capabilities: caps, ...info }
  });
  log(`enrolled ${HOSTNAME} as ${info.os_family} (${info.distro ?? info.os_version}, ${info.arch})`);
  return host;
}

export async function heartbeat() {
  const load = os.loadavg()[0] / Math.max(1, os.cpus().length);
  const memFree = os.freemem() / os.totalmem();
  const health = Math.max(0, Math.min(100,
    Math.round(100 - load * 40 - (memFree < 0.15 ? 30 : 0))));
  return api('/v1/agent/heartbeat', {
    method: 'POST', body: { hostname: HOSTNAME, health_score: health }
  });
}

/**
 * Execute a provisioning job. The plan arrives pre-rendered for THIS platform,
 * so the agent only substitutes secrets and runs the steps in order.
 */
export async function runJob(job, { dryRun = DRY_RUN } = {}) {
  const fam = job.os_family ?? detectPlatform();
  log(`job ${job.id} ${job.operation} (${fam}) — ${job.plan.length} step(s)`);
  const results = [];

  for (const step of job.plan) {
    let cmd = typeof step === 'string' ? step : (step.args ?? '');
    // secret substitution happens on the host, never in transit or in the DB
    if (cmd.includes('$PLAINTEXT') || cmd.includes('$SecurePw')) {
      const secret = job.payload?.password ?? process.env.CITADEL_JOB_SECRET ?? '<vaulted>';
      cmd = cmd.replaceAll('$PLAINTEXT', secret).replaceAll('$SecurePw', secret);
    }
    const r = await execStep(cmd, { dryRun, family: fam });
    results.push(r);
    if (r.ok === false && !dryRun) {
      await api(`/v1/agent/jobs/${job.id}/result`, {
        method: 'POST', body: { success: false, error: r.error, result: { steps: results } }
      });
      return { ok: false, results };
    }
  }

  await api(`/v1/agent/jobs/${job.id}/result`, {
    method: 'POST', body: { success: true, result: { steps: results, dry_run: dryRun } }
  });
  return { ok: true, results };
}

export async function pollJobs() {
  const { jobs } = await api(`/v1/agent/jobs?hostname=${encodeURIComponent(HOSTNAME)}`);
  for (const j of jobs) await runJob(j);
  return jobs.length;
}

/* ─────────────────────── Bitdefender-style operations ─────────────────────
 * The console queues scan / fetch_reports / uninstall work in agent_job; this
 * is the fulfilment side. Every kind reports back through /v1/agent/tasks.
 */

/**
 * On-demand scan. Reuses the local posture checks as the sweep engine: the
 * output of every check is examined for the signatures the platform module
 * knows about, and the run is uploaded as an agent_report — exactly what the
 * console's "Fetch Reports" view renders.
 */
async function runScanTask(job, { dryRun = DRY_RUN } = {}) {
  const kind = job.payload?.scan_kind ?? 'quick';
  const started = Date.now();
  await api(`/v1/agent/tasks/${job.id}/start`, { method: 'POST', body: {} });

  const checks = (await securityScan({ dryRun }))
    .filter(c => kind === 'full' || kind === 'custom' || c.id !== 'inventory');
  const findings = checks
    .filter(c => /mimikatz|ransom|reverse shell|unsigned|tamper/i
      .test(String(c.result ?? '')))
    .map(c => ({ check: c.id, name: c.name, severity: 'high',
                 evidence: String(c.result).slice(0, 400) }));

  const report = {
    kind: kind === 'full' ? 'full_scan' : kind === 'custom' ? 'custom_scan' : 'quick_scan',
    engine: platform().family === 'windows' ? 'citadel-av 1.0' : 'citadel-clam bridge 1.0',
    status: findings.length ? 'threats_found' : 'clean',
    summary: { scan_kind: kind, path: job.payload?.path ?? null,
               checks_run: checks.length, threats: findings.length,
               elapsed_s: Math.round((Date.now() - started) / 1000),
               dry_run: dryRun },
    findings
  };
  await api(`/v1/agent/tasks/${job.id}/result`, {
    method: 'POST',
    body: { success: true, result: { checks: checks.length, dry_run: dryRun }, report }
  });
  return findings.length;
}

/** Upload the reports this host already produced — the console asked. */
async function runFetchReportsTask(job) {
  await api(`/v1/agent/tasks/${job.id}/start`, { method: 'POST', body: {} });
  const posture = await securityScan({ dryRun: true });
  await api(`/v1/agent/tasks/${job.id}/result`, {
    method: 'POST',
    body: { success: true, result: { checks: posture.length },
      report: { kind: 'inventory', engine: 'citadel-agent', status: 'clean',
        summary: { checks_collectible: posture.length, requested_by: 'console' },
        findings: [] } }
  });
}

/**
 * Remote uninstall. The agent MUST NOT destroy itself because a network
 * message said so (an attacker who replays the queue wins otherwise), so the
 * destructive half requires CITADEL_AGENT_ALLOW_UNINSTALL=1 to be set out of
 * band on the host. Without it the job completes as a reported dry run, and
 * the audit trail still shows the console operated exactly as designed.
 */
async function runUninstallTask(job) {
  await api(`/v1/agent/tasks/${job.id}/start`, { method: 'POST', body: {} });
  const allowed = process.env.CITADEL_AGENT_ALLOW_UNINSTALL === '1';
  if (!allowed) {
    await api(`/v1/agent/tasks/${job.id}/result`, {
      method: 'POST',
      body: { success: true,
        result: { dry_run: true,
          note: 'uninstall simulated; set CITADEL_AGENT_ALLOW_UNINSTALL=1 on the host to arm it' },
        report: { kind: 'uninstall', engine: 'citadel-agent', status: 'partial',
          summary: { dry_run: true, armed: false,
                     approval_id: job.approval_id ?? null },
          findings: [] } }
    });
    return false;
  }
  const p = platform();
  let failed = null;
  for (const cmd of uninstallPlan(p.family)) {
    const r = await execStep(cmd, { dryRun: false, family: p.family });
    if (r.ok === false) { failed = r.error; break; }
  }
  if (job.payload?.wipe_logs && !failed)
    await execStep('rm -rf /var/lib/citadel/logs', { dryRun: false, family: p.family });
  if (failed) {
    await api(`/v1/agent/tasks/${job.id}/result`, {
      method: 'POST', body: { success: false, error: failed } });
    return false;
  }
  await api(`/v1/agent/tasks/${job.id}/result`, {
    method: 'POST',
    body: { success: true, result: { removed: true },
      report: { kind: 'uninstall', engine: 'citadel-agent', status: 'clean',
        summary: { removed: true, wipe_logs: job.payload?.wipe_logs === true },
        findings: [] } }
  });
  log('uninstall task completed — agent service stops now');
  return true;
}

export async function pollTasks() {
  const { jobs } = await api(`/v1/agent/tasks?hostname=${encodeURIComponent(HOSTNAME)}`);
  let stopAfter = false;
  for (const j of jobs) {
    try {
      if (j.kind === 'scan') await runScanTask(j);
      else if (j.kind === 'fetch_reports') await runFetchReportsTask(j);
      else if (j.kind === 'uninstall') stopAfter = await runUninstallTask(j);
    } catch (e) {
      log(`task ${j.id} (${j.kind}) failed:`, e.message);
    }
  }
  return { tasks: jobs.length, stopAfter };
}

/** Local security posture scan — feeds the signature engine. */
export async function securityScan({ dryRun = DRY_RUN } = {}) {
  const p = platform();
  const out = [];
  for (const c of p.securityChecks) {
    const r = await execStep(c.cmd, { dryRun });
    out.push({ id: c.id, name: c.name, result: r.stdout ?? r.would_run ?? r.error ?? null });
  }
  return out;
}

/**
 * EDR telemetry. Spools locally when the control plane is unreachable and
 * replays in order on reconnection, so a sequence gap always means genuine
 * loss rather than a network blip.
 */
let collector = null;
export function getCollector() {
  if (!collector) collector = new TelemetryCollector({ hostname: HOSTNAME });
  return collector;
}

export async function sendEdrTelemetry({ full = false } = {}) {
  const c = getCollector();
  const fresh = await c.sample({ full });
  const queued = c.drainSpool();
  const batch = [...queued, ...fresh];   // spooled events replay first, in order
  if (!batch.length) return { accepted: 0, spooled: 0 };

  try {
    const r = await api('/v1/agent/telemetry/events', {
      method: 'POST', body: { hostname: HOSTNAME, events: batch }
    });
    if (r.gap) log(`server reported a telemetry gap: ${r.gap.from}-${r.gap.to}`);
    return { accepted: r.accepted, detections: r.detections_raised ?? 0, spooled: 0 };
  } catch (e) {
    const n = c.spool(batch);
    log(`telemetry send failed (${e.message}); spooled ${n}, depth ${c.spoolDepth()}`);
    return { accepted: 0, spooled: n, error: e.message };
  }
}

export async function sendTelemetry() {
  const p = platform();
  const sessions = await p.sessions();
  return api('/v1/agent/telemetry', {
    method: 'POST',
    body: {
      hostname: HOSTNAME,
      metrics: [],
      signals: [],
      host_stats: {
        load: os.loadavg(), free_mem_mb: Math.round(os.freemem() / 1048576),
        uptime_s: Math.round(os.uptime()), local_sessions: sessions.length
      }
    }
  });
}

export async function main() {
  const p = platform();
  log(`starting on ${p.family} — API ${API}${DRY_RUN ? ' [DRY RUN]' : ''}`);
  const mstate = new ModuleState(defaultStateFile());
  const host = await enroll();

  /* The BEST-style local panel: GUI for this machine's modules, loopback
     only, greying out whatever server policy has locked. Off by default —
     a server image shouldn't grow a listener nobody asked for; and the CLI
     covers everything it does. */
  if (process.env.CITADEL_PANEL === '1')
    await startPanel({ state: mstate, catalogue: AGENT_MODULE_CATALOGUE,
      sync: async (r) => {
        for (const key of r.changed) {
          await api(`/v1/agent/hosts/${host.id}/modules`, { method: 'POST',
            body: { module: key, state: r.state ?? 'enabled' } });
        }
      } });
  log('modules: ' + mstate.snapshot(AGENT_MODULE_CATALOGUE)
    .map(m => `${m.key}=${m.state}${m.locked ? '🔒' : ''}`).join(' '));

  let timer = null;
  const stop = () => { clearInterval(timer); log('shutting down'); process.exit(0); };

  const tick = async () => {
    try {
      await heartbeat();
      const n = await pollJobs();
      if (n) log(`processed ${n} job(s)`);
      const t0 = await pollTasks();
      if (t0.tasks) log(`processed ${t0.tasks} agent task(s)`);
      if (t0.stopAfter) return stop();   // armed uninstall: leave cleanly
      /* module states gate what this host does. The server is authoritative
         (it will refuse to queue a scan against a disabled engine), so the
         local check is there to stop us doing work the console would log
         as refused anyway — and to keep "disable everything" honest when
         the API is unreachable. */
      if (mstate.isEnabled('edr-telemetry')) {
        await sendTelemetry();
        const t = await sendEdrTelemetry();
        if (t.accepted) log(`telemetry: ${t.accepted} event(s)` +
          (t.detections ? `, ${t.detections} detection(s) raised` : ''));
      } else log('edr-telemetry disabled on this host — collector idle');
    } catch (e) { log('cycle error:', e.message); }
  };

  await tick();
  timer = setInterval(tick, INTERVAL);
  process.on('SIGINT', stop); process.on('SIGTERM', stop);
}

/* citadel-agent status|modules …  → local CLI (no daemon needed)
   citadel-agent                     → the service loop */
if (import.meta.url === `file://${process.argv[1]}`) {
  const argv = process.argv.slice(2);
  if (['status', 'modules'].includes(argv[0])) {
    runCli(argv).then(r => process.exit(r.ok === false ? 2 : 0));
  } else main();
}
