#!/usr/bin/env node
/**
 * One-command demo.
 *
 *   npm start
 *
 * Starts the API on :8787 with a fresh seeded in-process database, serves the
 * console on :3000, points one at the other, and prints what to click.
 *
 * No PostgreSQL to install, no migrations to run, no configuration. The whole
 * platform runs from this one command, which is the point — a security console
 * you cannot start is a security console nobody evaluates.
 */
import { spawn } from 'node:child_process';
import { freshDb } from './db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';

const API_PORT = Number(process.env.API_PORT || 8787);
const WEB_PORT = Number(process.env.WEB_PORT || 3000);

process.env.CITADEL_SERVICE_TOKEN ??= 'demo-service-token';
process.env.CITADEL_QUIET = '1';
process.env.CITADEL_CORS_ORIGINS =
  `http://127.0.0.1:${WEB_PORT},http://localhost:${WEB_PORT}`;

const c = (n, s) => `\x1b[${n}m${s}\x1b[0m`;
const dim = s => c(90, s), bold = s => c(1, s);
const green = s => c(32, s), cyan = s => c(36, s), yellow = s => c(33, s);

console.log('');
console.log(bold('  CITADEL') + dim('  ·  unified security fabric'));
console.log(dim('  ─────────────────────────────────────────────────────────'));
process.stdout.write(dim('  building database  '));

const t0 = Date.now();
const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
console.log(green('✓') + dim(`  ${Date.now() - t0}ms, in-process PostgreSQL`));

process.stdout.write(dim('  starting API       '));
const api = await start(API_PORT, { pglite });
console.log(green('✓') + dim(`  :${API_PORT}`));

process.stdout.write(dim('  serving console    '));
const web = spawn('node', ['scripts/serve-console.mjs'],
  { env: { ...process.env, PORT: String(WEB_PORT) }, stdio: 'ignore' });
await new Promise(r => setTimeout(r, 800));
console.log(green('✓') + dim(`  :${WEB_PORT}`));

// what's actually in the seeded tenant
const tenant = (await raw(
  `select id, display_name from citadel.tenant where slug='acme-india'`))[0];
const counts = await raw(`
  select
    (select count(*) from citadel.host) hosts,
    (select count(*) from citadel.xdr_incident) incidents,
    (select count(*) from citadel.soc_case) cases,
    (select count(*) from citadel.cloud_finding
      where state in ('open','reopened')) cloud,
    (select count(*) from citadel.edr_detection) detections,
    (select count(*) from citadel.waf_event where action='block') waf_blocks,
    (select count(*) from citadel.waf_rule where enabled) waf_rules,
    (select count(*) from citadel.permission) perms`);
const n = counts[0];

console.log('');
console.log(bold('  Open ') + cyan(`http://127.0.0.1:${WEB_PORT}`));
console.log('');
console.log(dim('  Signed in as ') + 'Ravi Menon' + dim(' · Security Officer · ')
  + tenant.display_name);
console.log(dim('  The boot animation runs once, then the console is live.'));
console.log('');
console.log(dim('  Seeded with a real, connected scenario:'));
console.log(dim(`    ${n.incidents} XDR incident`) + dim(` · ${n.detections} EDR detections`)
  + dim(` · ${n.cases} SOC cases`));
console.log(dim(`    ${n.cloud} open cloud findings · ${n.waf_blocks} WAF blocks`)
  + dim(` · ${n.hosts} hosts · ${n.waf_rules} WAF rules`));
console.log(dim(`    ${n.perms} permissions across 21 modules · every action audited`));
console.log('');
console.log(bold('  Worth trying'));
console.log(dim('   0. ') + 'Agent Fleet'
  + dim(' — every machine with the agent installed. SRV-APP-03 has been'));
console.log(dim('      silent for two days: the list sorts it first, above the healthy ones.'));
console.log(dim('   1. ') + 'XDR Incidents'
  + dim(' — open the incident, read the attack chain, then Provenance:'));
console.log(dim('      five alerts across five domains collapsed into one story.'));
console.log(dim('   2. ') + 'Cloud Posture'
  + dim(' — open the public S3 bucket. It cites CIS 2.1.5 and'));
console.log(dim('      explains exactly why remediation is blocked.'));
console.log(dim('   3. ') + 'Managed Devices'
  + dim(' — the Pixel 8 is personally owned. Try a full wipe:'));
console.log(dim('      refused, and the drawer shows what a selective wipe preserves.'));
console.log(dim('   4. ') + 'SOAR Playbooks'
  + dim(' — dry-run "Credential Theft Containment" (changes nothing),'));
console.log(dim('      then run it live: it pauses for a second approver.'));
console.log(dim('   5. ') + 'Copilot'
  + dim(' — ask "S3 bucket publicly accessible". Click a [1] marker'));
console.log(dim('      in the answer to jump to the record it came from.'));
console.log(dim('   6. ') + 'Sign in as someone else'
  + dim(' — click the ◉ LIVE badge, bottom-left,'));
console.log(dim('      and set the token to ') + cyan('dev:priya.nair@acme.co.in')
  + dim('. Fewer screens.'));
console.log('');
console.log(dim('  API      ') + cyan(`http://127.0.0.1:${API_PORT}/v1`)
  + dim('   (bearer dev:ravi.menon@acme.co.in)'));
console.log(dim('  Tenant   ') + dim(tenant.id));
console.log('');
console.log(yellow('  Data is in memory. Restart for a clean slate; nothing persists.'));
console.log(dim('  Ctrl-C to stop.'));
console.log('');

const bye = () => {
  console.log(dim('\n  stopping…'));
  try { web.kill(); } catch {}
  try { api.close(); } catch {}
  process.exit(0);
};
process.on('SIGINT', bye);
process.on('SIGTERM', bye);
