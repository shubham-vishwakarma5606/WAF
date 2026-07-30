import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';
import { platform, detectPlatform, execStep } from '../packages/agent/src/platform/index.mjs';

process.env.CITADEL_SERVICE_TOKEN='agent-token';
let pass=0,fail=0;const out=[];
const check=(n,c,d='')=>c?(pass++,out.push(` ✓ ${n}`)):(fail++,out.push(` ✗ ${n}${d?'  → '+d:''}`));

const pglite=await freshDb({quiet:true}); await initDb({pglite});
const server=await start(8795,{pglite});
const tenant=(await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;

process.env.CITADEL_API='http://127.0.0.1:8795';
process.env.CITADEL_TOKEN='agent-token';
process.env.CITADEL_TENANT=tenant;
process.env.CITADEL_HOSTNAME='TEST-AGENT-HOST';
process.env.CITADEL_DRY_RUN='1';
const agent=await import('../packages/agent/src/agent.mjs');

out.push('\n── Platform detection (running on real host) ──────────────');
const fam=detectPlatform();
check(`detected platform: ${fam}`, ['windows','linux','macos'].includes(fam));
const p=platform();
const info=await p.osInfo();
check('osInfo returns family/version/arch', !!info.os_family && !!info.os_version && !!info.arch,
  JSON.stringify(info));
const caps=await p.capabilities();
check('capabilities include cpu and ram', caps.vcpu>0 && caps.ram_mb>0, JSON.stringify(caps));

out.push('\n── All three platform modules load ────────────────────────');
for (const f of ['windows','linux','macos']) {
  const m=platform(f);
  check(`${f} module exposes localUser primitives`,
    typeof m.localUser.create==='function' && typeof m.localUser.delete==='function');
  check(`${f} module has service install recipe`, m.serviceInstall.length>50);
  check(`${f} module defines security checks`, m.securityChecks.length>=4);
}

out.push('\n── Per-platform command generation ────────────────────────');
const opts={password:'S3cret!',full_name:'Test User',primary_group:'g',login_shell:'/bin/bash'};
check('windows create uses New-LocalUser',
  platform('windows').localUser.create('u',opts).join(';').includes('New-LocalUser'));
check('linux create uses useradd + chpasswd',
  platform('linux').localUser.create('u',opts).join(';').match(/useradd.*chpasswd/s)!==null);
check('macos create uses dscl + createhomedir',
  platform('macos').localUser.create('u',opts).join(';').match(/dscl.*createhomedir/s)!==null);

out.push('\n── Real command execution on this host ────────────────────');
const real=await execStep('echo citadel-agent-ok');
check('execStep runs a real shell command', real.ok===true && real.stdout.includes('citadel-agent-ok'),
  JSON.stringify(real).slice(0,120));
const dry=await execStep('rm -rf /', {dryRun:true});
check('dry-run does NOT execute', dry.dry_run===true && !('ok' in dry));
const bad=await execStep('exit 3');
check('failing command reports ok:false', bad.ok===false);

out.push('\n── Agent lifecycle against live API ───────────────────────');
const host=await agent.enroll();
check('agent enrolled over HTTP', !!host.id);
check('enrolled with detected OS family', host.os_family===fam, host.os_family);
check('kernel + arch reported', !!host.kernel && !!host.arch);

const hb=await agent.heartbeat();
check('heartbeat accepted', hb.ok===true);
check('health score computed', typeof hb.health_score==='number');

// queue work for this host through the admin API
const r=await fetch('http://127.0.0.1:8795/v1/local-users',{method:'POST',
  headers:{authorization:'Bearer dev:ravi.menon@acme.co.in','x-tenant-id':tenant,
           'content-type':'application/json'},
  body:JSON.stringify({username:'agent_test_user',host:'TEST-AGENT-HOST'})});
check('admin queued a provisioning job', r.status===201);

const n=await agent.pollJobs();
check('agent polled and executed its job (dry-run)', n===1, String(n));

const job=(await raw(`select state, result, os_family from citadel.provisioning_job
  where tenant_id='${tenant}' order by created_at desc limit 1`))[0];
check('job reported back as succeeded', job.state==='succeeded', job.state);
check('job was rendered for the real platform', job.os_family===fam);
check('result records each dry-run step', job.result.steps.length>0 && job.result.dry_run===true,
  JSON.stringify(job.result).slice(0,140));

const lu=(await raw(`select state from citadel.local_user where username='agent_test_user'`))[0];
check('local user advanced pending → enabled', lu.state==='enabled', lu.state);

out.push('\n── EDR telemetry collector (real processes) ───────────────');
{
  const os_=await import('node:os'); const fs_=await import('node:fs');
  const tmp=fs_.mkdtempSync(os_.tmpdir()+'/citadel-tel-');
  process.env.CITADEL_SPOOL=tmp;
  const { TelemetryCollector }=await import('../packages/agent/src/collectors/telemetry.mjs');
  const c=new TelemetryCollector({hostname:'TEST-AGENT-HOST', seqFile:tmp+'/seq'});

  const first=await c.sample({full:true});
  check('collector samples real processes from this host', first.length>3, String(first.length));
  check('events carry a monotonic sequence',
    first.every((e,i)=>i===0||e.seq>first[i-1].seq));
  check('events name a real process', first.some(e=>!!e.process_name));
  check('parent linkage populated for at least one process',
    first.some(e=>e.parent_pid!==null&&e.parent_pid!==undefined));

  const second=await c.sample();
  check('steady state emits far fewer events than a full sample',
    second.length<first.length, `${first.length} → ${second.length}`);

  // sequence survives restart
  const c2=new TelemetryCollector({hostname:'TEST-AGENT-HOST', seqFile:tmp+'/seq'});
  check('sequence persists across restart', c2.seq>=c.seq, `${c.seq} → ${c2.seq}`);

  // spool and drain
  const depth0=c.spoolDepth();
  c.spool([{seq:9001,kind:'process',process_name:'spooled.exe'}]);
  check('spool accepts events when offline', c.spoolDepth()===depth0+1);
  const drained=c.drainSpool();
  check('spool drains in order', drained[0].process_name==='spooled.exe');
  check('spool empties after drain', c.spoolDepth()===0);

  // real ingestion through the API
  const evs=first.slice(0,20);
  const res=await fetch('http://127.0.0.1:8795/v1/agent/telemetry/events',{
    method:'POST',
    headers:{authorization:'Bearer agent-token','x-tenant-id':tenant,
             'content-type':'application/json'},
    body:JSON.stringify({hostname:'TEST-AGENT-HOST',events:evs})});
  const j=await res.json();
  check('real telemetry accepted by the API', j.accepted===evs.length,
    `${j.accepted}/${evs.length}`);

  const stored=await raw(`select count(*)::int n from citadel.telemetry_event
    where host_id=(select id from citadel.host where hostname='TEST-AGENT-HOST')`);
  check('telemetry persisted and queryable', stored[0].n===evs.length, String(stored[0].n));

  // a deliberate hole must be reported
  const gapRes=await fetch('http://127.0.0.1:8795/v1/agent/telemetry/events',{
    method:'POST',
    headers:{authorization:'Bearer agent-token','x-tenant-id':tenant,
             'content-type':'application/json'},
    body:JSON.stringify({hostname:'TEST-AGENT-HOST',
      events:[{seq:99999,kind:'file',file_path:'/tmp/gap'}]})});
  const gj=await gapRes.json();
  check('server detects and reports the sequence gap', !!gj.gap,
    JSON.stringify(gj.gap));

  const ev=await raw(`select count(*)::int n from citadel.audit_event
    where tenant_id='${tenant}' and action='edr.telemetry_gap'`);
  check('telemetry gap raises a durable audit event', ev[0].n>=1, String(ev[0].n));

  fs_.rmSync(tmp,{recursive:true,force:true});
  delete process.env.CITADEL_SPOOL;
}

out.push('\n── Security posture scan ──────────────────────────────────');
const scan=await agent.securityScan({dryRun:false});
check(`security scan ran ${scan.length} platform checks`, scan.length>=4, String(scan.length));
check('each check returns an id and name', scan.every(c=>c.id && c.name));

const tel=await agent.sendTelemetry();
check('telemetry accepted by API', tel.ok===true);

server.close();
console.log(out.join('\n'));
console.log(`\n${'═'.repeat(64)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass+fail} total`);
console.log('═'.repeat(64));
process.exit(fail?1:0);
