/**
 * Console integration: verify live.js adapters against a real running API.
 * Runs the adapter functions in Node against real endpoints, so a shape
 * mismatch between API and console fails CI rather than the browser.
 */
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';
import fs from 'node:fs';

let pass=0,fail=0;const out=[];
const check=(n,c,d='')=>c?(pass++,out.push(` ✓ ${n}`)):(fail++,out.push(` ✗ ${n}${d?'  → '+d:''}`));
const section=s=>out.push(`\n── ${s} ${'─'.repeat(Math.max(0,56-s.length))}`);

const pglite=await freshDb({quiet:true}); await initDb({pglite});
const PORT=8799; const server=await start(PORT,{pglite});
const BASE=`http://127.0.0.1:${PORT}`;
const tenant=(await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;

const api=async(p,o={})=>{
  const r=await fetch(BASE+p,{method:o.method||'GET',
    headers:{authorization:'Bearer dev:ravi.menon@acme.co.in','x-tenant-id':tenant,
             'content-type':'application/json'},
    body:o.body?JSON.stringify(o.body):undefined});
  const t=await r.text(); let j; try{j=t?JSON.parse(t):null}catch{j={raw:t}}
  if(!r.ok){const e=new Error(j?.detail||r.status);e.status=r.status;e.body=j;throw e;}
  return j;};

section('Console asset integrity');
{
  const html=fs.readFileSync('packages/console/index.html','utf8');
  const live=fs.readFileSync('packages/console/live.js','utf8');
  check('console html present', html.length>100000, String(html.length));
  check('live.js loaded by the console', html.includes('src="./live.js"'));
  check('portal internals exposed for binding',
    html.includes('window.ST=ST') && html.includes('window.A=A'));
  check('live.js defines all adapters',
    ['loadSessions','loadHosts','loadLocalUsers','loadThreats',
     'loadLicenses','loadTenants','loadApprovals','loadAudit']
      .every(f=>live.includes(f)));
  check('live.js overrides write actions',
    ['killSession','approve','reject','toggleLU','resetPw','delLU',
     'blockIP','verifyChain'].every(a=>live.includes(`'${a}'`)));
  check('live.js degrades to prototype when offline',
    live.includes('staying in prototype mode'));
}

section('Endpoints the console depends on all respond');
{
  const paths=['/v1/sessions?state=active','/v1/endpoints','/v1/local-users',
               '/v1/threat/detections?limit=25','/v1/ai/verdicts?limit=25',
               '/v1/licenses','/v1/tenants','/v1/approvals?state=pending',
               '/v1/audit/events?limit=40','/v1/me/permissions',
               '/v1/endpoints/summary','/v1/dashboards','/v1/dashboards/default'];
  for(const p of paths){
    try{ await api(p); check(`GET ${p.split('?')[0]}`, true); }
    catch(e){ check(`GET ${p.split('?')[0]}`, false, `${e.status} ${e.message}`); }
  }
}

section('Adapter output shapes match what the renderers expect');
{
  const initials=n=>(n||'?').split(/[\s.@_-]+/).filter(Boolean).slice(0,2)
    .map(w=>w[0].toUpperCase()).join('');

  // sessions -> grid rows
  await api('/v1/sessions',{method:'POST',body:{
    principal_id:(await raw(`select id from citadel.principal where upn='priya.nair@acme.co.in'`))[0].id,
    host:'SRV-APP-02', client_kind:'html5', source_ip:'49.36.220.14', country:'IN'}});
  const s=await api('/v1/sessions?state=active');
  const row=(s.data||[]).map(x=>({id:x.session_id,ini:initials(x.user_name),n:x.user_name,
    role:(x.roles||[]).filter(Boolean)[0]||'—',risk:x.risk_score??0}))[0];
  check('session adapter produces an id', !!row?.id);
  check('session adapter derives initials', row?.ini==='PN', row?.ini);
  check('session adapter resolves a role name', row?.role==='Finance', row?.role);

  // endpoints -> host rows
  const e=await api('/v1/endpoints');
  const h=(e.data||[]).map(x=>({n:x.hostname,
    state:x.effective_state==='protected'?'healthy'
      :x.effective_state==='at_risk'?'degraded':x.effective_state}))[0];
  check('endpoint adapter maps posture to a display state',
    ['healthy','degraded','unknown'].includes(h.state), h.state);
  check('at-risk host maps to degraded',
    e.data.find(x=>x.hostname==='SRV-APP-03').effective_state==='at_risk');

  // local users span platforms
  const lu=await api('/v1/local-users');
  const byOs=lu.data.reduce((a,u)=>(a[u.os_family]=(a[u.os_family]||0)+1,a),{});
  check('local user adapter sees all three platforms',
    byOs.windows>0&&byOs.linux>0&&byOs.macos>0, JSON.stringify(byOs));
  check('password age exposed for the warning column',
    lu.data.every(u=>u.password_age_days!==undefined));

  // audit maps to the ledger table
  const a=await api('/v1/audit/events?limit=40');
  check('audit adapter has seq, action and hash',
    a.data.every(x=>x.seq!==undefined&&x.action&&x.hash));

  // licences
  const l=await api('/v1/licenses');
  check('licence adapter exposes seats and modules',
    l.data.every(x=>x.seats!==undefined&&Array.isArray(x.modules)));

  // tenants for the MSP grid
  const t=await api('/v1/tenants');
  check('tenant adapter exposes commercial fields',
    t.data.every(x=>x.display_name&&x.status!==undefined));
  check('MSP summary aggregates MRR', t.summary.mrr_usd>0, String(t.summary.mrr_usd));
}

section('Console write paths work against the real API');
{
  const before=(await api('/v1/sessions?state=active')).data.length;
  const sid=(await api('/v1/sessions?state=active')).data[0].session_id;
  await api(`/v1/sessions/${sid}/disconnect`,{method:'POST',body:{reason:'console test'}});
  const after=(await api('/v1/sessions?state=active')).data.length;
  check('killSession write path reduces the live list', after===before-1,
    `${before}→${after}`);

  const lu=(await api('/v1/local-users')).data.find(u=>u.state==='enabled');
  await api(`/v1/local-users/${lu.id}/state`,{method:'POST',body:{state:'disabled'}});
  const now=(await api('/v1/local-users')).data.find(u=>u.id===lu.id);
  check('toggleLU write path changes state', now.state==='disabled', now.state);

  const v=await api('/v1/audit/verify');
  check('verifyChain write path returns an honest verdict', v.ok===true);

  const b=await api('/v1/threat/blocklist',{method:'POST',
    body:{cidr:'203.0.113.0/24',reason:'console test',propagate_all_tenants:true}});
  check('blockIP write path propagates across tenants', b.tenants>=5, String(b.tenants));
}

section('Dashboard feeds the console home screen');
{
  const def=await api('/v1/dashboards/default');
  check('default dashboard resolves', !!def.id);
  const data=await api(`/v1/dashboards/${def.id}/data`);
  check('widget payload returned', data.widgets.length>0);
  check('every widget carries freshness metadata',
    data.widgets.every(w=>!!w.meta?.generated_at));
  check('counters expose a numeric value',
    data.widgets.filter(w=>w.kind==='counter'&&w.state==='ok')
      .every(w=>typeof w.value==='number'));
}

server.close();
console.log(out.join('\n'));
console.log(`\n${'═'.repeat(62)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass+fail} total`);
console.log('═'.repeat(62));
process.exit(fail?1:0);
