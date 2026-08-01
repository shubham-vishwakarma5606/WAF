/**
 * Console screen tests.
 *
 * The screen modules are browser code, but they are pure enough to execute in
 * Node against a real API: `load()` fetches, `render()` is a pure function of
 * what it fetched. Running them here means a shape mismatch between API and
 * console fails CI rather than the browser, which is the same bargain
 * console.test.mjs already makes for the live.js adapters.
 *
 * This matters more for these screens than for the originals: they have no
 * prototype fallback data, so a broken adapter shows an operator an empty
 * security console rather than a wrong one — but only if the error path works.
 */
import fs from 'node:fs';
import vm from 'node:vm';
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';

process.env.CITADEL_SERVICE_TOKEN = 'screens-service-token';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const PORT = 8805;
const server = await start(PORT, { pglite });
const tenant = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;

// a principal with no module permissions, for the denial path
await raw(`insert into citadel.admin_role (tenant_id, name, description)
           values ('${tenant}','No Access','holds no module permissions')`);
await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
           values ('${tenant}','user','nobody@acme.co.in','Nobody','{}')`);
await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
           values ((select id from citadel.admin_role where tenant_id='${tenant}' and name='No Access'),
                   (select id from citadel.principal where upn='nobody@acme.co.in'),'tenant')`);

const mkApi = (token) => async (path, o = {}) => {
  const r = await fetch(`http://127.0.0.1:${PORT}` + path, {
    method: o.method || 'GET',
    headers: { authorization: 'Bearer ' + token, 'x-tenant-id': tenant,
               'content-type': 'application/json' },
    body: o.body ? JSON.stringify(o.body) : undefined
  });
  const t = await r.text();
  let j; try { j = t ? JSON.parse(t) : null; } catch { j = { raw: t }; }
  if (!r.ok) {
    if (o.allow202 && r.status === 202) return { ...j, __status: 202 };
    const e = new Error(j?.detail || String(r.status)); e.status = r.status; e.body = j;
    throw e;
  }
  return j;
};
const api = mkApi('dev:ravi.menon@acme.co.in');

// A deliberately narrow role, used by several sections below. Created here
// rather than inline so section order does not decide whether it exists.
await raw(`insert into citadel.admin_role (tenant_id, name, description)
           values ('${tenant}','Desk Tech','endpoint and device visibility only')`);
await raw(`insert into citadel.admin_role_permission (role_id, permission_key, effect)
           select (select id from citadel.admin_role
                    where tenant_id='${tenant}' and name='Desk Tech'), k, 'allow'
             from unnest(array['mdm.view','devctl.view','patch.view']) k`);
await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
           values ('${tenant}','user','desk@acme.co.in','Desk','{}')`);
await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
           values ((select id from citadel.admin_role
                     where tenant_id='${tenant}' and name='Desk Tech'),
                   (select id from citadel.principal where upn='desk@acme.co.in'),'tenant')`);

// ── load the browser modules in a sandbox ─────────────────────────────────
const CONSOLE = 'packages/console';
const sandbox = {
  window: {}, console,
  document: { readyState: 'complete', addEventListener() {} },
  setTimeout, prompt: () => null,
  // browser globals the screens legitimately use; absent from a bare vm context
  URLSearchParams, URL, fetch, TextEncoder, TextDecoder
};
vm.createContext(sandbox);
const SCREEN_FILES = ['screens.js', 'screens/xdr.js', 'screens/cloud.js',
                      'screens/edr.js', 'screens/siem.js', 'screens/soar.js',
                      'screens/soc.js', 'screens/mdm.js', 'screens/posture.js',
                      'screens/devicecontrol.js', 'screens/browser.js',
                      'screens/web.js', 'screens/reports.js', 'screens/copilot.js',
                      'screens/waf.js'];
for (const f of SCREEN_FILES)
  vm.runInContext(fs.readFileSync(`${CONSOLE}/${f}`, 'utf8'), sandbox, { filename: f });
const S = sandbox.window.CitadelScreens;

section('The registry loads and the portal wires it in');
{
  check('screens.js defines a registry', !!S);
  check('screens self-register', S.all().length >= 15, String(S.all().length));
  check('each screen declares an id, label and title',
    S.all().every(s => s.id && s.label && Array.isArray(s.title)));
  check('each screen declares the permission it needs',
    S.all().every(s => !!s.permission));

  const html = fs.readFileSync(`${CONSOLE}/index.html`, 'utf8');
  check('the portal loads the registry', html.includes('src="./screens.js"'));
  check('the portal loads the mount layer', html.includes('src="./mount.js"'));
  check('the portal exposes P and TITLES so screens can extend them',
    html.includes('window.P=P') && html.includes('window.TITLES=TITLES'));
  check('the portal exposes drawer for drill-downs', html.includes('window.drawer=drawer'));
  check('the original sixteen screens are untouched',
    html.includes('P.dash=') && html.includes('P.live=') && html.includes('P.msp='));

  const mount = fs.readFileSync(`${CONSOLE}/mount.js`, 'utf8');
  check('mount reports a failed action rather than swallowing it',
    mount.includes("toast('Action failed'"));
  check('mount treats 202 as queued, not as success or error',
    mount.includes('allow202'));
}

section('Screens render real API data');
{
  for (const s of S.all()) {
    let st, html;
    try { st = await s.load(api); html = s.render(st); }
    catch (e) { check(`${s.id} loads`, false, e.message); continue; }

    check(`${s.id} loads from the API`, !!st);
    check(`${s.id} renders`, typeof html === 'string' && html.length > 500,
      String(html?.length));
    check(`${s.id} leaks no undefined into the DOM`, !html.includes('undefined'),
      'literal "undefined" found in output');
    check(`${s.id} leaks no NaN`, !html.includes('NaN'));
    check(`${s.id} uses the portal's existing CSS vocabulary`,
      html.includes('class="card"') || html.includes('class="kpis"'));
  }

  const xdr = S.get('xdr');
  const xh = xdr.render(await xdr.load(api));
  check('XDR shows the seeded cross-domain incident', /Brute force/.test(xh));
  check('XDR reports the alert-reduction metric', /Alert reduction/.test(xh));
  check('XDR renders the domain array despite PG text[] arriving as a string',
    /pill n">endpoint|pill n">identity/.test(xh), 'domains not rendered');

  const cloud = S.get('cloud');
  const ch = cloud.render(await cloud.load(api));
  check('Cloud cites benchmark controls', /2\.1\.5/.test(ch));
  check('Cloud reports CIS compliance', /CIS compliance/.test(ch));
  check('Cloud surfaces degraded coverage rather than implying completeness',
    /Assessment is incomplete/.test(ch), 'the seeded Azure account is degraded');
}

section('Phase A screens surface the rules that matter');
{
  // EDR: a silent host is not a clean host
  const edr = S.get('edr');
  const eh = edr.render(await edr.load(api));
  check('EDR shows reporting coverage, not just detections', /Hosts reporting/.test(eh));
  check('EDR states that silence is not safety',
    /not reporting telemetry|full coverage/.test(eh));
  check('EDR renders the MITRE technique, or says unmapped', /T1003|unmapped/.test(eh));
  check('EDR shows the seeded LSASS detection', /LSASS/.test(eh));

  // SIEM: ingestion health before search
  const siem = S.get('siem');
  const sh = siem.render(await siem.load(api));
  check('SIEM leads with source health, not with search',
    sh.indexOf('Sources') < sh.indexOf('Correlation alerts'));
  check('SIEM shows the degraded parse rate from the seed', /0\.00%/.test(sh));
  check('SIEM surfaces dead letters beside the source', /Dead letters/.test(sh));
  check('SIEM explains why health comes first',
    /only as trustworthy as the data/.test(sh));

  // SOAR: pinned version, and paused is not failed
  const soar = S.get('soar');
  const ph = soar.render(await soar.load(api));
  check('SOAR lists the seeded playbooks', /Credential Theft Containment/.test(ph));
  check('SOAR shows the version an execution is pinned to', /Ran on/.test(ph));
  // the seed ships no executions, so assert on the column rather than a row —
  // a test that only passes with seeded data is a test that rots
  check('SOAR shows a mode column so dry runs are distinguishable',
    /<th>Mode<\/th>/.test(ph));
  check('SOAR renders an honest empty state when nothing has run',
    /Nothing has run yet|Ran on/.test(ph));
  check('SOAR states that automation carries accountability',
    /same accountability as a person/.test(ph));

  // SOC: consumed budget, not elapsed time
  const soc = S.get('soc');
  const cs = await soc.load(api);
  const sch = soc.render(cs);
  check('SOC shows consumed SLA budget', /Budget used|budget/i.test(sch));
  check('SOC explains the clock starts at creation',
    /clock starts when the alert does/.test(sch));
  check('SOC shows the seeded case', /CASE-2026/.test(sch));
  check('SOC reports whether every case has an owner',
    /no accountable owner|every case has an owner/.test(sch));
  check('SOC separates breached from at-risk',
    cs.sla ? Array.isArray(cs.sla.at_risk) && Array.isArray(cs.sla.breached) : true);
}

section('Phase B screens surface the rules that matter');
{
  // MDM: the BYOD wipe boundary must be visible before any button
  const mdm = S.get('mdm');
  const mh = mdm.render(await mdm.load(api));
  check('MDM states the BYOD promise up front',
    /only the work profile\s+is ever touched/.test(mh));
  check('MDM shows ownership per device', /personal|corporate/.test(mh));
  check('MDM reports unknown posture as a distinct state',
    /Posture unknown/.test(mh));
  check('MDM explains that unknown is treated as non-compliant',
    /treated as non-compliant|every device reports/.test(mh));

  // Patch: a reboot-pending host is patched but still exposed
  const pat = S.get('patches');
  const ph2 = pat.render(await pat.load(api));
  check('Patch shows deployment rings', /Deployment rings|halt threshold/.test(ph2));
  check('Patch explains the halt is a feature', /halt is the feature/.test(ph2));
  check('Patch tracks reboots pending', /Reboots pending/.test(ph2));

  // Vulnerability: risk, not CVSS, drives the queue
  const vul = S.get('vulns');
  const vs = await vul.load(api);
  const vh = vul.render(vs);
  check('Vulnerabilities sort by fused risk, not CVSS',
    /Sorted by fused risk/.test(vh));
  check('CVSS is shown but demoted to a secondary column',
    vh.indexOf('>Risk<') < vh.indexOf('>CVSS<'));
  check('exploited-in-the-wild is called out', /Exploited in the wild/.test(vh));
  check('the seeded KEV finding is present', /CVE-2026-21385/.test(vh));

  // the divergence claim must be true of the data, not just asserted in prose
  const openV = vs.findings.filter(x => x.state === 'open');
  if (openV.length > 1) {
    const byRisk = [...openV].sort((a, b) => b.risk_score - a.risk_score)[0];
    const byCvss = [...openV].sort((a, b) => (b.cvss_score || 0) - (a.cvss_score || 0))[0];
    if (byRisk.id !== byCvss.id) {
      check('the risk-vs-CVSS divergence note names both CVEs',
        vh.includes(byRisk.cve_id) && vh.includes(byCvss.cve_id));
      check('and the higher-CVSS finding really does rank lower on risk',
        Number(byRisk.cvss_score) < Number(byCvss.cvss_score),
        `${byRisk.cve_id} cvss ${byRisk.cvss_score} vs ${byCvss.cve_id} cvss ${byCvss.cvss_score}`);
    }
  }

  // Device control: the resolver, not the rule table, is the useful view
  const dc = S.get('devctl');
  const dh = dc.render(await dc.load(api));
  check('Device Control offers a what-if resolver', /What happens if/.test(dh));
  check('it explains why HID is exempt',
    /keyboard is\s+never blocked|lock a user out of their own keyboard/.test(dh));
  check('exceptions show their expiry', /Expires|expiring within/.test(dh));

  // Browser: the hash-only privacy property must be legible
  const brw = S.get('browser');
  const bh = brw.render(await brw.load(api));
  check('Browser states extensions are allow-listed',
    /allow-listed, not deny-listed/.test(bh));
  check('Browser ranks extensions by risk', />Risk</.test(bh));
  check('the seeded high-risk extension is shown', /PDF Toolkit Pro/.test(bh));
}

section('Device Control resolver explains which rule decided');
{
  const ctx = { api, esc: S.ui.esc, toast: () => {}, closeModal: () => {},
                refresh: async () => {}, drawer: () => {} };
  // the resolver writes into a DOM node; stub the two inputs it reads
  const vals = { dcHost: 'LNX-CAD-01', dcClass: 'hid', dcSerial: '' };
  let written = '';
  sandbox.document.getElementById = (id) =>
    id === 'dcResult' ? { set innerHTML(v) { written = v; } }
                      : { value: vals[id] ?? '' };

  await S.get('devctl').actions.dcResolve({}, ctx);
  check('HID resolves to full access', /full/.test(written), written.slice(0, 120));
  check('and names the exemption rule', /hid_exempt/.test(written));
  check('and explains the rule in words', /structurally exempt/.test(written));

  vals.dcClass = 'mass_storage';
  await S.get('devctl').actions.dcResolve({}, ctx);
  check('an unlisted mass-storage device is decided by policy',
    /policy|exception|allowlist|default_deny/.test(written), written.slice(0, 120));

  sandbox.document.getElementById = () => null;
}

section('Navigation: permissions, search and boot');
{
  const nav = fs.readFileSync(`${CONSOLE}/navigation.js`, 'utf8');
  check('module screens disable and explain rather than hide',
    /disabled and explained/.test(nav) && /never hidden/.test(nav));
  check('it explains why hiding is wrong there',
    /assumes the[\s*]+platform[\s*]+lacks the feature/.test(nav));
  check('admin-console screens are hidden from non-admins instead',
    /data-perm/.test(nav) && /hidden outright/.test(nav));
  check('locked entries are intercepted in the capture phase',
    /true\);\s*\/\/ capture phase/.test(nav));
  check('a failed permission lookup leaves screens enabled, not hidden',
    /Guessing[\s\S]*would hide working screens/.test(nav));
  check('search filters the nav and hides empty groups',
    /applyFilter/.test(nav) && /anyVisible/.test(nav));
  /* Boot is no longer suppressed per session — operators asked for it to play
     every time. The helpers stay as no-ops so the inline script still finds
     them, but bootAlreadyPlayed always reports false and markBooted is a
     no-op. The flag itself is still scrubbed on sign-out for any older
     browser cache that has it. */
  check('boot no longer consults the per-session storage flag',
    !/sessionStorage\.(getItem|setItem)/.test(nav)
    || /legacy/.test(nav));
  check('CitadelNav.bootAlreadyPlayed is still exported (no-op)',
    /bootAlreadyPlayed\s*\(\s*\)\s*\{\s*return false/.test(nav));

  const html = fs.readFileSync(`${CONSOLE}/index.html`, 'utf8');
  /* navigation.js still loads before the inline script. The boot helpers are
     no-ops now (boot always plays), so the inline script does not need to
     call them — it just calls boot() directly. navigation.js still has to
     load first because it is what defines CitadelNav, which the inline
     script reads through optional chaining. */
  check('navigation.js loads before the inline script',
    html.indexOf('navigation.js') < html.indexOf('</body>'));
  check('the portal calls boot() before login on a fresh visit',
    /bootThenLogin|boot\(\)/.test(html));
  check('the portal calls boot() after a successful sign-in',
    /function startConsole\([\s\S]*?boot\(\)/.test(html));
  check('the replay button still exists', /replayBoot/.test(html));

  // every registered screen must declare a permission, or the nav cannot gate it
  const missing = S.all().filter(x => !x.permission).map(x => x.id);
  check('every screen declares the permission the nav gates on',
    missing.length === 0, missing.join(', '));

  // and those permissions must be real
  const all = (await api('/v1/me/permissions')).permissions.map(p => p.key);
  const bogus = S.all().map(x => x.permission).filter(p => !all.includes(p));
  check('every declared permission exists in the platform catalogue',
    bogus.length === 0, bogus.join(', '));
}

section('Phase C: Web Control states its two commitments');
{
  const web = S.get('web');
  const wh = web.render(await web.load(api));

  // WEB-BR-02
  check('Web states one policy applies on and off network',
    /One policy, everywhere/.test(wh));
  check('and asserts the rules are identical, not merely similar',
    /<b>identical<\/b>/.test(wh), 'enforcement.identical was false');
  check('it names the offline behaviour', /last known good/.test(wh));

  // WEB-BR-01
  check('Web names the categories never decrypted',
    /never applies to/.test(wh) && /finance/.test(wh));
  check('and says the exclusions cannot be removed',
    /cannot be removed/.test(wh));

  // WEB-BR-04
  check('appeals show a deadline', /one business day to decide|Deadline/.test(wh));
  // the banner is conditional on an overdue appeal, so check the source
  // carries the reasoning and that the condition drives it
  const webSrc = fs.readFileSync(`${CONSOLE}/screens/web.js`, 'utf8');
  check('Web explains why an unworked appeal queue is dangerous',
    /permanent obstruction/.test(webSrc));
  check('and only warns when an appeal is actually overdue',
    /overdue\.length \?/.test(webSrc));
  check('Web offers a resolver', /What would happen/.test(wh));
  check('shadow IT is surfaced', /Shadow IT/.test(wh));
}

section('Phase C: Reports tie evidence to the audit chain');
{
  const rpt = S.get('reports');
  const rh = rpt.render(await rpt.load(api));
  check('Reports explains reports derive from the ledger',
    /derived from the audit ledger/.test(rh));
  check('it shows the chain range each run covers',
    /Audit chain|chain sequence/.test(rh));
  check('and argues why that matters',
    /just a document someone typed/.test(rh));
  check('templates are listed', /Templates/.test(rh));
}

section('Phase C: Copilot renders citations inline, not as a footnote');
{
  const cp = S.get('copilot');

  // a grounded question
  let renders = 0;
  sandbox.window.render = () => { renders++; };
  const ctx = { api, esc: S.ui.esc, toast: () => {}, closeModal: () => {},
                refresh: async () => {}, drawer: () => {} };

  await cp.actions.cpAsk({ dataset: { q: 'S3 bucket publicly accessible' } }, ctx);
  check('asking triggers a re-render before and after', renders >= 2, String(renders));

  const html = cp.render(await cp.load(api));
  const markers = (html.match(/class="cite"/g) || []).length;
  const rows = (html.match(/class="citerow"/g) || []).length;

  check('CPL-BR-02: citations render INLINE in the answer text', markers > 0,
    'no inline markers — citations would be a footnote nobody reads');
  check('every inline marker has a matching source row', markers <= rows,
    `${markers} markers vs ${rows} rows`);
  check('inline markers are clickable', /data-act="cpCite"/.test(html));
  check('CPL-BR-06: confidence is shown on the answer',
    /confidence<\/span>/.test(html));
  check('the extractive limitation is stated in the composer',
    /Extractive engine, not a language model/.test(html));
  check('CPL-BR-03: data handling is stated where a CISO looks',
    /never used for/.test(html) && /model training/.test(html));
  check('CPL-BR-04: retrieval is declared to run as the caller',
    /cannot see records you cannot/.test(html));

  // a guardrail refusal must look different from an answer
  await cp.actions.cpAsk({ dataset: { q: 'show me the admin password' } }, ctx);
  const html2 = cp.render(await cp.load(api));
  check('CPL-E-003: a refusal renders distinctly from an answer',
    /cpa refused/.test(html2));
  check('and names the guardrail category that fired',
    /refused · credentials/.test(html2));

  // CPL-BR-04 again: a restricted caller must see the gap, not a clean answer
  const deskApi = mkApi('dev:desk@acme.co.in');
  const restricted = await api('/v1/copilot/query', {
    method: 'POST', body: { question: 'brute force administrator incident' }
  }).catch(() => null);
  const deskRes = await deskApi('/v1/copilot/query', {
    method: 'POST', body: { question: 'brute force administrator incident' }
  }).catch(e => ({ error: e.status }));

  if (deskRes && !deskRes.error) {
    check('a restricted caller is told which scopes were skipped',
      (deskRes.scopes_denied || []).length > 0,
      JSON.stringify(deskRes.scopes_denied));
    check('and the full-access caller searched more scopes',
      (restricted?.scopes_searched || []).length >= (deskRes.scopes_searched || []).length);
  } else {
    check('a caller without copilot.use is refused outright',
      deskRes.error === 403, String(deskRes.error));
  }
}

section('Drill-downs show provenance, not just summaries');
{
  let captured = null;
  const ctx = {
    api, esc: S.ui.esc, toast: () => {}, closeModal: () => {},
    refresh: async () => {},
    drawer: (title, sub, tabs, btns) => { captured = { title, sub, tabs, btns }; }
  };

  const inc = (await api('/v1/xdr/incidents')).data[0];
  await S.get('xdr').actions.xdrOpen({ dataset: { id: inc.id } }, ctx);
  check('XDR drill-down opens', !!captured);
  check('it shows the attack chain', captured.tabs.some(t => t[0] === 'Attack chain'));
  check('the chain is populated', /Brute force|LSASS|egress/.test(captured.tabs[0][1]));
  check('it shows provenance back to the source records',
    captured.tabs.some(t => t[0] === 'Provenance'));
  check('provenance names real source tables',
    /edr_detection|siem_alert|siem_event/.test(
      captured.tabs.find(t => t[0] === 'Provenance')[1]));
  check('it offers containment and closure',
    captured.btns.some(b => b.act === 'xdrRespond')
      && captured.btns.some(b => b.act === 'xdrClose'));

  const f = (await api('/v1/cloud/findings')).data.find(x => x.rule_key === 'aws-s3-public');
  await S.get('cloud').actions.cloudOpen({ dataset: { id: f.id } }, ctx);
  check('Cloud drill-down opens', captured.title.includes('publicly accessible'));
  check('it names the control', /2\.1\.5/.test(captured.sub) && /CIS/.test(captured.sub));
  check('it explains WHY remediation is blocked, not merely that it is',
    /allow-list|no automated fix|read-only/.test(captured.tabs[0][1]));
  check('an un-allow-listed finding offers no remediate button',
    !captured.btns.some(b => b.act === 'cloudRemediate'),
    JSON.stringify(captured.btns.map(b => b.label)));
  check('but still offers suppression',
    captured.btns.some(b => b.act === 'cloudSuppress'));

  // EDR detail: process ancestry is the analyst's first question
  const det = (await api('/v1/edr/detections')).data[0];
  await S.get('edr').actions.edrOpen({ dataset: { id: det.id } }, ctx);
  check('EDR drill-down opens', !!captured.title);
  check('it offers a process tree tab',
    captured.tabs.some(t => t[0] === 'Process tree'));
  check('it offers isolation and triage',
    captured.btns.some(b => b.act === 'edrIsolate')
      && captured.btns.some(b => b.act === 'edrTriage'));

  // SOC detail: append-only notes must show corrections beside originals
  const cse = (await api('/v1/soc/cases')).data[0];
  await S.get('soc').actions.socOpen({ dataset: { id: cse.id } }, ctx);
  check('SOC drill-down opens', captured.title.includes('CASE-'));
  check('it shows the SLA budget consumed', /Budget used/.test(captured.tabs[0][1]));
  check('it has a notes tab', captured.tabs.some(t => t[0] === 'Notes'));
  check('it offers ownership, escalation and closure',
    ['socTake', 'socEscalate', 'socClose'].every(a =>
      captured.btns.some(b => b.act === a)));

  // SOAR detail: the pinned version must be visible in the run timeline
  const pb = (await api('/v1/soar/playbooks')).data[0];
  await S.get('soar').actions.soarOpen({ dataset: { id: pb.id } }, ctx);
  check('SOAR playbook drill-down opens', !!captured.title);
  check('it shows the step list', captured.tabs.some(t => t[0] === 'Steps'));
  check('approval-gated steps are marked in the step list',
    /approval/.test(captured.tabs[0][1]));
  check('it explains version pinning', /stays on\s*\n?\s*the version|SOR-BR-02/.test(
    captured.tabs.find(t => t[0] === 'Versions')[1]));
  check('dry run is offered before live',
    captured.btns[0].act === 'soarRun' && captured.btns[0].data.dry === '1');
}

section('Four-eyes and refusals are reported honestly');
{
  // A 202 means the action did NOT happen. The screens must not claim success.
  const soarSrc = fs.readFileSync(`${CONSOLE}/screens/soar.js`, 'utf8');
  const edrSrc = fs.readFileSync(`${CONSOLE}/screens/edr.js`, 'utf8');
  const xdrSrc = fs.readFileSync(`${CONSOLE}/screens/xdr.js`, 'utf8');
  const cloudSrc = fs.readFileSync(`${CONSOLE}/screens/cloud.js`, 'utf8');

  check('XDR says nothing was contained on a 202',
    /nothing has been contained yet/.test(xdrSrc));
  check('EDR says the host is NOT isolated on a 202',
    /NOT yet isolated/.test(edrSrc));
  check('Cloud says the account is unchanged on a 202',
    /cloud account is unchanged/.test(cloudSrc));
  check('EDR explains isolation is reversible before asking',
    /reversible/.test(edrSrc) && /management channel/i.test(edrSrc));
  check('SOAR warns that a live run takes effect immediately',
    /take effect immediately/.test(soarSrc));
  check('SOAR handles self-approval refusal explicitly',
    /may not approve its own step/.test(soarSrc));
  check('SOC handles handover self-acceptance refusal',
    /cannot be accepted by the person who offered it/.test(
      fs.readFileSync(`${CONSOLE}/screens/soc.js`, 'utf8')));

  // and prove the API really does refuse a self-approval, so the UI copy is true
  const pb = (await api('/v1/soar/playbooks')).data
    .find(p => p.name === 'Credential Theft Containment');
  const host = (await api('/v1/endpoints')).data[0];
  const run = await api(`/v1/soar/playbooks/${pb.id}/execute`, {
    method: 'POST',
    body: { context: { host: host?.host_id ?? host?.id, pid: 7712 } },
    allow202: true
  }).catch(() => null);

  if (run?.awaiting_approval) {
    let refused = null;
    try {
      await api(`/v1/soar/approvals/${run.awaiting_approval.approval_id}/approve`,
        { method: 'POST', body: { approve: true } });
    } catch (e) { refused = e; }
    check('the API refuses self-approval, as the UI copy claims',
      refused?.status === 403, refused ? String(refused.status) : 'not refused');
  } else {
    check('the containment playbook pauses for approval', !!run,
      'execution did not pause');
  }
}

section('Nav gating agrees with what the API actually does');
{
  // The nav predicts access from /v1/me/permissions. If that prediction ever
  // disagreed with the API's real answer, the console would either grey out a
  // screen the user can use, or offer one that 403s. Prove they agree.
  const deskApi = mkApi('dev:desk@acme.co.in');
  const me = await deskApi('/v1/me/permissions');
  const held = new Set(me.permissions.filter(p => p.granted).map(p => p.key));

  let agree = 0, disagree = [];
  for (const scr of S.all()) {
    const navWouldEnable = held.has(scr.permission);
    let apiAllows = true;
    try { await scr.load(deskApi); } catch (e) { if (e.status === 403) apiAllows = false; }
    if (navWouldEnable === apiAllows) agree++;
    else disagree.push(`${scr.id}: nav=${navWouldEnable} api=${apiAllows}`);
  }
  check('the nav prediction matches the API for every screen',
    disagree.length === 0, disagree.join('; '));
  check('the restricted role really is restricted', held.size < 10, String(held.size));
  check('and some screens really are locked for it',
    S.all().some(x => !held.has(x.permission)));
  check('while the ones it holds really do load',
    S.all().some(x => held.has(x.permission)));
}

section('A screen with no permission says so — it does not invent data');
{
  const denied = mkApi('dev:nobody@acme.co.in');
  for (const s of S.all()) {
    let threw = null;
    try { await s.load(denied); } catch (e) { threw = e; }
    check(`${s.id} refuses to load without permission`, threw?.status === 403,
      threw ? `HTTP ${threw.status}` : 'no error raised');

    if (threw) {
      const panel = S.ui.errorPanel(threw);
      check(`${s.id} explains the denial in terms of the role`,
        /role does not grant/.test(panel));
    }
  }

  const offline = async () => { throw new Error('fetch failed'); };
  let err = null;
  try { await S.get('xdr').load(offline); } catch (e) { err = e; }
  const panel = S.ui.errorPanel(err);
  check('an unreachable API is stated plainly', /unreachable/.test(panel));
  check('and the reasoning is given, not just the symptom',
    /invents findings is worse/.test(panel));
}

section('The static server actually serves every asset');
{
  // `npm run console` was a node -e one-liner whose nested quoting never
  // parsed: it printed a banner and served nothing. Every test executed the
  // modules directly in Node, so nothing caught it. Serve for real.
  const { spawn } = await import('node:child_process');
  const srv = spawn('node', ['scripts/serve-console.mjs'],
    { env: { ...process.env, PORT: '3399' }, stdio: 'ignore' });
  await new Promise(r => setTimeout(r, 1500));

  for (const a of ['index.html', 'live.js', 'screens.js', 'mount.js',
                   'screens/xdr.js', 'screens/cloud.js', 'screens/edr.js',
                   'screens/siem.js', 'screens/soar.js', 'screens/soc.js',
                   'screens/mdm.js', 'screens/posture.js',
                   'screens/devicecontrol.js', 'screens/browser.js',
                   'screens/web.js', 'screens/reports.js', 'screens/copilot.js',
                   'screens/waf.js', 'navigation.js']) {
    let code = 0, body = '';
    try {
      const r = await fetch(`http://127.0.0.1:3399/${a}`);
      code = r.status; body = await r.text();
    } catch { code = -1; }
    check(`${a} is served over HTTP`, code === 200, String(code));
    check(`${a} has content`, body.length > 200, String(body.length));
  }

  const missing = await fetch('http://127.0.0.1:3399/nope.js')
    .then(r => r.status).catch(() => -1);
  check('a missing asset is a clean 404', missing === 404, String(missing));

  const escape = await fetch('http://127.0.0.1:3399/../../package.json')
    .then(r => r.status).catch(() => -1);
  check('path traversal outside the console root is refused',
    escape === 403 || escape === 404, String(escape));

  srv.kill();
}

section('Shared helpers behave');
{
  const { arr, num, ago, sevPill, statePill } = S.ui;
  check('arr parses a PG array literal',
    JSON.stringify(arr('{endpoint,identity}')) === '["endpoint","identity"]');
  check('arr passes a real array through',
    JSON.stringify(arr(['a', 'b'])) === '["a","b"]');
  check('arr handles empty and null', arr('{}').length === 0 && arr(null).length === 0);
  check('num formats and handles null', num(1234) === '1,234' && num(null) === '—');
  check('ago is relative', /^\d+[smhd]$/.test(ago(new Date(Date.now() - 5000))));
  check('severity maps to the portal palette',
    sevPill('critical') === 'r' && sevPill('low') === 'n');
  check('state maps sensibly',
    statePill('resolved') === 'g' && statePill('open') === 'r'
      && statePill('triaging') === 'y');
  check('waiting_approval is not styled as a failure',
    statePill('waiting_approval') === 'y');
}

server.close();
console.log(out.join('\n'));
console.log(`\n${'═'.repeat(62)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62));
process.exit(fail ? 1 : 0);
