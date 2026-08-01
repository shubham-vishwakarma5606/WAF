/**
 * Console gate and production-readiness — structural guarantees.
 *
 * The API half of this work has behavioural tests (auth-local, agent-jobs).
 * This suite pins the console half without a browser: the login gate must
 * exist in the markup and be consulted before the boot sequence; the
 * compressed boot must stay compressed; the demo estate must stay deleted;
 * the agent console UI must exist and call the right endpoints; the sidebar
 * must restrict itself for non-admins.
 *
 * Static checks are the right tool for the same reason console.test.mjs uses
 * them: the failure mode being guarded is "someone removed the gate in a
 * merge", which is a text property of the file.
 */
import fs from 'node:fs';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

const html = fs.readFileSync('packages/console/index.html', 'utf8');
const auth = fs.readFileSync('packages/console/auth.js', 'utf8');
const live = fs.readFileSync('packages/console/live.js', 'utf8');
const nav  = fs.readFileSync('packages/console/navigation.js', 'utf8');
const mount = fs.readFileSync('packages/console/mount.js', 'utf8');
const agentScreen = fs.readFileSync('packages/console/screens/agent.js', 'utf8');

section('Access gate: the console cannot open without a session');
{
  check('the login overlay exists', html.includes('id="login"'));
  check('auth.js loads before the inline script',
    /<script src="\.\/navigation\.js"><\/script>\s*<!--[^]*?-->\s*<script src="\.\/auth\.js"><\/script>\s*<\/head>/.test(html)
    || html.indexOf('src="./auth.js"') > -1 && html.indexOf('src="./auth.js"') < html.indexOf('/* ═════'));
  check('sign-in pane with username + password fields',
    html.includes('id="lpSignin"') && html.includes('autocomplete="username"')
    && html.includes('autocomplete="current-password"'));
  check('two-factor pane exists', html.includes('id="lp2fa"') && html.includes('one-time-code'));
  check('create-new-user pane exists', html.includes('id="lpRegister"'));
  check('forgot-password pane exists', html.includes('id="lpForgot"'));
  check('reset-password pane exists', html.includes('id="lpReset"'));
  check('errors announce themselves politely (aria-live)',
    (html.match(/class="lerr"[^>]*aria-live="assertive"/g) || []).length >= 4);
  check('the inline script consults the gate before booting',
    html.includes('CitadelAuth?.hasSession?.()') && html.includes('showLogin'));
  check('the gate fails closed when auth.js cannot load',
    !html.includes('if (window.CitadelAuth?.hasSession?.()) startConsole();\nelse startConsole();'));

  check('auth.js talks to the real login endpoint', auth.includes('/v1/auth/login'));
  check('auth.js completes 2FA via the challenge endpoint', auth.includes('/v1/auth/login/2fa'));
  check('auth.js wires registration', auth.includes('/v1/auth/register'));
  check('auth.js wires forgot and reset', auth.includes('/v1/auth/password/forgot')
    && auth.includes('/v1/auth/password/reset'));
  check('auth.js can sign out of the API', auth.includes('/v1/auth/logout'));
  check('auth.js stores the session bearer under citadel.token',
    auth.includes("'citadel.token'"));
  check('signOut clears token, identity and the prototype flag',
    auth.includes("removeItem('citadel.token')") && auth.includes("removeItem('citadel.who')")
    && auth.includes("removeItem('citadel.prototype')"));
  check('the password policy is mirrored client-side (10+, upper, lower, digit)',
    auth.includes('pw.length < 10') && auth.includes('/[A-Z]/') && auth.includes('/[0-9]/'));
  check('prototype mode is a deliberate act, not the default',
    auth.includes("'citadel.prototype'") && html.includes('Continue without signing in'));
}

section('Boot: compressed to ~2s and free of invented counters');
{
  const bootFn = html.slice(html.indexOf('function boot(){'), html.indexOf('function replayBoot'));
  const timers = [...bootFn.matchAll(/at\((\d+)/g)].map(m => Number(m[1]));
  check('the boot schedules still exist', timers.length >= 10, String(timers.length));
  check('no boot step is scheduled past 1.5s',
    Math.max(...timers) <= 1500, `max ${Math.max(...timers)}ms`);
  check('the terminal types fast (no 7ms-per-char dawdle)',
    bootFn.includes('setTimeout(step,1.4)') && !bootFn.includes('setTimeout(step,7)'));
  check('the secured banner hands over inside ~2.1s',
    bootFn.includes('at(380,end)'));
  check('boot completion announces citadel:ready for live.js and mount.js',
    bootFn.includes("dispatchEvent(new Event('citadel:ready'))"));
  const term = html.slice(html.indexOf('const TERM='), html.indexOf('];', html.indexOf('const TERM=')));
  check('no invented principal count in the boot terminal', !term.includes('412'));
  check('no invented hash-chain height in the boot terminal', !/8,?847,?213/.test(term));
  check('no invented host count in the boot terminal', !term.includes('12 hosts'));
  check('the once-per-session comment matches the compressed length',
    html.includes('~2s') && !html.includes('6.2s'));
}

section('Data cleanup: the demo estate stays deleted');
{
  for (const name of ['Priya Nair', 'priya.nair', 'Ravi Menon', 'ravi.menon@',
      'Acme India', 'Nova Textiles', 'Pixel Labs', 'Harbour Freight',
      'Meridian Clinics', 'Tanvi Bose', 'Karan Shah', 'svc_erp_batch',
      'kiosk_recep', 'arjun.rao', 'meena.k', 'Nikhil Desai'])
    check(`no trace of demo identity “${name}”`, !html.includes(name));

  const st = html.slice(html.indexOf('const ST={'), html.indexOf('/* ─────────── UI PRIMITIVES'));
  for (const key of ['sessions', 'hosts', 'lusers', 'threats', 'licenses',
                     'approvals', 'apps', 'support', 'blocklist', 'audit',
                     'agentJobs', 'agentReports'])
    check(`ST.${key} starts empty`, st.includes(`${key}:[]`), key);
  check('exactly one tenant: Default Company',
    st.includes("n:'Default Company'") && !st.includes("n:'Acme"));
  check('the sole tenant owner is the super admin', st.includes("owner:'shubam'"));
  check('the console tenant is Default Company', st.includes("tenant:'Default Company'"));
  check('the header tenant matches', html.includes('id="curTenant">Default Company'));
  check('the login card names the only seeded credential', html.includes('shubam'));
}

section('Permission model: agent permissions in the matrix');
{
  const mx = html.slice(html.indexOf('P.matrix='), html.indexOf('P.approvals='));
  check('agent.scan row exists marked sensitive', mx.includes("['agent.scan','sensitive'"));
  check('agent.reports row exists', mx.includes("['agent.reports',''"));
  check('agent.uninstall row exists marked critical', mx.includes("['agent.uninstall','critical'"));
  check('agent.uninstall demands four-eyes in the matrix',
    /\['agent\.uninstall','critical','4-eyes'/.test(mx));
}

section('Restricted navigation for non-admins');
{
  const inlineNavs = [...html.matchAll(/<button[^>]+class="nav[^"]*"[^>]*data-p="([^"]+)"[^>]*data-perm="([^"]+)"/g)];
  const navAlt = [...html.matchAll(/<button[^>]+data-p="([^"]+)"[^>]*data-perm="([^"]+)"/g)];
  check('inline admin screens declare data-perm', (inlineNavs.length || navAlt.length) >= 12,
    String(inlineNavs.length || navAlt.length));
  const perms = new Set((inlineNavs.length ? inlineNavs : navAlt).map(m => m[2]));
  for (const p of ['session.view', 'audit.read', 'tenant.manage', 'rbac.read'])
    check(`nav maps ${p}`, perms.has(p));
  check('navigation.js hides restricted entries for non-admins',
    nav.includes('dataset.restricted') && nav.includes('isAdmin'));
  check('isAdmin recognises the Super Admin role by name and flag',
    nav.includes("'Super Admin'") && nav.includes('me.is_admin'));
  check('search never re-shows a permission-restricted entry',
    nav.includes('el.dataset.restricted') && nav.includes('Boolean(el.dataset.restricted)'));
  check('module screens keep the lock-and-explain behaviour',
    nav.includes('aria-describedby') && nav.includes('lockedByModule'));
}

section('Agent console UI is wired end to end');
{
  const hosts = html.slice(html.indexOf('P.hosts='), html.indexOf('P.roles='));
  check('Hosts screen offers Scan per host', hosts.includes('data-act="agentScan"'));
  check('Hosts screen offers Reports per host', hosts.includes('data-act="agentReportsFor"'));
  check('Hosts screen offers Uninstall per host', hosts.includes('data-act="agentUninstall"'));
  check('Hosts screen shows an Agent status card', hosts.includes('<h3>Agent status</h3>'));
  check('Hosts screen shows an Agent jobs card', hosts.includes('<h3>Agent jobs</h3>'));
  check('prototype scan says it is queued, not executed (AGT-BR-01)',
    html.includes('agent picks it up on next poll') || html.includes('agent picks it up on its next poll'));
  check('prototype uninstall parks in four-eyes approval (AGT-BR-02)',
    html.includes("'Approval queued'") && html.includes('agent.uninstall'));
  check('agents screen registered with the agent.reports permission',
    agentScreen.includes("id: 'agents'") && agentScreen.includes("permission: 'agent.reports'"));
  check('agents screen loaded by the page', html.includes('src="./screens/agent.js"'));
  check('agents screen teaches the four-eyes flow',
    agentScreen.includes('four-eyes') && agentScreen.includes('/v1/agent/uninstall'));
  check('live.js loads the job queue', live.includes('loadAgentJobs')
    && live.includes('/v1/agent/jobs/queue'));
  check('live.js loads the report list', live.includes('loadAgentReports')
    && live.includes('/v1/agent/reports'));
  check('live.js overrides the scan write path', live.includes("wrap('agentScan'"));
  check('live.js overrides the uninstall write path', live.includes("wrap('agentUninstall'"));
  check('live.js posts scans to the real endpoint', live.includes("/v1/agent/scan"));
  check('live.js distinguishes 202-queued from dispatched',
    live.includes("queued === 'approval'"));
}

section('Wiring and timing');
{
  check('live.js no longer mints a default dev identity', !live.includes('dev:ravi'));
  check('live.js re-reads credentials at connect time (post-login connect works)',
    live.includes('reReadCredentials'));
  check('live.js boots on citadel:ready', live.includes("'citadel:ready'"));
  check('live.js fallback timer compressed', !live.includes('6200'));
  check('mount.js boots on citadel:ready', mount.includes("'citadel:ready'"));
  check('mount.js fallback timer compressed', !mount.includes('6400'));
  check('navigation.js re-apply timer compressed', !nav.includes('7000'));
  check('live.js still exposes the console API surface',
    live.includes("window.CitadelLive = { api, refresh, connect"));
  check('the header identity is painted from the session', html.includes('paintIdentity')
    && html.includes('whoName'));
  check('must_rotate forces the password-change dialog', html.includes('must_rotate')
    && html.includes('A.changePassword()'));
  check('profile modal offers sign out', html.includes('data-act="signOut"'));
  check('profile modal offers 2FA setup', html.includes('data-act="setup2fa"'));
}

console.log(out.join('\n'));
console.log('\n' + '═'.repeat(62));
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62) + '\n');
process.exit(fail ? 1 : 0);
