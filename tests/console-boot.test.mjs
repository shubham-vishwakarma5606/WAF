/**
 * Console boot & deploy resilience.
 *
 * Two failure modes that both read as "the site is not booting up on Netlify"
 * even though only the API is the problem:
 *
 *   1. The build hard-failed when CITADEL_API_URL was unset, so a missing or
 *      down API kept the whole console offline. The front must always ship.
 *   2. The #boot overlay (z 9999) was visible by default and sat on top of the
 *      login gate (#login, z 9000), but boot() only runs AFTER authentication.
 *      A fresh visitor with no session therefore saw a blank dark screen with
 *      the login card trapped behind it.
 *
 * This pins both fixes with no browser and no database: it runs the build as a
 * child process and static-checks the markup and bindings.
 */
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

const root = fileURLToPath(new URL('..', import.meta.url));
const html = fs.readFileSync(path.join(root, 'packages/console/index.html'), 'utf8');
const live = fs.readFileSync(path.join(root, 'packages/console/live.js'), 'utf8');
const auth = fs.readFileSync(path.join(root, 'packages/console/auth.js'), 'utf8');
const buildScript = fs.readFileSync(path.join(root, 'scripts/build-console.mjs'), 'utf8');

/* run a build with a given environment and return { code, stdout, stderr } */
function build(env = {}) {
  try {
    const stdout = execFileSync('node', ['scripts/build-console.mjs'], {
      cwd: root, env: { ...process.env, ...env },
      encoding: 'utf8'
    });
    return { code: 0, stdout, stderr: '' };
  } catch (e) {
    return { code: e.status ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}
function readConfig() {
  try { return fs.readFileSync(path.join(root, 'packages/console/config.js'), 'utf8'); }
  catch { return ''; }
}

section('Build ships even when the API is unreachable / unconfigured');
{
  /* The regression: NETLIFY=1 with no CITADEL_API_URL used to exit 1, so the
     deploy never happened. It must now succeed and mark itself prototype-only. */
  const r = build({ NETLIFY: '1' });
  check('build succeeds on Netlify with no CITADEL_API_URL', r.code === 0,
    `exit ${r.code}\n${r.stderr || r.stdout}`);

  const cfg = readConfig();
  check('config.js marks the build prototype-only', /"prototypeOnly":\s*true/.test(cfg), cfg);
  check('config.js leaves api blank (not localhost) when unset', /"api":\s*""/.test(cfg), cfg);
  check('the build warns the operator (not silently)', /PROTOTYPE-ONLY/i.test(r.stdout + r.stderr),
    'no warning emitted');

  /* A real URL still wires a live console. */
  const r2 = build({ NETLIFY: '1', CITADEL_API_URL: 'https://api.example.com/' });
  const cfg2 = readConfig();
  check('build succeeds with an https API URL', r2.code === 0, `exit ${r2.code}`);
  check('the trailing slash is stripped', /"api":\s*"https:\/\/api\.example\.com"/.test(cfg2), cfg2);
  check('a real URL is NOT prototype-only', /"prototypeOnly":\s*false/.test(cfg2), cfg2);

  /* The mixed-content guard stays: plaintext http on a deploy must still fail. */
  const r3 = build({ NETLIFY: '1', CITADEL_API_URL: 'http://api.example.com' });
  check('plaintext http:// is still rejected on a deploy (mixed content)', r3.code !== 0,
    `exit ${r3.code}`);

  check('the build no longer hard-aborts on a missing URL',
    !buildScript.includes("process.exit(1);\n}\n\nif (api && !/^https?:\\/\\//"));
}

section('The login gate is visible to a fresh visitor (no blank boot screen)');
{
  /* #boot is hidden until boot() plays it, otherwise it covers #login for
     anyone without a session. */
  check('#boot is hidden by default (display:none)',
    /#boot\{[^}]*display:none/.test(html));
  check('#login renders above the app stack', /#login\{[^}]*z-index:9000/.test(html));
  check('boot() reveals #boot only when the animation actually plays',
    /function boot\(\)\{[\s\S]*?\$\('#boot'\)\.style\.display='';/.test(html));

  /* The gate itself is unchanged: a session still opens the console, otherwise
     the login card is shown. The fix is layering, not removing the gate. */
  check('the inline script still consults the gate before booting',
    html.includes('CitadelAuth?.hasSession?.()') && html.includes('showLogin'));
  check('prototype mode remains a deliberate escape hatch',
    html.includes('Continue without signing in'));
}

section('Boot plays on every visit, not just the first');
{
  /* Operators asked for the boot animation to never be skipped. It is the
     console's identity — the marquee infrastructure diagram, the terminal
     scroll, and the "INFRASTRUCTURE SECURED" lock-in are the first thing a
     fresh visitor sees on the login screen, and the first thing a returning
     operator sees after re-authentication. The previous once-per-session
     suppression in navigation.js is now a no-op, and the inline script
     always calls boot() — both on a fresh visit (no session) and after a
     successful sign-in. */

  const nav = fs.readFileSync(path.join(root, 'packages/console/navigation.js'), 'utf8');

  /* The legacy sessionStorage flag is no longer read to gate boot. The
     helpers exist as no-ops so the inline script's optional-chained calls
     still resolve, but they never suppress. */
  check('navigation.js no longer reads citadel.booted to gate boot',
    !/bootAlreadyPlayed\s*\(\)\s*\{[\s\S]*?sessionStorage/.test(nav),
    'bootAlreadyPlayed must not consult sessionStorage');
  check('navigation.js exports a no-op bootAlreadyPlayed that always returns false',
    /bootAlreadyPlayed\s*\(\s*\)\s*\{\s*return false/.test(nav));
  check('navigation.js exports a no-op markBooted',
    /markBooted\s*\(\s*\)\s*\{[\s\S]*?no longer suppressed|boot is no longer suppressed/.test(nav));

  /* The inline script calls boot() unconditionally inside startConsole(),
     so a successful sign-in is followed by the animation. The skip button
     remains a deliberate escape. */
  check('startConsole() always calls boot()', /function startConsole\([\s\S]*?boot\(\);/.test(html),
    'startConsole must call boot() so post-auth sessions see the animation too');

  /* On a fresh visit (no session), the script wraps the login reveal in
     bootThenLogin() so the boot plays first, then CitadelAuth.showLogin is
     called only after the animation hands off via the citadel:ready event.
     A MutationObserver is the fallback for the SKIP path. */
  check('the inline script plays boot before revealing the login card',
    /function bootThenLogin\s*\(/.test(html)
    && /citadel:ready/.test(html)
    && /showLogin/.test(html));
  check('the SKIP path hands the login card off even when the event misses',
    /MutationObserver/.test(html));
}

section('A prototype-only console never points at the visitor\'s localhost');
{
  check('live.js resolves the api base (not a hardcoded localhost)',
    live.includes('resolveApi') && live.includes('onLocalhost'));
  check('live.js falls back to localhost only on a localhost origin',
    /return onLocalhost\(\) \? LOCALHOST : ''/.test(live));
  check('live.js short-circuits connect() when no backend is configured',
    /if \(!CFG\.api\)/.test(live) && live.includes('no API configured'));
  check('auth.js shares the same localhost-only base resolution',
    /return onLocalhost\(\) \? LOCALHOST : ''/.test(auth));
  check('the login form explains a missing API instead of naming 127.0.0.1',
    auth.includes('No CITADEL API is configured for this console'));
}

/* tidy: config.js is generated artefact, not source */
try { fs.unlinkSync(path.join(root, 'packages/console/config.js')); } catch {}

out.push('');
console.log(out.join('\n'));
console.log('═'.repeat(60));
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(60));
process.exit(fail ? 1 : 0);
