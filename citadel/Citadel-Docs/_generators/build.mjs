#!/usr/bin/env node
/**
 * CITADEL documentation build.
 * Regenerates every volume from the module registry and the working codebase.
 */
import { volume1, volume2 } from './vol1-2.mjs';
import { volume3, volume6, volume7, volume8 } from './vol3-8.mjs';
import { volume4, volume5, volume9, volume10, volume11, volume12, volume13, volume14, volume15 } from './vol9-15.mjs';
import { openapi, eventCatalog, adrs, handbook, extras } from './artifacts.mjs';
import { expandVol3, expandVol7, expandVol8, expandVol10, expandVol11, expandVol13 } from './expand.mjs';
import { fillGaps } from './final.mjs';
import { portal } from './portal.mjs';
import { deliveryStatusDoc } from './deliverystatus.mjs';
import { driftCheck } from './driftcheck.mjs';
import { manifest, resetManifest } from './lib.mjs';

console.log('\nCITADEL documentation build\n' + '─'.repeat(52));
resetManifest();

volume1(); await volume2(); volume3(); volume4(); volume5();
volume6(); volume7(); volume8(); volume9(); volume10();
volume11(); volume12(); volume13(); volume14(); volume15();

expandVol3(); expandVol7(); expandVol8(); expandVol10(); expandVol11(); expandVol13();
fillGaps();
console.log('  Expansions and gap-fills written');

const o = await openapi();
const e = eventCatalog();
const a = adrs();
handbook();
extras();

console.log('─'.repeat(52));
console.log(`  OpenAPI      ${o.pathCount} paths, ${o.opCount} operations`);
console.log(`  Events       ${e}`);
console.log(`  ADRs         ${a}`);

const st = await deliveryStatusDoc();
console.log(`  Status       ${st.shipped} shipped, ${st.partial} partial, ${st.planned} planned`);

const p = portal();
console.log('─'.repeat(52));
console.log(`  Documents    ${p.files}`);
console.log(`  Lines        ${p.lines.toLocaleString()}`);
console.log(`  Est. pages   ${p.pages.toLocaleString()}`);
console.log('─'.repeat(52));
console.log('\nPer volume:');
for (const v of p.volRows)
  console.log(`  ${v.n}  ${v.name.padEnd(44)} ${String(v.files).padStart(3)} files  ${String(v.pages).padStart(4)} pages`);
// The build now fails when the documentation and the implementation disagree.
// Silence was the actual bug: five phases of drift accumulated because
// build.mjs exited zero either way.
const drift = await driftCheck();
console.log('─'.repeat(52));
if (drift.ok) {
  console.log(`  Drift check  ✓ spec matches the router (${drift.operations} operations)`);
} else {
  console.log('  Drift check  ✗ FAILED');
  for (const p of drift.problems) console.log('               • ' + p);
}
console.log('─'.repeat(52));

console.log('\nPortal: _portal/index.html\n');
if (!drift.ok) process.exitCode = 1;
