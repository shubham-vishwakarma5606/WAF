#!/usr/bin/env node
/**
 * Build the console for deployment.
 *
 * The console is static files with no bundler, which is deliberate — but it
 * still needs to know where its API lives, and that differs per environment.
 * This writes packages/console/config.js from environment variables, so the
 * same source produces a Netlify build pointing at production and a local
 * build pointing at localhost.
 *
 *   CITADEL_API_URL      optional. When set, the console talks to that API.
 *                        When blank on a deploy platform the console still
 *                        builds and boots — in PROTOTYPE-ONLY mode (no live
 *                        backend), so the front always reaches the browser.
 *   CITADEL_TENANT_ID    optional default tenant
 *   CITADEL_POLL_MS      optional refresh interval
 *
 * Netlify runs this via netlify.toml. Locally: `npm run build:console`.
 */
import fs from 'node:fs';

const out = new URL('../packages/console/config.js', import.meta.url);

const api = (process.env.CITADEL_API_URL || '').trim().replace(/\/+$/, '');
const tenant = (process.env.CITADEL_TENANT_ID || '').trim();
const pollMs = Number(process.env.CITADEL_POLL_MS || 10000);

/* A missing CITADEL_API_URL used to abort the build, so a console could never
   ship pointing at a visitor's own machine. That protected live data, but it
   also meant a missing or down API kept the ENTIRE site offline — visitors saw
   the deploy platform's "build failed" page instead of the console. The front
   must always reach the browser; only the data layer degrades. So now an unset
   URL ships a prototype-only console and warns loudly. Set CITADEL_API_URL the
   moment a backend exists and the same site goes live with no other change. */
const onCI = process.env.NETLIFY || process.env.CI || process.env.VERCEL;
const prototypeOnly = Boolean(onCI && !api);
if (prototypeOnly) {
  console.warn('\n  ⚠  CITADEL_API_URL is not set — building a PROTOTYPE-ONLY console.');
  console.warn('     The site deploys and loads, but with no live backend: every');
  console.warn('     screen runs in prototype mode. Set CITADEL_API_URL in your');
  console.warn("     deploy platform's environment variables to go live.\n");
}

if (api && !/^https?:\/\//.test(api)) {
  console.error(`\n  CITADEL_API_URL must include a scheme: got "${api}"\n`);
  process.exit(1);
}
if (onCI && api.startsWith('http://')) {
  console.error(`\n  CITADEL_API_URL is plaintext http:// on a deployed site.\n`);
  console.error('  Browsers block mixed content from an https:// page, so every');
  console.error('  API call would fail. Use https://.\n');
  process.exit(1);
}

const body = `/**
 * GENERATED at build time by scripts/build-console.mjs — do not edit.
 * Built: ${new Date().toISOString()}
 */
window.CITADEL_ENV = ${JSON.stringify({ api, tenant, pollMs, prototypeOnly }, null, 2)};
`;

fs.writeFileSync(out, body);
console.log(`  console config → api=${api || (prototypeOnly ? '(prototype-only)' : '(localhost default)')}`
  + `${tenant ? ` tenant=${tenant.slice(0, 8)}…` : ''}`);
