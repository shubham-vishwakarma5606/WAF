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
 *   CITADEL_API_URL      required for a real deploy; blank falls back to
 *                        http://127.0.0.1:8787 in live.js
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

/* Fail the build rather than deploy a console that silently talks to nothing.
   A blank API base is fine locally; on a deploy platform it means someone
   forgot the environment variable, and the resulting site looks broken in a
   way that takes an hour to diagnose. */
const onCI = process.env.NETLIFY || process.env.CI || process.env.VERCEL;
if (onCI && !api) {
  console.error('\n  CITADEL_API_URL is not set.\n');
  console.error('  The console would build pointing at http://127.0.0.1:8787,');
  console.error('  which is the visitor\'s own machine, not your API.\n');
  console.error('  Set it in your deploy platform\'s environment variables.\n');
  process.exit(1);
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
window.CITADEL_ENV = ${JSON.stringify({ api, tenant, pollMs }, null, 2)};
`;

fs.writeFileSync(out, body);
console.log(`  console config → api=${api || '(localhost default)'}`
  + `${tenant ? ` tenant=${tenant.slice(0, 8)}…` : ''}`);
