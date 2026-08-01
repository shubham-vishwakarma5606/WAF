/**
 * Router introspection.
 *
 * The OpenAPI spec used to be generated from `modules.mjs` — the *planned* API
 * from the original specification. That drifts the instant an endpoint is added
 * and nothing fails when it does. By Phase 5 it documented 133 operations while
 * the server served 297, and claimed 48 that had never been built.
 *
 * This module reads the live router instead, then mines the route sources for
 * the permission each operation checks, the business rules it cites, and the
 * summary comment above it. The spec can no longer disagree with the server,
 * because it is derived from it.
 */
import fs from 'node:fs';
import path from 'node:path';
import { REPO } from './lib.mjs';

const API = `${REPO}/packages/api/src`;
const ROUTES_DIR = `${API}/routes`;

/** The live route table, straight from the server. */
export async function liveRoutes() {
  const { listRoutes } = await import(`${API}/server.mjs`);
  return listRoutes();
}

/**
 * Static pass over the route files.
 *
 * Regex rather than a parser: the route files follow one shape by convention,
 * and a full AST walk would be more machinery than the problem deserves. Where
 * the regex cannot tell, it reports unknown rather than guessing — an
 * unannotated operation should be visible, not silently plausible.
 */
export function mineRouteSources() {
  const found = new Map();          // "METHOD pattern" -> metadata
  const files = fs.readdirSync(ROUTES_DIR).filter(f => f.endsWith('.mjs'));

  for (const file of files) {
    const src = fs.readFileSync(path.join(ROUTES_DIR, file), 'utf8');
    const moduleName = file.replace(/\.mjs$/, '');

    // module-level business rules, from the header block comment
    const headerRules = [...src.slice(0, 3000)
      .matchAll(/([A-Z]{3}-BR-\d{2})\s+(.+)/g)].map(m => ({ id: m[1], text: m[2].trim() }));

    // split on route registrations, keeping the preceding comment
    const rx = /route\(\s*'(GET|POST|PUT|PATCH|DELETE)'\s*,\s*'([^']+)'/g;
    let m;
    const marks = [];
    while ((m = rx.exec(src))) marks.push({ method: m[1], pattern: m[2], at: m.index });

    for (let i = 0; i < marks.length; i++) {
      const start = marks[i].at;
      const end = i + 1 < marks.length ? marks[i + 1].at : src.length;
      const body = src.slice(start, end);
      const before = src.slice(Math.max(0, start - 900), start);

      // the comment immediately above, block or line
      let summary = null;
      const block = [...before.matchAll(/\/\*\*([\s\S]*?)\*\//g)].pop();
      if (block) {
        const tail = before.slice(before.lastIndexOf(block[0]) + block[0].length);
        // only if nothing but whitespace between the comment and the route
        if (/^\s*$/.test(tail)) {
          summary = block[1].replace(/^\s*\*\s?/gm, '').trim()
            .split('\n').filter(Boolean).join(' ')
            .replace(/\s+/g, ' ').trim();
        }
      }
      if (!summary) {
        const line = [...before.matchAll(/\/\/\s*(.+)/g)].pop();
        const tail = line ? before.slice(before.lastIndexOf(line[0]) + line[0].length) : null;
        if (line && /^\s*$/.test(tail)) summary = line[1].trim();
      }

      // Literal permission strings.
      const perms = [...body.matchAll(/requirePerm\(\s*q,\s*ctx,\s*'([^']+)'/g)]
        .map(x => x[1]);

      // Several routes choose the permission at runtime — an EDR response picks
      // kill vs isolate from the action, a wipe picks full vs selective from
      // the kind. A regex looking only for a literal argument reports these as
      // ungated, which is the opposite of the truth and precisely the kind of
      // false alarm that gets a security report ignored. Where the call is
      // computed, collect the candidate literals from the surrounding
      // expression instead.
      const computed = [];
      if (/requirePerm\(\s*q,\s*ctx,\s*(?!')/g.test(body)) {
        const call = body.match(/requirePerm\(\s*q,\s*ctx,[\s\S]{0,260}?\);/);
        const scope = call ? call[0] : '';
        const lead = body.slice(0, body.indexOf(scope || 'requirePerm'));
        const near = lead.slice(-500) + scope;
        for (const lit of near.matchAll(/'([a-z][a-z0-9]*(?:\.[a-z0-9_]+){1,3})'/g)) {
          // permission keys look like module.verb; exclude obvious non-keys
          if (!/^(application|text)\//.test(lit[1])) computed.push(lit[1]);
        }
      }

      const permissionsResolved = [...new Set([...perms, ...computed])];
      const permissionsComputed = computed.length > 0 && perms.length === 0;
      const critical = /requireApprovalIfCritical\(/.test(body);
      // The permission passed to requireApprovalIfCritical is often NOT the one
      // the route checks up front: creating a local user needs
      // localuser.create, but putting that user in an admin group is gated on
      // localuser.admin_group. Capture the actual argument, or the four-eyes
      // audit reads against the wrong key.
      const approvalPerms = [...body.matchAll(
        /requireApprovalIfCritical\(\s*(?:\n\s*)?q,\s*ctx,\s*'([^']+)'/g)].map(x => x[1]);
      const serviceOk = /ctx\.serviceRole/.test(body);
      // a route that *requires* a service token is gated, just not by a
      // permission — reporting it as ungated would be inaccurate
      const serviceOnly = /if\s*\(!ctx\.serviceRole\)\s*throw/.test(body);
      const rules = [...new Set([...body.matchAll(/([A-Z]{3}-(?:BR|AC|E|FR)-\d{2,3})/g)]
        .map(x => x[1]))];
      const emits = [...new Set([...body.matchAll(/action:\s*'([a-z_]+\.[a-z_]+)'/g)]
        .map(x => x[1]))];
      const throws = [...new Set([...body.matchAll(/HttpError\((\d{3})/g)].map(x => x[1]))];

      found.set(`${marks[i].method} ${marks[i].pattern}`, {
        module: moduleName, summary, permissions: permissionsResolved,
        permissionsComputed, critical, approvalPerms,
        serviceTokenAccepted: serviceOk, serviceOnly, rules, emits, statuses: throws,
        headerRules
      });
    }
  }
  return found;
}

/** Normalise `:id` to `{id}`, the OpenAPI convention. */
export function toOpenApiPath(pattern) {
  return pattern.replace(/:([A-Za-z_]+)/g, '{$1}');
}

/**
 * Join the live table to the mined metadata.
 *
 * Anything the router serves but the sources could not explain still appears,
 * flagged `documented: false`. A gap you can see is a gap someone can close.
 */
export async function routeCatalogue() {
  const live = await liveRoutes();
  const mined = mineRouteSources();
  const rows = [];

  for (const r of live) {
    const key = `${r.method} ${r.pattern}`;
    const meta = mined.get(key) ?? null;
    rows.push({
      method: r.method,
      pattern: r.pattern,
      openapiPath: toOpenApiPath(r.pattern),
      params: r.params,
      public: r.public,
      module: meta?.module ?? inferModule(r.pattern),
      summary: meta?.summary ?? null,
      permissions: meta?.permissions ?? [],
      permissionsComputed: meta?.permissionsComputed ?? false,
      critical: meta?.critical ?? false,
      approvalPermissions: meta?.approvalPerms ?? [],
      serviceTokenAccepted: meta?.serviceTokenAccepted ?? false,
      serviceOnly: meta?.serviceOnly ?? false,
      rules: meta?.rules ?? [],
      emits: meta?.emits ?? [],
      documented: Boolean(meta)
    });
  }
  return rows;
}

function inferModule(pattern) {
  const seg = pattern.split('/').filter(Boolean);
  if (seg[0] === 'v1') return seg[1] ?? 'platform';
  return seg[0] ?? 'platform';
}

/** Group by the first path segment after /v1, for tagging. */
export function groupByArea(rows) {
  const areas = new Map();
  for (const r of rows) {
    const seg = r.pattern.split('/').filter(Boolean);
    const area = seg[0] === 'v1' ? (seg[1] ?? 'platform') : seg[0];
    if (!areas.has(area)) areas.set(area, []);
    areas.get(area).push(r);
  }
  return areas;
}
