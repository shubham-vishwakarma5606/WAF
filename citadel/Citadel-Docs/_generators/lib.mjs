import fs from 'node:fs';
import path from 'node:path';

// Derived from this file's location: the docs tree lives vendored inside the
// platform repository at citadel/Citadel-Docs, so the generators resolve
// relative to themselves and work from any checkout path.
export const ROOT = path.resolve(import.meta.dirname, '..');
// The platform repository root (parent of citadel/).
export const REPO = path.resolve(import.meta.dirname, '../../..');
export const PAGE_LINES = 46;          // lines-per-page used for page estimates

let written = [];

export function write(rel, body) {
  const full = path.join(ROOT, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, body);
  written.push({ rel, bytes: body.length, lines: body.split('\n').length });
  return full;
}

export function manifest() { return written; }
export function resetManifest() { written = []; }

/** Standard front-matter + document header. */
export function doc({ vol, title, subtitle, owner = 'Platform Architecture', status = 'Approved', body }) {
  const today = '2026-07-29';
  return `---
title: "${title}"
volume: "${vol}"
status: ${status}
version: 1.0
owner: ${owner}
updated: ${today}
classification: Internal
---

# ${title}
${subtitle ? `\n> ${subtitle}\n` : ''}
| | |
|---|---|
| **Volume** | ${vol} |
| **Status** | ${status} |
| **Version** | 1.0 |
| **Owner** | ${owner} |
| **Last updated** | ${today} |

---

${body}
`;
}

export const table = (headers, rows) =>
  `| ${headers.join(' | ')} |\n| ${headers.map(() => '---').join(' | ')} |\n`
  + rows.map(r => `| ${r.map(c => String(c ?? '').replace(/\|/g, '\\|')).join(' | ')} |`).join('\n');

export const bullets = (arr) => arr.map(a => `- ${a}`).join('\n');
export const numbered = (arr) => arr.map((a, i) => `${i + 1}. ${a}`).join('\n');

export function toc(entries) {
  return '## Contents\n\n' + entries.map((e, i) =>
    `${i + 1}. [${e}](#${e.toLowerCase().replace(/[^a-z0-9\s-]/g, '').replace(/\s+/g, '-')})`
  ).join('\n') + '\n';
}

export const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
