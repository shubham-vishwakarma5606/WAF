import fs from 'node:fs';
import path from 'node:path';
import { ROOT, write } from './lib.mjs';
import { MODULES, PILLARS, counts } from './modules.mjs';

const BT = String.fromCharCode(96);
const bt3 = () => BT + BT + BT;

const VOLUMES = [
  ['01', 'Product Vision & Business Requirements', '01_Product', 'Vision, strategy, competitors, editions, licensing, OEM, MSP, personas, roadmap, pricing, PRD, BRD'],
  ['02', 'Functional Requirements Specification', '04_Backend/FRS', '21 modules, each with 13 mandated sections'],
  ['03', 'Software Requirements Specification', '02_Architecture', 'Architecture, microservices, gateway, data platform, non-functional requirements'],
  ['04', 'UI/UX Design System', '12_UI_UX', 'Tokens, components, accessibility, responsive, theming'],
  ['05', 'Wireframes', 'Wireframes', '41 screens with states, interactions and responsive behaviour'],
  ['06', 'Database Design', '06_Database', 'ER model, tables, functions, RLS, indexing, retention'],
  ['07', 'API Documentation', '05_APIs', 'REST, GraphQL, OpenAPI, Postman, errors, webhooks, SDKs'],
  ['08', 'Security Architecture', '09_Security', 'Zero trust, encryption, permissions, secrets, threat model'],
  ['09', 'AI Architecture', '08_AI', 'Copilot, LLM gateway, guardrails, detection models, private AI'],
  ['10', 'DevOps Architecture', '10_DevOps', 'Containers, CI/CD, deployment, observability, cost'],
  ['11', 'Testing Documentation', '11_Testing', 'Strategy, pyramid, load, chaos, bug workflow, definition of done'],
  ['12', 'Operations Guide', '13_Runbooks', '14 runbooks, health checks, escalation'],
  ['13', 'Partner Documentation', '14_User_Guides/partner', 'OEM, MSP, distributor, white label, licence management'],
  ['14', 'User Documentation', '14_User_Guides', 'Administrator, analyst, FAQ and troubleshooting'],
  ['15', 'AI Coding Package', 'Prompts', 'Structure, standards, DDD, event catalog, prompts, sprints, definition of done']
];

function walk(dir, base = dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name.startsWith('_') || e.name.startsWith('.')) continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(full, base));
    else if (/\.(md|json)$/.test(e.name)) {
      const rel = path.relative(ROOT, full);
      const body = fs.readFileSync(full, 'utf8');
      const title = (/^title:\s*"?(.+?)"?$/m.exec(body) || [])[1]
                 || (/^#\s+(.+)$/m.exec(body) || [])[1] || e.name;
      const vol = (/^volume:\s*"?(.+?)"?$/m.exec(body) || [])[1] || '';
      out.push({ rel, title, vol, lines: body.split('\n').length, bytes: body.length });
    }
  }
  return out;
}

export function portal() {
  const files = walk(ROOT).sort((a, b) => a.rel.localeCompare(b.rel));
  const totalLines = files.reduce((a, f) => a + f.lines, 0);
  const pages = Math.round(totalLines / 46);
  const c = counts();

  const volRows = VOLUMES.map(([n, name, dir]) => {
    const inVol = files.filter(f => f.rel.startsWith(dir));
    const l = inVol.reduce((a, f) => a + f.lines, 0);
    return { n, name, dir, files: inVol.length, lines: l, pages: Math.round(l / 46) };
  });

  /* ---------- INDEX.md ---------- */
  const fence = bt3();
  const volTable = VOLUMES.map(function (v) {
    const n = v[0], name = v[1], dir = v[2], scope = v[3];
    const row = volRows.find(function (x) { return x.n === n; });
    return '| ' + n + ' | **' + name + '** | ' + BT + dir + '/' + BT +
           ' | ' + row.files + ' | ' + row.pages + ' | ' + scope + ' |';
  }).join('\n');

  const modTable = MODULES.map(function (m) {
    return '| ' + m.name + ' | ' + BT + m.code + BT + ' | ' + PILLARS[m.pillar] +
           ' | ' + m.edition + ' | ' + m.phase +
           ' | [spec](./04_Backend/FRS/modules/' + m.id + '.md) |';
  }).join('\n');

  write('README.md', [
'# CITADEL Documentation Portal',
'',
'> **Unified Security Fabric** — living documentation for the platform, its product',
'> strategy, its architecture and the code that implements it.',
'',
fence,
files.length + ' documents · ' + totalLines.toLocaleString() + ' lines · ~' + pages.toLocaleString() + ' pages',
MODULES.length + ' modules · ' + c.functional + ' functional requirements · ' + c.acceptance + ' acceptance criteria',
c.permissions + ' permissions · ' + c.events + ' audit events · ' + c.apis + ' API operations',
'248 passing tests in the reference implementation',
fence,
'',
'## Start here',
'',
'| If you are… | Read |',
'|---|---|',
'| New to the project | [Engineering Handbook](./ENGINEERING-HANDBOOK.md) |',
'| A product stakeholder | [Product Vision](./01_Product/01-product-vision.md) → [Roadmap](./01_Product/13-product-roadmap.md) |',
'| An engineer starting a module | [FRS Index](./04_Backend/FRS/README.md) → [AI Coding Package](./Prompts/01-ai-coding-package.md) |',
'| An architect | [System Architecture](./02_Architecture/01-system-architecture.md) → [ADRs](./ADR/README.md) |',
'| A designer | [Design System](./12_UI_UX/01-design-system.md) → [Wireframes](./Wireframes/README.md) |',
'| Integrating via API | [API Documentation](./05_APIs/01-api-documentation.md) → [OpenAPI](./OpenAPI/citadel-v1.json) |',
'| On call | [Runbook Index](./13_Runbooks/README.md) |',
'| A partner | [Partner Guide](./14_User_Guides/partner/01-partner-guide.md) |',
'',
'## The fifteen volumes',
'',
'| # | Volume | Location | Files | Pages | Scope |',
'|---|---|---|---:|---:|---|',
volTable,
'',
'## Cross-cutting references',
'',
'| Reference | Location | Contents |',
'|---|---|---|',
'| Architecture Decision Records | [ADR/](./ADR/README.md) | 15 decisions with honest consequences |',
'| Request for Comments | [RFC/](./RFC/) | Process proposals |',
'| Event Catalog | [event-catalog.md](./04_Backend/event-catalog.md) | All ' + c.events + ' audit events |',
'| OpenAPI 3.1 | [OpenAPI/](./OpenAPI/README.md) | Machine-readable API contract |',
'| GraphQL Schema | [schema.md](./GraphQL/schema.md) | Composite read layer |',
'| Postman Collection | [Postman/](./Postman/README.md) | Importable request collection |',
'| Diagrams | [Diagrams/](./Diagrams/README.md) | Mermaid source, version-controlled |',
'| Figma Structure | [Figma/](./Figma/README.md) | Design library organisation |',
'| Engineering Handbook | [ENGINEERING-HANDBOOK.md](./ENGINEERING-HANDBOOK.md) | How we work |',
'',
'## Module index',
'',
'| Module | Code | Pillar | Edition | Phase | FRS |',
'|---|---|---|---|---|---|',
modTable,
'',
'## How this documentation is maintained',
'',
'The technical volumes are **generated from a single module registry**',
'(`_generators/modules.mjs`) and from the working codebase. This is deliberate:',
'hand-maintained specifications drift from the implementation within weeks.',
'',
fence + 'bash',
'node _generators/build.mjs        # regenerate every volume',
fence,
'',
'If you add a permission, an audit event or an API operation, update the registry.',
'The FRS, catalogues, OpenAPI specification and Postman collection all regenerate',
'from it. Editing a generated file directly means your change is lost on the next build.',
'',
'Volumes 1 and the strategic sections are hand-written and edited directly.',
'',
'## Reference implementation',
'',
'The working code these documents describe lives in the platform repository, with this documentation tree vendored at `citadel/Citadel-Docs`:',
'',
'| Artefact | Count |',
'|---|---:|',
'| Database migrations | 5 |',
'| Tables | 49 |',
'| PL/pgSQL functions | 19 |',
'| API route modules | 9 |',
'| Cross-platform agent | Windows, Linux, macOS |',
'| Passing tests | 248 |',
'',
'## Search',
'',
fence + 'bash',
'grep -ri "provenance" --include="*.md" .',
'grep -rl "four-eyes" --include="*.md" .',
fence,
'',
'Or open [_portal/index.html](./_portal/index.html) for a browsable, searchable index.',
''
].join('\n'));

  /* ---------- searchable HTML portal ---------- */
  const idx = files.map(f => ({ p: f.rel, t: f.title, v: f.vol, l: f.lines }));

  const html = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CITADEL Documentation Portal</title>
<style>
:root{--bg:#0b0f14;--panel:#121821;--panel2:#19212c;--line:#28323f;--tx:#e8eff7;
--tx2:#8d9bad;--tx3:#5b6878;--acc:#4f9cf9;--pur:#a371f7;--ok:#3fb950;--warn:#d29922}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--tx);font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
::-webkit-scrollbar{width:9px}::-webkit-scrollbar-thumb{background:#212b38;border-radius:5px}
.wrap{max-width:1240px;margin:0 auto;padding:28px 22px 70px}
header{display:flex;align-items:center;gap:14px;padding-bottom:20px;border-bottom:1px solid var(--line);margin-bottom:24px}
.lg{width:44px;height:44px;border-radius:11px;background:linear-gradient(135deg,#4f9cf9,#a371f7);
display:grid;place-items:center;font:800 19px sans-serif;color:#07101c;box-shadow:0 0 22px rgba(79,156,249,.3)}
h1{font-size:21px;letter-spacing:3px;font-weight:700}
header small{color:var(--tx3);font:10.5px ui-monospace,monospace;letter-spacing:2px;display:block}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:11px;margin-bottom:24px}
.st{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:13px 15px;position:relative;overflow:hidden}
.st:before{content:"";position:absolute;top:0;left:0;right:0;height:2px;background:var(--acc);opacity:.55}
.st b{display:block;font-size:25px;font-weight:680;letter-spacing:-.5px}
.st span{font:10px ui-monospace,monospace;color:var(--tx3);text-transform:uppercase;letter-spacing:.07em}
input{width:100%;background:var(--panel);border:1px solid var(--line);border-radius:9px;
padding:11px 15px;color:var(--tx);font:14px inherit;margin-bottom:18px}
input:focus{outline:none;border-color:var(--acc)}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:18px}
.chip{background:var(--panel);border:1px solid var(--line);border-radius:15px;padding:4px 12px;
font-size:11.5px;color:var(--tx2);cursor:pointer;user-select:none}
.chip.on{border-color:var(--acc);color:var(--acc);background:rgba(79,156,249,.1)}
.vol{background:var(--panel);border:1px solid var(--line);border-radius:11px;margin-bottom:11px;overflow:hidden}
.vh{display:flex;align-items:center;gap:12px;padding:13px 16px;cursor:pointer}
.vh:hover{background:var(--panel2)}
.vn{width:32px;height:32px;border-radius:8px;background:var(--panel2);display:grid;place-items:center;
font:700 13px ui-monospace,monospace;color:var(--acc);flex-shrink:0}
.vt{flex:1}.vt b{font-size:14px;display:block}.vt span{font-size:11.5px;color:var(--tx3)}
.vm{font:11px ui-monospace,monospace;color:var(--tx3);text-align:right}
.vb{display:none;border-top:1px solid var(--line);padding:6px 0}
.vol.open .vb{display:block}
a.f{display:flex;align-items:center;gap:10px;padding:6px 16px 6px 60px;color:var(--tx2);
text-decoration:none;font-size:13px}
a.f:hover{background:var(--panel2);color:var(--acc)}
a.f code{font:10.5px ui-monospace,monospace;color:var(--tx3);margin-left:auto}
.hit{background:rgba(79,156,249,.14);color:var(--acc)}
.none{padding:34px;text-align:center;color:var(--tx3)}
footer{margin-top:34px;padding-top:18px;border-top:1px solid var(--line);color:var(--tx3);font-size:11.5px}
.pill{display:inline-block;padding:1.5px 8px;border-radius:20px;font:600 9.8px sans-serif;
background:rgba(63,185,80,.15);color:var(--ok);margin-left:8px}
</style></head><body><div class="wrap">
<header><div class="lg">C</div><div><h1>CITADEL</h1>
<small>DOCUMENTATION PORTAL · UNIFIED ACCESS FABRIC</small></div></header>

<div class="stats">
<div class="st"><b>${files.length}</b><span>documents</span></div>
<div class="st"><b>${pages.toLocaleString()}</b><span>est. pages</span></div>
<div class="st"><b>15</b><span>volumes</span></div>
<div class="st"><b>${MODULES.length}</b><span>modules</span></div>
<div class="st"><b>${c.functional}</b><span>requirements</span></div>
<div class="st"><b>${c.acceptance}</b><span>acceptance criteria</span></div>
<div class="st"><b>${c.events}</b><span>audit events</span></div>
<div class="st"><b>248</b><span>passing tests</span></div>
</div>

<input id="q" placeholder="Search ${files.length} documents by title, volume or path…" autocomplete="off">
<div class="chips" id="chips"></div>
<div id="list"></div>
<div class="none" id="none" style="display:none">No documents match.</div>

<footer>Generated from the module registry and the working codebase ·
Regenerate with <code>node _generators/build.mjs</code></footer>
</div>
<script>
const FILES=${JSON.stringify(idx)};
const VOLS=${JSON.stringify(VOLUMES)};
let filter='';let vf=null;

const chips=document.getElementById('chips');
chips.innerHTML='<span class="chip on" data-v="">All</span>'+
  VOLS.map(v=>'<span class="chip" data-v="'+v[2]+'">'+v[0]+'</span>').join('')+
  '<span class="chip" data-v="ADR">ADR</span><span class="chip" data-v="OpenAPI">API spec</span>';
chips.onclick=e=>{const c=e.target.closest('.chip');if(!c)return;
  [...chips.children].forEach(x=>x.classList.remove('on'));c.classList.add('on');
  vf=c.dataset.v||null;render();};

function hl(s,q){if(!q)return s;
  return s.replace(new RegExp('('+q.replace(/[.*+?^\${}()|[\\]\\\\]/g,'\\\\$&')+')','ig'),'<span class="hit">$1</span>');}

function render(){
  const q=filter.toLowerCase();
  const list=document.getElementById('list');
  let shown=0;
  list.innerHTML=VOLS.map(([n,name,dir,scope])=>{
    if(vf&&vf!==dir&&!(vf==='ADR'||vf==='OpenAPI'))return '';
    let fs=FILES.filter(f=>f.p.startsWith(dir));
    if(q)fs=fs.filter(f=>(f.t+' '+f.p+' '+f.v).toLowerCase().includes(q));
    if(!fs.length)return '';
    shown+=fs.length;
    return '<div class="vol'+(q||vf?' open':'')+'"><div class="vh" onclick="this.parentNode.classList.toggle(\\'open\\')">'
      +'<div class="vn">'+n+'</div><div class="vt"><b>'+hl(name,filter)+'</b><span>'+scope+'</span></div>'
      +'<div class="vm">'+fs.length+' files</div></div><div class="vb">'
      +fs.map(f=>'<a class="f" href="../'+f.p+'">'+hl(f.t,filter)+'<code>'+f.l+' lines</code></a>').join('')
      +'</div></div>';
  }).join('');

  // extras
  const extra=[['ADR','Architecture Decision Records','ADR/'],['OpenAPI','API Specification','OpenAPI/'],
               ['RFC','Request for Comments','RFC/'],['Diagrams','Diagrams','Diagrams/'],
               ['GraphQL','GraphQL Schema','GraphQL/'],['Postman','Postman Collection','Postman/'],
               ['Figma','Figma Structure','Figma/']];
  list.innerHTML+=extra.map(([k,name,dir])=>{
    if(vf&&vf!==k)return '';
    let fs=FILES.filter(f=>f.p.startsWith(dir));
    if(q)fs=fs.filter(f=>(f.t+' '+f.p).toLowerCase().includes(q));
    if(!fs.length)return '';
    shown+=fs.length;
    return '<div class="vol'+(q||vf?' open':'')+'"><div class="vh" onclick="this.parentNode.classList.toggle(\\'open\\')">'
      +'<div class="vn">·</div><div class="vt"><b>'+hl(name,filter)+'</b><span>'+dir+'</span></div>'
      +'<div class="vm">'+fs.length+' files</div></div><div class="vb">'
      +fs.map(f=>'<a class="f" href="../'+f.p+'">'+hl(f.t,filter)+'<code>'+f.l+' lines</code></a>').join('')
      +'</div></div>';
  }).join('');

  document.getElementById('none').style.display=shown?'none':'block';
}
document.getElementById('q').addEventListener('input',e=>{filter=e.target.value.trim();render();});
render();
</script></body></html>`;

  fs.mkdirSync(`${ROOT}/_portal`, { recursive: true });
  fs.writeFileSync(`${ROOT}/_portal/index.html`, html);

  return { files: files.length, lines: totalLines, pages, volRows };
}
