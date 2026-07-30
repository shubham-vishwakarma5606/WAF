/**
 * Custom action sandbox.
 *
 * ── What this is ──────────────────────────────────────────────────────────
 * Tenant-supplied JavaScript executed in a `node:vm` context that has no
 * `require`, no `process`, no `fetch`, no timers and no prototype path back to
 * the host realm's constructors. Wall-clock time is capped by `vm`'s own
 * timeout, which interrupts even a tight synchronous loop. Output is capped by
 * size. Every run is recorded with its outcome.
 *
 * ── What this is not ──────────────────────────────────────────────────────
 * `node:vm` is NOT a security boundary. The Node documentation says so plainly.
 * A determined attacker who can register a custom action can probably escape
 * this context. It defends against mistakes — an infinite loop, an accidental
 * 400 MB string, a typo that reads a global — not against malice.
 *
 * The controls that actually defend against malice are organisational and sit
 * around this file: registering a custom action is a `critical` permission and
 * therefore four-eyes; the author of a source revision may not activate it
 * (enforced in `soar_sandbox_activate`); source is immutable once written and
 * its sha256 is pinned to the approval. Anyone deploying this against untrusted
 * tenants should move execution to a separate process with a seccomp profile,
 * or to a WASM runtime. That is a deployment decision, and it is documented
 * rather than pretended away.
 */
import vm from 'node:vm';
import { createHash } from 'node:crypto';

export function hashSource(source) {
  return createHash('sha256').update(source, 'utf8').digest('hex');
}

/** Identifiers that must not be reachable from inside the context. */
const FORBIDDEN = [
  'require', 'process', 'global', 'globalThis', 'module', 'exports',
  '__dirname', '__filename', 'Buffer', 'fetch', 'setTimeout', 'setInterval',
  'setImmediate', 'queueMicrotask', 'WebAssembly', 'Worker', 'eval', 'Function'
];

/**
 * Static refusal of the obvious escapes before anything is compiled.
 * This is belt-and-braces: the context does not provide these bindings anyway.
 * Rejecting at registration gives the author an immediate, readable error
 * instead of a runtime failure a week later.
 */
export function lint(source) {
  const problems = [];
  if (typeof source !== 'string' || !source.trim())
    problems.push('source is empty');
  if (source.length > 64 * 1024)
    problems.push('source exceeds 64 KB');

  for (const id of FORBIDDEN) {
    const rx = new RegExp(`\\b${id}\\b`);
    if (rx.test(source)) problems.push(`reference to '${id}' is not permitted`);
  }
  // constructor-walk is the canonical vm escape
  if (/\.constructor\s*\.\s*constructor/.test(source))
    problems.push("constructor chaining is not permitted");
  if (/import\s*\(/.test(source))
    problems.push('dynamic import is not permitted');
  if (!/\bhandler\b/.test(source))
    problems.push("source must define a function named 'handler'");

  return { ok: problems.length === 0, problems };
}

/**
 * Run a custom action.
 *
 * The source is expected to define `handler(input, helpers)` and return a
 * JSON-serialisable value. `helpers` is a deliberately tiny, frozen surface:
 * no I/O, no database, no network. A custom action transforms data it is
 * given; it does not reach out. Anything that needs to reach out is a builtin
 * action, reviewed by us.
 */
export function runSandbox(source, input, { maxMs = 2000, maxOutputBytes = 65536 } = {}) {
  const started = Date.now();

  const helpers = Object.freeze({
    // pure, side-effect-free utilities only
    sha256: (s) => createHash('sha256').update(String(s), 'utf8').digest('hex'),
    parseUrl: (u) => { try { const x = new URL(String(u));
      return { host: x.hostname, path: x.pathname, protocol: x.protocol }; }
      catch { return null; } },
    now: () => new Date().toISOString()
  });

  // A bare context: no host globals are copied in.
  const sandbox = Object.create(null);
  sandbox.input = JSON.parse(JSON.stringify(input ?? {}));
  sandbox.helpers = helpers;
  sandbox.__result = undefined;
  // JSON and Math are safe, deterministic and genuinely needed
  sandbox.JSON = JSON;
  sandbox.Math = Math;

  const context = vm.createContext(sandbox, {
    codeGeneration: { strings: false, wasm: false }
  });

  try {
    const script = new vm.Script(
      `'use strict';\n${source}\n;__result = handler(input, helpers);`,
      { filename: 'custom-action.js' });

    script.runInContext(context, { timeout: maxMs, breakOnSigint: true });

    const raw = sandbox.__result;
    let serialised;
    try { serialised = JSON.stringify(raw ?? null); }
    catch { return { outcome: 'error', duration_ms: Date.now() - started,
                     error: 'handler returned a value that is not JSON-serialisable' }; }

    const bytes = Buffer.byteLength(serialised, 'utf8');
    if (bytes > maxOutputBytes) {
      return { outcome: 'oversize', duration_ms: Date.now() - started,
               output_bytes: bytes,
               error: `output ${bytes} bytes exceeds the ${maxOutputBytes} byte cap` };
    }

    return { outcome: 'ok', duration_ms: Date.now() - started,
             output_bytes: bytes, output: JSON.parse(serialised) };

  } catch (e) {
    const ms = Date.now() - started;
    // vm reports its own timeout with a distinctive message
    if (/timed out|Script execution timed out/i.test(e.message))
      return { outcome: 'timeout', duration_ms: ms,
               error: `execution exceeded ${maxMs}ms and was interrupted` };
    return { outcome: 'error', duration_ms: ms, error: e.message };
  }
}
