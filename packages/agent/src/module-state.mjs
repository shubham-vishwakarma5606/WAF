/**
 * Host-side module state — the Bitdefender BEST rule, held on the endpoint:
 *
 *   · a server-side LOCK always wins — nothing local can flip a locked module
 *   · otherwise the recorded state wins
 *   · otherwise the catalogue default (default_on) decides
 *   · core cannot be disabled at all: an unmanaged host is worse than an
 *     unprotected one
 *
 * The store is a small JSON file next to the agent state, so toggles survive
 * restarts and the panel/CLI/service all read the same truth.
 */
import fs from 'node:fs';
import path from 'node:path';

const CORE = 'core';

export class ModuleState {
  constructor(file) {
    this.file = file;
    this.mods = {};                  // key -> {state, locked, source}
    this._load();
  }

  _load() {
    try { this.mods = JSON.parse(fs.readFileSync(this.file, 'utf8')).modules || {}; }
    catch { this.mods = {}; }
  }

  _save() {
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    fs.writeFileSync(this.file, JSON.stringify({ modules: this.mods }, null, 2));
  }

  /** Installer-applied manifest: enable listed, disable the rest (never core). */
  applyManifest(keys, catalogue) {
    for (const m of catalogue) {
      const want = keys.includes(m.key) ? 'enabled' : 'disabled';
      if (m.key === CORE) { this.mods[CORE] = { state: 'enabled', locked: false, source: 'package' }; continue; }
      const cur = this.mods[m.key];
      this.mods[m.key] = { state: cur?.locked ? cur.state : want,
                           locked: cur?.locked ?? false,
                           source: cur?.locked ? cur.source : 'package' };
    }
    this._save();
  }

  /** toggle one module; locked refuses politely, errors are typed */
  set(key, state, { source = 'client', lock } = {}) {
    if (key === CORE && state === 'disabled')
      return { ok: false, reason: 'Agent Core cannot be disabled — an unmanaged host is worse than an unprotected one' };
    const cur = this.mods[key];
    if (cur?.locked && source === 'client')
      return { ok: false, reason: `${key} is locked by server policy — change it from the console` };
    this.mods[key] = { state, locked: lock ?? cur?.locked ?? false, source };
    this._save();
    return { ok: true };
  }

  /** enable or disable every non-core, non-locked module — the big red button */
  setAll(state, opts = {}) {
    const changed = [], skipped = [];
    for (const key of Object.keys(this.mods)) {
      if (key === CORE) { skipped.push({ key, reason: 'core is always on' }); continue; }
      const r = this.set(key, state, opts);
      r.ok ? changed.push(key) : skipped.push({ key, reason: r.reason });
    }
    return { changed, skipped };
  }

  /** What state a module is effectively in, given the catalogue default. */
  effective(key, { default_on = true } = {}) {
    if (key === CORE) return 'enabled';
    return this.mods[key]?.state ?? (default_on ? 'enabled' : 'disabled');
  }

  isEnabled(key, opts) { return this.effective(key, opts) === 'enabled'; }

  /** Server truth wins over local when it arrives with a lock. */
  applyServer(rows) {
    for (const r of rows) {
      if (!r.locked) continue;
      this.mods[r.key] = { state: r.recorded ?? r.effective,
                           locked: true, source: 'policy' };
    }
    this._save();
  }

  snapshot(catalogue = []) {
    return catalogue.map(m => ({
      key: m.key, label: m.label ?? m.key, category: m.category ?? 'protection',
      state: this.effective(m.key, m), locked: this.mods[m.key]?.locked ?? false,
      default_on: m.default_on ?? true
    }));
  }
}
