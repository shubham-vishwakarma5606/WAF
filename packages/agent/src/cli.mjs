#!/usr/bin/env node
/**
 * CITADEL Agent CLI — the local privilege to see and change what runs here.
 *
 *   citadel-agent status
 *   citadel-agent modules list
 *   citadel-agent modules enable  <key> | --all
 *   citadel-agent modules disable <key> | --all
 *   citadel-agent modules apply-manifest '["core","av-engine"]'
 *
 * The CLI talks to the local module store and, when the API is reachable,
 * pushes the change to the server so the console shows the same truth. A
 * module locked by server policy refuses to flip — the lock IS the policy;
 * local admin rights do not outrank it (that's the BEST behaviour).
 */
import os from 'node:os';
import { ModuleState } from './module-state.mjs';

export const AGENT_MODULE_CATALOGUE = [
  { key: 'core',             label: 'Agent Core',           default_on: true,  category: 'management' },
  { key: 'av-engine',        label: 'Anti-Malware',         default_on: true,  category: 'protection'  },
  { key: 'edr-telemetry',    label: 'EDR Telemetry',        default_on: true,  category: 'collector'   },
  { key: 'local-users',      label: 'Local Accounts',       default_on: true,  category: 'management'  },
  { key: 'device-control',   label: 'Device Control',       default_on: false, category: 'protection'  },
  { key: 'patch',            label: 'Patch Management',     default_on: false, category: 'management'  },
  { key: 'vuln-scan',        label: 'Vulnerability Scan',   default_on: false, category: 'management'  },
  { key: 'remote-uninstall', label: 'Remote Uninstall',     default_on: false, category: 'protection'  }
];

export function defaultStateFile() {
  const dir = process.platform === 'win32'
    ? (process.env.PROGRAMDATA || 'C:/ProgramData') + '/citadel'
    : '/var/lib/citadel';
  return process.env.CITADEL_STATE_FILE || `${dir}/agent-modules.json`;
}

export function renderModules(rows) {
  const width = Math.max(...rows.map(r => r.key.length)) + 2;
  return rows.map(r =>
    `  ${(r.key + ' '.repeat(width)).slice(0, width)} ` +
    `${r.state === 'enabled' ? '● enabled ' : '○ disabled'} ` +
    `${r.locked ? ' (🔒 policy)' : ''}`).join('\n');
}

export async function runCli(argv, { state = new ModuleState(defaultStateFile()),
                                     catalogue = AGENT_MODULE_CATALOGUE,
                                     sync = null, log = console.log } = {}) {
  const [cmd, sub, arg] = argv;

  if (cmd === 'status') {
    const rows = state.snapshot(catalogue);
    log(`CITADEL agent on ${os.hostname()} — ${process.platform}/${os.arch()}`);
    log(renderModules(rows));
    return { ok: true, modules: rows };
  }

  if (cmd === 'modules' && (sub === 'list' || sub === undefined)) {
    const rows = state.snapshot(catalogue);
    log(renderModules(rows));
    return { ok: true, modules: rows };
  }

  if (cmd === 'modules' && sub === 'apply-manifest') {
    const keys = JSON.parse(arg || '[]');
    state.applyManifest(keys, catalogue);
    log(`manifest applied: ${keys.length} enabled, rest disabled (core untouched)`);
    return { ok: true };
  }

  if (cmd === 'modules' && (sub === 'enable' || sub === 'disable')) {
    const want = sub === 'enable' ? 'enabled' : 'disabled';
    if (arg === '--all') {
      const r = state.setAll(want);
      log(`${sub}d ${r.changed.length} module(s)` +
          (r.skipped.length ? ` — ${r.skipped.length} skipped (${r.skipped.map(x => x.key + ': ' + x.reason).join('; ')})` : ''));
      if (sync) await sync({ ...r, state: want });
      return { ok: true, state: want, ...r };
    }
    const key = arg;
    if (!catalogue.some(m => m.key === key)) {
      log(`unknown module "${key}". Known: ${catalogue.map(m => m.key).join(', ')}`);
      return { ok: false, reason: 'unknown_module' };
    }
    const r = state.set(key, want);
    if (!r.ok) { log(`✗ ${r.reason}`); return r; }
    log(`✓ ${key} ${want}`);
    if (sync) await sync({ changed: [key], skipped: [], state: want });
    return { ...r, state: want };
  }

  log(`usage:
  citadel-agent status
  citadel-agent modules list | enable <key> | disable <key> | <enable|disable> --all
  citadel-agent modules apply-manifest '<json array>'`);
  return { ok: false, reason: 'usage' };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runCli(process.argv.slice(2)).then(r => process.exit(r.ok === false ? 2 : 0));
}
