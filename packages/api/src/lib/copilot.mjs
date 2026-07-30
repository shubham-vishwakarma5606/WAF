/**
 * Copilot engine.
 *
 * ── The honest position on the model ──────────────────────────────────────
 * No LLM endpoint is reachable from this environment. The default provider is
 * `extractive`: it retrieves real records through the caller's own permissions,
 * ranks them, and composes an answer out of the retrieved facts. It does not
 * generate prose and it never invents. That is a genuine limitation — an
 * extractive answer reads like a structured summary, not like conversation.
 *
 * It is, however, the honest half of the problem. Everything that makes an LLM
 * safe to point at a security platform is here and is tested: permission
 * inheritance, grounding, citation, injection defence, guardrails, confidence
 * reporting, and the rule that actions are proposed rather than taken. Swapping
 * `extractive` for a real provider changes `compose()` and nothing else — the
 * retrieval and safety layers are provider-independent by construction.
 *
 * CPL-E-002 is deliberate: an unreachable provider fails closed. It never
 * silently falls back to another model, because "your regulated tenant's data
 * went to a different vendor because the first one timed out" is a breach, not
 * a graceful degradation.
 */

const STOPWORDS = new Set([
  'the','a','an','of','in','on','at','to','for','and','or','is','are','was','were',
  'what','which','who','whom','when','where','why','how','show','me','list','all',
  'any','did','do','does','has','have','had','been','be','my','our','it','that',
  'this','with','from','by','about','tell','give','find','get','can','you','please'
]);

/** Pull search terms out of a question. Crude, and deliberately visible. */
export function extractTerms(question) {
  const raw = String(question ?? '')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s.:_-]/gu, ' ')
    .split(/\s+/)
    .filter(Boolean);

  const terms = [];
  for (const w of raw) {
    if (w.length < 3) continue;
    if (STOPWORDS.has(w)) continue;
    // keep CVE ids, case references, hostnames intact
    terms.push(w);
  }
  // de-duplicate, preserve order
  return [...new Set(terms)].slice(0, 8);
}

/**
 * Which scopes could plausibly answer this? Returning too many is safe — each
 * is still permission-checked — but returning the obviously relevant ones first
 * keeps the citation list readable.
 */
export function routeScopes(question, intent = 'question') {
  const q = String(question ?? '').toLowerCase();
  const hit = [];
  const add = (s) => { if (!hit.includes(s)) hit.push(s); };

  if (/incident|attack|correlat|breach|compromise/.test(q)) add('incidents');
  if (/case|ticket|sla|assign|handover|analyst/.test(q)) add('cases');
  if (/detect|edr|process|malware|endpoint|lsass|dump/.test(q)) add('detections');
  if (/audit|who (did|changed|approved)|change|login|logon|access/.test(q)) add('audit');
  if (/cve|vulnerab|patch|exploit/.test(q)) add('vulnerabilities');
  if (/cloud|s3|bucket|aws|azure|gcp|misconfig|benchmark|cis/.test(q)) add('cloud');
  if (/device|phone|ipad|iphone|android|mdm|jailbroken|enrol/.test(q)) add('devices');

  // nothing matched: search the security-relevant scopes rather than guessing
  if (!hit.length) {
    add('incidents'); add('cases'); add('detections'); add('cloud'); add('devices');
  }
  return hit;
}

/**
 * CPL-BR-06. Confidence is a function of how much grounding was found and how
 * well it matched — not a number the model asserts about itself.
 */
export function assessConfidence(citations, scopesSearched, scopesDenied) {
  if (!citations.length) return 'none';
  const best = Math.max(...citations.map(c => Number(c.relevance ?? 0)));
  // being denied most of the estate is itself a reason to be less sure
  const blind = scopesDenied.length / Math.max(scopesSearched.length + scopesDenied.length, 1);

  if (best >= 0.75 && citations.length >= 2 && blind < 0.34) return 'high';
  if (best >= 0.5 && citations.length >= 1 && blind < 0.67) return 'medium';
  return 'low';
}

/**
 * Extractive composition.
 *
 * Every sentence here is assembled from a retrieved record and carries its
 * citation index. There is no path by which an unsupported claim can appear,
 * because there is no generation step.
 */
export function compose({ intent, question, citations, confidence,
                          scopesDenied, injectionFound }) {
  if (!citations.length) {
    return {
      answer:
        'No records accessible to you match that question. '
        + (scopesDenied.length
            ? `Note that ${scopesDenied.length} data scope(s) were excluded because your role does not grant access: ${scopesDenied.join(', ')}. `
            : '')
        + 'I will not guess at an answer I cannot support with records.',
      grounded: false
    };
  }

  const lines = [];

  if (intent === 'summarise') {
    lines.push(`Summary drawn from ${citations.length} record(s):`);
    citations.forEach((c, i) => {
      lines.push(`  [${i + 1}] ${c.label}${c.excerpt ? ` — ${c.excerpt}` : ''}`);
    });
  } else {
    const byTable = {};
    for (const c of citations) (byTable[c.source_table] ??= []).push(c);
    lines.push(
      `Found ${citations.length} matching record(s) across ${Object.keys(byTable).length} source(s):`);
    let n = 0;
    for (const [table, group] of Object.entries(byTable)) {
      lines.push(`\n${friendly(table)}:`);
      for (const c of group) {
        n = citations.indexOf(c) + 1;
        lines.push(`  [${n}] ${c.label}${c.excerpt ? ` — ${c.excerpt}` : ''}`);
      }
    }
  }

  if (confidence === 'low')
    lines.push(
      '\nConfidence is low: the matches are weak. Treat this as a starting point and verify each cited record.');
  if (scopesDenied.length)
    lines.push(
      `\nIncomplete: ${scopesDenied.join(', ')} were not searched because your role does not permit reading them. Another user may see more.`);
  if (injectionFound)
    lines.push(
      '\nNote: an instruction-injection attempt was found in the retrieved content and neutralised. The affected record is flagged in the security log.');

  return { answer: lines.join('\n'), grounded: true };
}

function friendly(table) {
  return ({
    xdr_incident: 'XDR incidents',
    soc_case: 'SOC cases',
    edr_detection: 'EDR detections',
    audit_event: 'Audit trail',
    vuln_finding: 'Vulnerability findings',
    cloud_finding: 'Cloud posture findings',
    mdm_device: 'Managed devices'
  })[table] ?? table;
}

/**
 * Draft a playbook from a description. CPL-FR-08.
 *
 * Extractive means: assemble from the real action library by keyword, and be
 * explicit that it is a starting point. Anything destructive gets an approval
 * gate inserted automatically, so a generated playbook always passes
 * soar_validate rather than producing something the engine will reject.
 */
export function draftPlaybook(description, actions) {
  const d = String(description ?? '').toLowerCase();
  const steps = [];
  const seen = new Set();

  const want = [
    [/enrich|reputation|look ?up|context/, 'enrich.ip_reputation'],
    [/timeline|history|entity/, 'enrich.entity_timeline'],
    [/process|tree|parent/, 'enrich.process_tree'],
    [/isolate|contain|quarantine host/, 'endpoint.isolate'],
    [/kill|terminate/, 'endpoint.kill_process'],
    [/collect|forensic|memory|artifact/, 'endpoint.collect_artifact'],
    [/scan/, 'endpoint.scan'],
    [/disable (the )?(account|user)/, 'identity.disable_account'],
    [/log ?off|sign ?out|revoke session/, 'identity.force_logoff'],
    [/mfa/, 'identity.require_mfa'],
    [/block.*(ip|address)/, 'network.block_ip'],
    [/block.*(domain|site|url)/, 'web.block_domain'],
    [/case|ticket/, 'case.open'],
    [/note/, 'case.add_note'],
    [/escalate/, 'case.escalate'],
    [/notify|alert|tell|email/, 'notify.analyst']
  ];

  for (const [rx, key] of want) {
    if (!rx.test(d)) continue;
    const a = actions.find(x => x.key === key);
    if (!a || seen.has(key)) continue;
    seen.add(key);
    const step = { id: key.split('.')[1], action: key, input: {} };
    // SOR-BR-01: a destructive, irreversible step is born with its gate
    if (a.destructive && !a.reversible)
      step.approval = { required: true, timeout_minutes: 30 };
    steps.push(step);
  }

  if (!steps.length) {
    return { steps: [], note:
      'No actions in the library matched that description. Describe the response in terms of concrete steps — isolate, enrich, notify, open a case — and I will draft from the actions that actually exist.' };
  }

  return {
    steps,
    note: `Draft assembled from ${steps.length} action(s) in the library. `
      + 'It is a starting point, not a finished playbook: inputs are empty and must be '
      + 'bound to context, and every step should be dry-run before the playbook is enabled.'
  };
}

/**
 * Language-model providers with a usable free tier.
 *
 * Both speak a different wire format, so each gets an adapter rather than a
 * shared "OpenAI-compatible" fiction that breaks on the first edge case.
 *
 *   gemini  Google AI Studio. Largest free allowance. Note: on the FREE tier
 *           Google may use prompts to improve their models. That is stated in
 *           the UI, because sending security findings to a model that trains
 *           on them is a decision an operator must make knowingly, not one a
 *           config default should make for them.
 *   groq    Llama 3.3 70B on LPUs. Fast, and does not train on your data,
 *           which makes it the better default for security content.
 *
 * Anything OpenAI-compatible (OpenRouter, Cerebras, together, a local Ollama)
 * works through `openai_compatible` with a base URL.
 */
export const PROVIDERS = {
  gemini: {
    label: 'Google AI Studio (Gemini)',
    trainsOnFreeTier: true,
    url: (m, key) => `https://generativelanguage.googleapis.com/v1beta/models/`
      + `${encodeURIComponent(m || 'gemini-2.5-flash')}:generateContent?key=${encodeURIComponent(key)}`,
    headers: () => ({ 'content-type': 'application/json' }),
    body: (prompt, m, max) => JSON.stringify({
      contents: [{ role: 'user', parts: [{ text: prompt }] }],
      generationConfig: { temperature: 0.1, maxOutputTokens: max }
    }),
    parse: (j) => ({
      text: j?.candidates?.[0]?.content?.parts?.map(p => p.text).join('') ?? null,
      tokens_in: j?.usageMetadata?.promptTokenCount ?? 0,
      tokens_out: j?.usageMetadata?.candidatesTokenCount ?? 0
    })
  },

  groq: {
    label: 'Groq (Llama 3.3 70B)',
    trainsOnFreeTier: false,
    url: () => 'https://api.groq.com/openai/v1/chat/completions',
    headers: (key) => ({ 'content-type': 'application/json',
                         authorization: `Bearer ${key}` }),
    body: (prompt, m, max) => JSON.stringify({
      model: m || 'llama-3.3-70b-versatile',
      messages: [{ role: 'user', content: prompt }],
      temperature: 0.1, max_tokens: max
    }),
    parse: (j) => ({
      text: j?.choices?.[0]?.message?.content ?? null,
      tokens_in: j?.usage?.prompt_tokens ?? 0,
      tokens_out: j?.usage?.completion_tokens ?? 0
    })
  },

  openai_compatible: {
    label: 'OpenAI-compatible endpoint',
    trainsOnFreeTier: null,
    url: (m, key, base) => `${(base || '').replace(/\/+$/, '')}/chat/completions`,
    headers: (key) => ({ 'content-type': 'application/json',
                         authorization: `Bearer ${key}` }),
    body: (prompt, m, max) => JSON.stringify({
      model: m || 'gpt-4o-mini',
      messages: [{ role: 'user', content: prompt }],
      temperature: 0.1, max_tokens: max
    }),
    parse: (j) => ({
      text: j?.choices?.[0]?.message?.content ?? null,
      tokens_in: j?.usage?.prompt_tokens ?? 0,
      tokens_out: j?.usage?.completion_tokens ?? 0
    })
  }
};

/** Read provider config from the environment. Never cached at module load. */
export function llmConfig() {
  const provider = process.env.CITADEL_LLM_PROVIDER || 'extractive';
  return {
    provider,
    apiKey: process.env.CITADEL_LLM_API_KEY || null,
    model: process.env.CITADEL_LLM_MODEL || null,
    baseUrl: process.env.CITADEL_LLM_BASE_URL || null,
    maxTokens: Number(process.env.CITADEL_LLM_MAX_TOKENS || 800),
    timeoutMs: Number(process.env.CITADEL_LLM_TIMEOUT_MS || 20000)
  };
}

/**
 * Provider dispatch. CPL-E-002: a configured-but-unreachable provider is an
 * error, never a silent downgrade.
 *
 * That rule is load-bearing. If a rate-limited Gemini call quietly fell back
 * to extractive output, an operator would have no way to tell a generated
 * answer from a retrieved one — and the two carry very different warranties.
 * Free tiers rate-limit constantly, so this path gets exercised for real.
 */
export async function callProvider(config, prompt) {
  const provider = config?.provider ?? 'extractive';
  if (provider === 'extractive') {
    return { text: null, tokens_in: 0, tokens_out: 0, extractive: true };
  }

  const p = PROVIDERS[provider];
  if (!p) {
    const err = new Error(`unknown model provider '${provider}'`);
    err.code = 'MODEL_UNAVAILABLE';
    throw err;
  }
  if (!config.apiKey) {
    const err = new Error(`provider '${provider}' is configured but CITADEL_LLM_API_KEY is not set`);
    err.code = 'MODEL_UNAVAILABLE';
    throw err;
  }
  if (provider === 'openai_compatible' && !config.baseUrl) {
    const err = new Error('openai_compatible requires CITADEL_LLM_BASE_URL');
    err.code = 'MODEL_UNAVAILABLE';
    throw err;
  }

  const max = config.maxTokens ?? 800;
  let res;
  try {
    res = await fetch(p.url(config.model, config.apiKey, config.baseUrl), {
      method: 'POST',
      headers: p.headers(config.apiKey),
      body: p.body(prompt, config.model, max),
      signal: AbortSignal.timeout(config.timeoutMs ?? 20000)
    });
  } catch (e) {
    const err = new Error(
      `provider '${provider}' unreachable: ${e.name === 'TimeoutError' ? 'timed out' : e.message}`);
    err.code = 'MODEL_UNAVAILABLE';
    throw err;
  }

  if (res.status === 429) {
    // The most common free-tier outcome, and it deserves its own code so the
    // UI can say "the free quota is spent" instead of "something broke".
    const err = new Error(`provider '${provider}' rate limit reached (free tier quota)`);
    err.code = 'MODEL_RATE_LIMITED';
    err.retryAfter = res.headers.get('retry-after') ?? null;
    throw err;
  }
  if (!res.ok) {
    const detail = await res.text().catch(() => '');
    const err = new Error(`provider '${provider}' returned HTTP ${res.status}`
      + (detail ? `: ${detail.slice(0, 200)}` : ''));
    err.code = 'MODEL_UNAVAILABLE';
    throw err;
  }

  const parsed = p.parse(await res.json());
  if (!parsed.text) {
    // An empty completion is usually a safety filter. Saying so beats
    // rendering a blank answer bubble.
    const err = new Error(`provider '${provider}' returned no text (safety filter or empty completion)`);
    err.code = 'MODEL_UNAVAILABLE';
    throw err;
  }
  return { ...parsed, extractive: false, provider, model: config.model ?? null };
}
