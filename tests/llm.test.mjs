/**
 * Language-model provider adapters.
 *
 * The Copilot is extractive by default and works with no key. These tests
 * cover what happens when a free-tier key IS configured, and the answer to
 * every failure is the same: say so, never silently downgrade.
 *
 * That rule is the whole point. If a rate-limited Gemini call quietly fell
 * back to extractive output, an operator could not tell a generated answer
 * from a retrieved one — and those carry very different warranties. Free
 * tiers rate-limit constantly, so this is a path that gets exercised for real,
 * not a theoretical edge case.
 *
 * Providers are exercised against a local stub rather than the real APIs: a
 * test that needs a Gemini key and network access is a test nobody runs.
 */
import http from 'node:http';
import { callProvider, llmConfig, PROVIDERS } from '../packages/api/src/lib/copilot.mjs';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

/* A stub that can impersonate either wire format and any failure mode. */
let mode = 'ok', seenBody = null, seenPath = null, seenAuth = null;
const stub = http.createServer((req, res) => {
  let body = '';
  req.on('data', c => body += c);
  req.on('end', () => {
    seenBody = body; seenPath = req.url; seenAuth = req.headers.authorization ?? null;
    const send = (code, obj) => {
      res.writeHead(code, { 'content-type': 'application/json' });
      res.end(JSON.stringify(obj));
    };
    if (mode === 'ratelimit') { res.writeHead(429, { 'retry-after': '37' }); return res.end('{}'); }
    if (mode === 'error')     return send(500, { error: 'upstream exploded' });
    if (mode === 'empty')     return send(200, { choices: [{ message: { content: '' } }] });
    if (mode === 'gemini_empty') return send(200, { candidates: [] });
    if (mode === 'hang')      return;                       // never responds
    if (mode === 'gemini')    return send(200, {
      candidates: [{ content: { parts: [{ text: 'Three hosts are non-compliant.' }] } }],
      usageMetadata: { promptTokenCount: 120, candidatesTokenCount: 18 }
    });
    return send(200, {                                       // OpenAI shape
      choices: [{ message: { content: 'Three hosts are non-compliant.' } }],
      usage: { prompt_tokens: 120, completion_tokens: 18 }
    });
  });
});
await new Promise(r => stub.listen(8894, r));
const BASE = 'http://127.0.0.1:8894/v1';

section('Extractive remains the default and needs nothing');
{
  const r = await callProvider({ provider: 'extractive' }, 'anything');
  check('extractive returns no text and no error', r.extractive === true && r.text === null);
  check('and reports zero tokens', r.tokens_in === 0 && r.tokens_out === 0);

  const r2 = await callProvider({}, 'anything');
  check('an absent provider defaults to extractive', r2.extractive === true);

  delete process.env.CITADEL_LLM_PROVIDER;
  check('llmConfig defaults to extractive', llmConfig().provider === 'extractive');
}

section('Every provider is declared with its data-handling posture');
{
  check('gemini is declared', !!PROVIDERS.gemini);
  check('groq is declared', !!PROVIDERS.groq);
  check('an OpenAI-compatible escape hatch exists', !!PROVIDERS.openai_compatible);

  /* This matters more than it looks. Google's FREE tier may train on prompts.
     Sending security findings to a model that learns from them is a decision
     an operator must make knowingly, so the flag has to exist in code for the
     UI to be able to warn. */
  check('gemini is flagged as training on free-tier prompts',
    PROVIDERS.gemini.trainsOnFreeTier === true,
    'the UI cannot warn about what the code does not record');
  check('groq is flagged as not training on your data',
    PROVIDERS.groq.trainsOnFreeTier === false);
  check('every provider carries a human label',
    Object.values(PROVIDERS).every(p => typeof p.label === 'string' && p.label.length));
}

section('Misconfiguration fails loudly, never silently');
{
  const expectCode = async (name, cfg, code) => {
    const r = await callProvider(cfg, 'q').then(() => null).catch(e => e.code);
    check(name, r === code, `got ${r ?? 'SUCCESS — silent downgrade'}`);
  };
  await expectCode('an unknown provider is an error',
    { provider: 'no-such-model' }, 'MODEL_UNAVAILABLE');
  await expectCode('a provider with no API key is an error',
    { provider: 'groq' }, 'MODEL_UNAVAILABLE');
  await expectCode('openai_compatible with no base URL is an error',
    { provider: 'openai_compatible', apiKey: 'k' }, 'MODEL_UNAVAILABLE');

  const r = await callProvider({ provider: 'groq' }, 'q').then(() => null).catch(e => e);
  check('the message names the missing variable',
    /CITADEL_LLM_API_KEY/.test(r.message), r.message);
  check('CRITICAL: a broken provider never returns extractive output instead',
    r instanceof Error,
    'a silent downgrade makes generated and retrieved answers indistinguishable');
}

section('Groq: the OpenAI wire format');
{
  mode = 'ok';
  const r = await callProvider({
    provider: 'openai_compatible', apiKey: 'test-key',
    baseUrl: BASE, model: 'llama-3.3-70b-versatile', maxTokens: 500
  }, 'Which hosts are non-compliant?');

  check('the completion comes back', r.text === 'Three hosts are non-compliant.', String(r.text));
  check('it is marked NOT extractive', r.extractive === false);
  check('token usage is reported', r.tokens_in === 120 && r.tokens_out === 18);
  check('the key is sent as a bearer token', seenAuth === 'Bearer test-key', String(seenAuth));
  check('it posts to /chat/completions', seenPath === '/v1/chat/completions', String(seenPath));

  const sent = JSON.parse(seenBody);
  check('the model is passed through', sent.model === 'llama-3.3-70b-versatile');
  check('max_tokens is honoured', sent.max_tokens === 500);
  check('temperature is low, because this is not creative writing',
    sent.temperature <= 0.2, String(sent.temperature));
  check('the prompt is sent verbatim',
    sent.messages[0].content === 'Which hosts are non-compliant?');

  // a trailing slash on the base URL must not produce a double slash
  await callProvider({ provider: 'openai_compatible', apiKey: 'k',
                       baseUrl: BASE + '/' }, 'q');
  check('a trailing slash in the base URL is normalised',
    seenPath === '/v1/chat/completions', String(seenPath));
}

section('Gemini: a different wire format entirely');
{
  mode = 'gemini';
  const g = PROVIDERS.gemini;

  const url = g.url('gemini-2.5-flash', 'SECRET-KEY');
  check('the model is in the path', url.includes('gemini-2.5-flash'), url);
  check('generateContent is called', url.includes(':generateContent'));
  check('the key goes in the query string, as Google requires',
    url.includes('key=SECRET-KEY'));
  check('the key is URL-encoded',
    g.url('m', 'a/b+c=').includes('a%2Fb%2Bc%3D'), g.url('m', 'a/b+c='));
  check('a default model is used when none is configured',
    g.url(null, 'k').includes('gemini-2.5-flash'));

  const body = JSON.parse(g.body('hello', 'gemini-2.5-flash', 640));
  check('the prompt uses the contents/parts shape',
    body.contents[0].parts[0].text === 'hello', JSON.stringify(body).slice(0, 100));
  check('maxOutputTokens is set', body.generationConfig.maxOutputTokens === 640);

  const parsed = g.parse({
    candidates: [{ content: { parts: [{ text: 'a' }, { text: 'b' }] } }],
    usageMetadata: { promptTokenCount: 7, candidatesTokenCount: 3 }
  });
  check('multi-part responses are joined', parsed.text === 'ab', String(parsed.text));
  check('Gemini token counts are read from usageMetadata',
    parsed.tokens_in === 7 && parsed.tokens_out === 3);

  check('a missing candidate yields null rather than throwing in the parser',
    g.parse({ candidates: [] }).text === null);
}

section('Free-tier reality: rate limits are a first-class outcome');
{
  mode = 'ratelimit';
  const e = await callProvider({ provider: 'openai_compatible', apiKey: 'k', baseUrl: BASE }, 'q')
    .then(() => null).catch(x => x);

  check('a 429 gets its own error code', e?.code === 'MODEL_RATE_LIMITED',
    String(e?.code));
  check('so the UI can say "quota spent" rather than "something broke"',
    /rate limit|quota/i.test(e.message), e.message);
  check('retry-after is surfaced when the provider sends it',
    e.retryAfter === '37', String(e.retryAfter));
  check('a rate limit does NOT silently fall back to extractive',
    e instanceof Error,
    'this is the most common free-tier outcome; a silent downgrade here would be routine');
}

section('Upstream failures are reported honestly');
{
  mode = 'error';
  const e1 = await callProvider({ provider: 'openai_compatible', apiKey: 'k', baseUrl: BASE }, 'q')
    .then(() => null).catch(x => x);
  check('a 500 is MODEL_UNAVAILABLE', e1?.code === 'MODEL_UNAVAILABLE', String(e1?.code));
  check('the status code is in the message', /500/.test(e1.message), e1.message);

  mode = 'empty';
  const e2 = await callProvider({ provider: 'openai_compatible', apiKey: 'k', baseUrl: BASE }, 'q')
    .then(() => null).catch(x => x);
  check('an empty completion is an error, not a blank answer',
    e2?.code === 'MODEL_UNAVAILABLE', String(e2?.code));
  check('and names the likely cause', /safety|empty/i.test(e2.message), e2.message);

  const e3 = await callProvider({ provider: 'openai_compatible', apiKey: 'k',
    baseUrl: 'http://127.0.0.1:9', timeoutMs: 800 }, 'q').then(() => null).catch(x => x);
  check('an unreachable endpoint is MODEL_UNAVAILABLE',
    e3?.code === 'MODEL_UNAVAILABLE', String(e3?.code));

  mode = 'hang';
  const t0 = Date.now();
  const e4 = await callProvider({ provider: 'openai_compatible', apiKey: 'k',
    baseUrl: BASE, timeoutMs: 700 }, 'q').then(() => null).catch(x => x);
  const took = Date.now() - t0;
  check('a hanging provider times out rather than wedging the request',
    e4?.code === 'MODEL_UNAVAILABLE' && took < 3000, `${e4?.code} after ${took}ms`);
  check('the timeout is reported as a timeout', /timed out/i.test(e4.message), e4.message);
  mode = 'ok';
}

section('Configuration is read per call, never at module load');
{
  /* This exact bug has bitten this codebase three times: SPOOL_DIR,
     CORS_ORIGINS, and the JWKS cache. A module-level const captures whatever
     the environment held at import time, which in tests is nothing. */
  process.env.CITADEL_LLM_PROVIDER = 'groq';
  process.env.CITADEL_LLM_API_KEY = 'gsk_test';
  process.env.CITADEL_LLM_MODEL = 'llama-3.3-70b-versatile';
  const a = llmConfig();
  check('the provider is picked up after import', a.provider === 'groq', a.provider);
  check('the key is picked up', a.apiKey === 'gsk_test');
  check('the model is picked up', a.model === 'llama-3.3-70b-versatile');

  process.env.CITADEL_LLM_PROVIDER = 'gemini';
  check('a later change is seen on the next call',
    llmConfig().provider === 'gemini', llmConfig().provider);

  process.env.CITADEL_LLM_MAX_TOKENS = '1234';
  check('numeric settings are coerced', llmConfig().maxTokens === 1234);

  delete process.env.CITADEL_LLM_PROVIDER;
  delete process.env.CITADEL_LLM_API_KEY;
  delete process.env.CITADEL_LLM_MODEL;
  delete process.env.CITADEL_LLM_MAX_TOKENS;
  check('removing the config returns to extractive',
    llmConfig().provider === 'extractive');
}

console.log(out.join('\n'));
console.log('\n' + '═'.repeat(62));
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62) + '\n');
stub.close();
process.exit(fail ? 1 : 0);
