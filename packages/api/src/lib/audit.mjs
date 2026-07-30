/**
 * Audit helper — the ONLY way anything in the platform writes an event.
 * Modules never write their own logs; they emit here.
 *
 * DURABILITY: a denial (403 geo_blocked, permission_denied) aborts the request
 * transaction, which would roll the audit row back with it — losing exactly the
 * events that matter most. Anything emitted with `durable: true` is therefore
 * buffered and re-committed on its own connection after the request unwinds.
 */
const outbox = [];

export function bufferDurable(entry) { outbox.push(entry); }

/** Flush buffered events on a fresh transaction. Called by the server shell. */
export async function flushDurable(withTenant) {
  if (!outbox.length) return 0;
  const batch = outbox.splice(0, outbox.length);
  let written = 0;
  for (const e of batch) {
    try {
      await withTenant({ tenantId: e.tenantId, serviceRole: true },
        (q) => emit(q, { ...e, durable: false }));
      written++;
    } catch (err) { console.error('[audit] durable flush failed:', err.message); }
  }
  return written;
}

export async function emit(q, {
  tenantId, category, action, outcome = 'success', severity = 'info',
  actor = {}, target = {}, source = {}, context = {}, policy = {}, data = {},
  durable = false
}) {
  if (durable) {
    bufferDurable({ tenantId, category, action, outcome, severity,
                    actor, target, source, context, policy, data });
    return { buffered: true };
  }
  const rows = await q(
    `select * from citadel.audit_append($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb,$9::jsonb,$10::jsonb,$11::jsonb)`,
    [tenantId, category, action, outcome, severity,
     JSON.stringify(actor), JSON.stringify(target), JSON.stringify(source),
     JSON.stringify(context), JSON.stringify(policy), JSON.stringify(data)]
  );
  return rows[0];
}

/** Build the actor block from a request context. */
export function actorOf(ctx) {
  return {
    kind: ctx.serviceRole ? 'service' : 'admin',
    principal_id: ctx.principalId,
    display_name: ctx.displayName ?? null,
    upn: ctx.upn ?? null
  };
}

export function sourceOf(req) {
  return {
    ip: req.ip ?? null,
    user_agent: req.headers?.['user-agent'] ?? null
  };
}
