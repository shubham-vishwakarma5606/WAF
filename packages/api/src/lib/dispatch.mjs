/**
 * Trigger dispatch — schedules and webhooks.
 *
 * Phase 4 shipped the `trigger_kind` enum with nothing driving it. This is the
 * driver. It is a function, not a daemon: `runDueSchedules()` is called by
 * whatever scheduler the deployment has (cron, a Supabase scheduled function,
 * a Kubernetes CronJob). Making it a function rather than a `setInterval` in
 * the API process means it works identically on one node or twenty, and a
 * restart cannot lose a tick.
 */
import { createHmac, timingSafeEqual, createHash } from 'node:crypto';
import { execute } from './soar.mjs';
import { emit } from './audit.mjs';

/**
 * Fire every schedule that is due.
 *
 * Concurrency: a schedule whose playbook is still running from the previous
 * tick is skipped, not queued. A playbook that isolates hosts must never run
 * twice concurrently because a scheduler fell behind — and a queue that grows
 * during an outage delivers a thundering herd the moment it recovers.
 */
export async function runDueSchedules(q, { tenantId, now = new Date(), limit = 25 } = {}) {
  const due = await q(
    `select * from citadel.soar_due_schedules($1::timestamptz)
      where tenant_id = $2 limit $3`,
    [now.toISOString(), tenantId, limit]);

  const results = [];
  for (const s of due) {
    if (s.skip_if_running) {
      const running = await q(
        `select count(*)::int n from citadel.soar_execution
          where playbook_id=$1 and state in ('running','queued','waiting_approval')`,
        [s.playbook_id]);
      if (running[0].n > 0) {
        await q(`select citadel.soar_schedule_advance($1,false,null,$2::timestamptz)`,
          [s.schedule_id, now.toISOString()]);
        await emit(q, {
          tenantId, category: 'automation', action: 'soar.schedule_skipped',
          severity: 'notice',
          actor: { kind: 'scheduler', display_name: s.name },
          target: { kind: 'soar_schedule', id: s.schedule_id, name: s.name },
          data: { reason: 'previous execution still in flight',
                  in_flight: running[0].n } });
        results.push({ schedule: s.name, fired: false, reason: 'already running' });
        continue;
      }
    }

    try {
      const out = await execute(q, {
        tenantId,
        // a scheduled run has no human principal; it acts as the scheduler
        principalId: null,
        serviceRole: false,
        displayName: `schedule:${s.name}`
      }, {
        playbookId: s.playbook_id,
        triggerOn: 'schedule',
        context: s.context ?? {}
      });

      await q(`select citadel.soar_schedule_advance($1,true,$2,$3::timestamptz)`,
        [s.schedule_id, out.execution.id, now.toISOString()]);

      await emit(q, {
        tenantId, category: 'automation', action: 'soar.schedule_fired',
        actor: { kind: 'scheduler', display_name: s.name },
        target: { kind: 'soar_execution', id: out.execution.id },
        data: { schedule_id: s.schedule_id, playbook_id: s.playbook_id,
                state: out.execution.state } });

      results.push({ schedule: s.name, fired: true,
                     execution_id: out.execution.id, state: out.execution.state });

    } catch (e) {
      await q(`select citadel.soar_schedule_advance($1,false,null,$2::timestamptz)`,
        [s.schedule_id, now.toISOString()]);
      await emit(q, {
        tenantId, category: 'automation', action: 'soar.schedule_failed',
        severity: 'error', outcome: 'failure',
        actor: { kind: 'scheduler', display_name: s.name },
        target: { kind: 'soar_schedule', id: s.schedule_id, name: s.name },
        data: { error: e.message } });
      results.push({ schedule: s.name, fired: false, error: e.message });
    }
  }
  return results;
}

export function webhookSecretHash(secret) {
  return createHash('sha256').update(secret, 'utf8').digest('hex');
}

export function signBody(secret, rawBody) {
  return 'sha256=' + createHmac('sha256', secret).update(rawBody, 'utf8').digest('hex');
}

/**
 * Constant-time signature comparison.
 *
 * `timingSafeEqual` throws when the buffers differ in length, which would leak
 * length through the exception path — so length is normalised first by hashing
 * both sides to a fixed width.
 */
export function verifySignature(expected, provided) {
  if (typeof provided !== 'string' || !provided) return false;
  const a = createHash('sha256').update(expected).digest();
  const b = createHash('sha256').update(provided).digest();
  return timingSafeEqual(a, b);
}
