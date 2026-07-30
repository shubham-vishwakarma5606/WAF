import { emit, actorOf } from '../lib/audit.mjs';
import crypto from 'node:crypto';

const ADMIN_GROUPS = ['administrators', 'wheel', 'sudo', 'admin', 'root', 'domain admins'];

function generatePassword(len = 20) {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*';
  const bytes = crypto.randomBytes(len);
  return Array.from(bytes, b => alphabet[b % alphabet.length]).join('');
}

/** Vault reference. Real deployment: Supabase Vault / AWS KMS / HashiCorp. */
function vaultStore(tenantId, username, secret) {
  const ref = `vault://citadel/${tenantId}/local/${username}#${crypto
    .createHash('sha256').update(secret).digest('hex').slice(0, 12)}`;
  return ref;
}

export function registerLocalUsers({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  route('GET', '/v1/local-users', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'localuser.create');
    const rows = await q(
      `select * from citadel.v_local_user_status
        where tenant_id=$1
          and ($2::text is null or hostname = $2)
          and ($3::text is null or os_family = $3::citadel.os_family)
        order by username`,
      [ctx.tenantId, query.host ?? null, query.os ?? null]);
    return { data: rows, count: rows.length };
  });

  /**
   * Create a local OS account on a host or across a pool.
   * The SAME call works for Windows, Linux and macOS — the planner renders
   * the platform-correct command sequence server-side.
   */
  route('POST', '/v1/local-users', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'localuser.create');
    if (!body.username) throw new HttpError(400, 'validation_error', 'username required');
    if (!body.host && !body.pool) throw new HttpError(400, 'validation_error', 'host or pool required');

    // Resolve targets: one host, or every host in a pool
    let hosts;
    if (body.host) {
      hosts = await q(`select id, hostname, os_family from citadel.host
                        where tenant_id=$1 and hostname=$2`, [ctx.tenantId, body.host]);
    } else {
      hosts = await q(`select h.id, h.hostname, h.os_family from citadel.host h
                        join citadel.host_pool p on p.id = h.pool_id
                       where h.tenant_id=$1 and p.name=$2`, [ctx.tenantId, body.pool]);
    }
    if (!hosts.length) throw new HttpError(404, 'not_found', 'no matching host');

    // Admin-group membership is a CRITICAL permission → four-eyes, never inline
    const group = (body.primary_group ?? '').toLowerCase();
    const extras = (body.extra_groups ?? []).map(g => g.toLowerCase());
    if (ADMIN_GROUPS.includes(group) || extras.some(g => ADMIN_GROUPS.includes(g))) {
      const approval = await requireApprovalIfCritical(
        q, ctx, 'localuser.admin_group', body,
        body.justification ?? 'local administrator access requested');
      if (approval) {
        return { __status: 202, queued_for_approval: approval,
          message: 'Administrator-group membership requires a second approver.' };
      }
    }

    const password = body.password ?? generatePassword();
    const secretRef = vaultStore(ctx.tenantId, body.username, password);
    const created = [];

    for (const h of hosts) {
      // OS-appropriate defaults
      const primaryGroup = body.primary_group ?? (
        h.os_family === 'windows' ? 'Remote Desktop Users'
        : h.os_family === 'linux' ? 'citadel-users' : 'staff');
      const shell = h.os_family === 'windows' ? null
        : (body.login_shell ?? (h.os_family === 'macos' ? '/bin/zsh' : '/bin/bash'));

      let roleId = null;
      if (body.access_role) {
        const r = await q(`select id from citadel.access_role where tenant_id=$1 and name=$2`,
          [ctx.tenantId, body.access_role]);
        roleId = r[0]?.id ?? null;
      }

      const ins = await q(
        `insert into citadel.local_user
           (tenant_id, host_id, os_family, username, full_name, primary_group, extra_groups,
            access_role_id, mfa_required, secret_ref, password_set_at, rotate_days,
            must_change, state, expires_on, login_shell, home_dir, created_by)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now(),$11,$12,'pending',$13,$14,$15,$16)
         returning *`,
        [ctx.tenantId, h.id, h.os_family, body.username, body.full_name ?? body.username,
         primaryGroup, body.extra_groups ?? [], roleId, body.mfa_required !== false,
         secretRef, body.rotate_days ?? 90, !!body.must_change,
         body.expires_on ?? null, shell, body.home_dir ?? null, ctx.principalId]);

      const lu = ins[0];

      const job = await q(
        `select citadel.enqueue_provisioning($1,$2,$3,'create_user',$4::jsonb,$5) id`,
        [ctx.tenantId, h.id, lu.id, JSON.stringify({
          username: body.username, full_name: body.full_name ?? body.username,
          primary_group: primaryGroup, login_shell: shell,
          home_dir: body.home_dir, expires_on: body.expires_on,
          rotate_days: body.rotate_days ?? 90, gid_number: body.gid_number
        }), ctx.principalId]);

      const plan = await q(`select plan, os_family from citadel.provisioning_job where id=$1`,
        [job[0].id]);

      await emit(q, {
        tenantId: ctx.tenantId, category: 'provisioning', action: 'localuser.created',
        actor: actorOf(ctx),
        target: { kind: 'local_user', id: lu.id, name: `${body.username}@${h.hostname}` },
        data: {
          host: h.hostname, os_family: h.os_family, primary_group: primaryGroup,
          mfa_required: body.mfa_required !== false, vaulted: true,
          expires_on: body.expires_on ?? null, job_id: job[0].id,
          plan_steps: plan[0].plan.length
        }
      });

      created.push({ ...lu, host: h.hostname, job_id: job[0].id, plan: plan[0].plan });
    }

    return {
      created: created.length,
      password_vaulted: true,
      vault_ref: secretRef,
      // password returned once, only when the caller explicitly opts out of vaulting
      password: body.reveal_password ? password : undefined,
      users: created
    };
  });

  route('POST', '/v1/local-users/bulk', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'localuser.create');
    const rows = body.rows ?? [];
    if (!rows.length) throw new HttpError(400, 'validation_error', 'rows required');
    const results = [];

    for (const r of rows) {
      const hosts = await q(`select id, hostname, os_family from citadel.host
                              where tenant_id=$1 and hostname=$2`, [ctx.tenantId, r.host]);
      if (!hosts.length) { results.push({ username: r.username, error: 'unknown host' }); continue; }
      const h = hosts[0];
      if (body.dry_run) {
        const plan = await q(
          `select citadel.plan_local_user($1::citadel.os_family,'create_user',$2,$3::jsonb) p`,
          [h.os_family, r.username, JSON.stringify(r)]);
        results.push({ username: r.username, host: h.hostname, os: h.os_family,
          validated: true, steps: plan[0].p.step_count });
        continue;
      }
      const pw = generatePassword();
      const ins = await q(
        `insert into citadel.local_user
           (tenant_id, host_id, os_family, username, full_name, primary_group,
            mfa_required, secret_ref, password_set_at, state, expires_on, created_by)
         values ($1,$2,$3,$4,$5,$6,true,$7,now(),'pending',$8,$9) returning id`,
        [ctx.tenantId, h.id, h.os_family, r.username, r.full_name ?? r.username,
         r.group ?? 'Remote Desktop Users', vaultStore(ctx.tenantId, r.username, pw),
         r.expiry || null, ctx.principalId]);
      await q(`select citadel.enqueue_provisioning($1,$2,$3,'create_user',$4::jsonb,$5)`,
        [ctx.tenantId, h.id, ins[0].id, JSON.stringify(r), ctx.principalId]);
      results.push({ username: r.username, host: h.hostname, os: h.os_family, id: ins[0].id });
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'provisioning', action: 'localuser.bulk_created',
      actor: actorOf(ctx), target: { kind: 'local_user', name: `${rows.length} accounts` },
      data: { dry_run: !!body.dry_run, count: results.length }
    });
    return { dry_run: !!body.dry_run, results };
  });

  route('POST', '/v1/local-users/:id/reset-password', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'localuser.create');
    const rows = await q(`select lu.*, h.hostname from citadel.local_user lu
                           join citadel.host h on h.id = lu.host_id where lu.id=$1`, [params.id]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'local user');
    const lu = rows[0];

    const pw = body.password ?? generatePassword();
    const ref = vaultStore(ctx.tenantId, lu.username, pw);

    await q(`update citadel.local_user
                set secret_ref=$2, password_set_at=now(), must_change=$3, updated_at=now()
              where id=$1`, [params.id, ref, !!body.must_change]);

    const job = await q(`select citadel.enqueue_provisioning($1,$2,$3,'reset_password',$4::jsonb,$5) id`,
      [ctx.tenantId, lu.host_id, lu.id, JSON.stringify({ must_change: !!body.must_change }),
       ctx.principalId]);

    if (body.terminate_sessions !== false) {
      await q(`update citadel.session set state='ended', ended_at=now(), end_reason='admin_kill'
                where tenant_id=$1 and host_id=$2 and state='active'`, [ctx.tenantId, lu.host_id]);
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'provisioning', action: 'localuser.password_reset',
      actor: actorOf(ctx),
      target: { kind: 'local_user', id: lu.id, name: `${lu.username}@${lu.hostname}` },
      data: { vaulted: true, must_change: !!body.must_change, job_id: job[0].id }
    });
    return { ok: true, vault_ref: ref, job_id: job[0].id,
      password: body.reveal_password ? pw : undefined };
  });

  route('POST', '/v1/local-users/:id/state', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'localuser.create');
    const want = body.state;
    if (!['enabled', 'disabled'].includes(want))
      throw new HttpError(400, 'validation_error', 'state must be enabled or disabled');

    const rows = await q(`select lu.*, h.hostname from citadel.local_user lu
                           join citadel.host h on h.id = lu.host_id where lu.id=$1`, [params.id]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'local user');
    const lu = rows[0];

    await q(`update citadel.local_user set state=$2, updated_at=now() where id=$1`,
      [params.id, want]);
    const job = await q(`select citadel.enqueue_provisioning($1,$2,$3,$4,'{}'::jsonb,$5) id`,
      [ctx.tenantId, lu.host_id, lu.id,
       want === 'enabled' ? 'enable_user' : 'disable_user', ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'provisioning',
      action: `localuser.${want}`, actor: actorOf(ctx),
      target: { kind: 'local_user', id: lu.id, name: `${lu.username}@${lu.hostname}` },
      data: { job_id: job[0].id }
    });
    return { ok: true, state: want, job_id: job[0].id };
  });

  route('DELETE', '/v1/local-users/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'localuser.delete');
    const rows = await q(`select lu.*, h.hostname from citadel.local_user lu
                           join citadel.host h on h.id = lu.host_id where lu.id=$1`, [params.id]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'local user');
    const lu = rows[0];

    const job = await q(`select citadel.enqueue_provisioning($1,$2,$3,'delete_user','{}'::jsonb,$4) id`,
      [ctx.tenantId, lu.host_id, lu.id, ctx.principalId]);
    await q(`update citadel.local_user set state='deleted', updated_at=now() where id=$1`,
      [params.id]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'provisioning', action: 'localuser.deleted',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'local_user', id: lu.id, name: `${lu.username}@${lu.hostname}` },
      data: { job_id: job[0].id, os_family: lu.os_family }
    });
    return { ok: true, job_id: job[0].id };
  });

  route('POST', '/v1/local-users/rotate-all', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'localuser.create');
    const users = await q(
      `select lu.id, lu.username, lu.host_id from citadel.local_user lu
        where lu.tenant_id=$1 and lu.state='enabled'
          and ($2::boolean is not true or
               citadel.local_user_password_age_days(lu) > lu.rotate_days)`,
      [ctx.tenantId, !!body.only_overdue]);

    const jobs = [];
    for (const u of users) {
      const pw = generatePassword();
      await q(`update citadel.local_user set secret_ref=$2, password_set_at=now() where id=$1`,
        [u.id, vaultStore(ctx.tenantId, u.username, pw)]);
      const j = await q(`select citadel.enqueue_provisioning($1,$2,$3,'rotate_password','{}'::jsonb,$4) id`,
        [ctx.tenantId, u.host_id, u.id, ctx.principalId]);
      jobs.push(j[0].id);
    }
    await emit(q, {
      tenantId: ctx.tenantId, category: 'provisioning', action: 'localuser.bulk_rotated',
      actor: actorOf(ctx), target: { kind: 'local_user', name: `${jobs.length} accounts` },
      data: { only_overdue: !!body.only_overdue, count: jobs.length }
    });
    return { rotated: jobs.length, job_ids: jobs };
  });

  /** Preview the exact commands for any platform without executing. */
  route('POST', '/v1/local-users/plan', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'localuser.create');
    const rows = await q(
      `select citadel.plan_local_user($1::citadel.os_family,$2,$3,$4::jsonb) p`,
      [body.os, body.operation, body.username, JSON.stringify(body.payload ?? {})]);
    return rows[0].p;
  });

  route('GET', '/v1/provisioning-jobs', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'localuser.create');
    const rows = await q(
      `select j.*, h.hostname from citadel.provisioning_job j
         join citadel.host h on h.id = j.host_id
        where j.tenant_id=$1 and ($2::text is null or j.state=$2)
        order by j.created_at desc limit $3`,
      [ctx.tenantId, query.state ?? null, Number(query.limit ?? 50)]);
    return { data: rows };
  });
}
