import { emit, actorOf } from '../lib/audit.mjs';

/**
 * Dashboard (DSH) routes.
 *
 * Business rules enforced here:
 *   DSH-BR-01  a widget must state its data freshness; stale is never shown as live
 *   DSH-BR-02  widgets respect the VIEWER's permissions, not the creator's
 *   DSH-BR-03  every visual supports drill-through
 *   DSH-BR-04  loading, empty and zero are distinguishable
 */

/**
 * Named widget data sources. Each returns { value | series | rows, meta }.
 * `meta.generated_at` and `meta.max_age_seconds` drive the freshness indicator.
 */
const SOURCES = {

  'endpoint.posture': async (q, ctx, params) => {
    const r = await q(`select * from citadel.endpoint_posture_summary($1)`, [ctx.tenantId]);
    const s = r[0] ?? {};
    const field = params.field ?? 'protected';
    return {
      value: s[field] ?? 0,
      total: s.total ?? 0,
      breakdown: s,
      // zero and empty are different facts
      empty: (s.total ?? 0) === 0
    };
  },

  'endpoint.coverage': async (q, ctx) => {
    const r = await q(`select * from citadel.endpoint_posture_summary($1)`, [ctx.tenantId]);
    const s = r[0] ?? {};
    return { value: Number(s.coverage_pct ?? 0), total: s.total ?? 0, empty: (s.total ?? 0) === 0 };
  },

  'endpoint.quarantine_count': async (q, ctx) => {
    const r = await q(
      `select count(*)::int n from citadel.quarantine_item
        where tenant_id=$1 and state='quarantined'`, [ctx.tenantId]);
    return { value: r[0].n, empty: false };
  },

  'endpoint.posture_grid': async (q, ctx) => {
    const rows = await q(
      `select hostname, os_family, effective_state, content_age_hours,
              content_stale, isolated, detections_7d, heartbeat_stale
         from citadel.v_endpoint_posture where tenant_id=$1
        order by case effective_state when 'at_risk' then 0 when 'degraded' then 1
                                      when 'unknown' then 2 else 3 end, hostname
        limit 100`, [ctx.tenantId]);
    return { rows, empty: rows.length === 0 };
  },

  'endpoint.tamper_recent': async (q, ctx, params) => {
    const rows = await q(
      `select t.kind, t.actor, t.blocked, t.occurred_at, h.hostname
         from citadel.tamper_event t join citadel.host h on h.id = t.host_id
        where t.tenant_id=$1 order by t.occurred_at desc limit $2`,
      [ctx.tenantId, Number(params.limit ?? 10)]);
    return { rows, empty: rows.length === 0 };
  },

  'av.detections_timeseries': async (q, ctx, params) => {
    const days = Number(params.days ?? 7);
    const rows = await q(
      `with span as (
         select generate_series(
           date_trunc('day', now()) - ($1 || ' days')::interval,
           date_trunc('day', now()), interval '1 day') as d)
       select span.d::date as day,
              count(v.id) filter (where v.verdict='malicious')::int malicious,
              count(v.id) filter (where v.verdict='suspicious')::int suspicious,
              count(v.id) filter (where v.verdict='pup')::int pup
         from span
         left join citadel.av_verdict v
           on date_trunc('day', v.created_at) = span.d and v.tenant_id=$2
        group by span.d order by span.d`, [String(days), ctx.tenantId]);
    return { series: rows, empty: rows.every(r => !r.malicious && !r.suspicious && !r.pup) };
  },

  'av.detections_by_engine': async (q, ctx, params) => {
    const rows = await q(
      `select engine::text as label, count(*)::int as value
         from citadel.av_verdict
        where tenant_id=$1 and verdict in ('malicious','suspicious','pup')
          and created_at > now() - ($2 || ' days')::interval
        group by engine order by value desc`, [ctx.tenantId, String(params.days ?? 7)]);
    return { rows, empty: rows.length === 0 };
  },

  'av.blocked_count': async (q, ctx, params) => {
    const r = await q(
      `select count(*)::int n from citadel.av_verdict
        where tenant_id=$1 and verdict='malicious' and not shadow_mode
          and created_at > now() - ($2 || ' days')::interval`,
      [ctx.tenantId, String(params.days ?? 30)]);
    return { value: r[0].n, empty: false };
  },

  'av.model_status': async (q, ctx) => {
    const rows = await q(
      `select version, kind, ring::text, observed_fp_rate, fp_threshold_pct,
              fp_regression, pinned
         from citadel.v_av_model_status
        where tenant_id=$1 and rolled_back_at is null
        order by array_position(array['fleet','broad','early','canary','shadow']::citadel.model_ring[], ring)`,
      [ctx.tenantId]);
    return { rows, empty: rows.length === 0 };
  },

  'license.utilisation': async (q, ctx) => {
    const r = await q(
      `select coalesce(sum(seats),0)::int seats,
              (select count(distinct principal_id) from citadel.session
                where tenant_id=$1 and state in ('active','connecting'))::int used
         from citadel.license where tenant_id=$1 and state in ('active','trial')`,
      [ctx.tenantId]);
    return { value: r[0].used, total: r[0].seats, empty: r[0].seats === 0 };
  },

  'session.active_count': async (q, ctx) => {
    const r = await q(
      `select count(*)::int n from citadel.session
        where tenant_id=$1 and state='active'`, [ctx.tenantId]);
    return { value: r[0].n, empty: false };
  },

  'audit.chain_status': async (q, ctx) => {
    const r = await q(`select * from citadel.audit_verify($1)`, [ctx.tenantId]);
    return { value: r[0].ok ? 'verified' : 'BROKEN', checked: r[0].checked,
             broken_at: r[0].broken_at, empty: r[0].checked === 0 };
  },

  'approvals.pending': async (q, ctx) => {
    const r = await q(
      `select count(*)::int n from citadel.change_approval
        where tenant_id=$1 and state='pending'`, [ctx.tenantId]);
    return { value: r[0].n, empty: false };
  }
};

export function registerDashboard({ route, requirePerm, HttpError }) {

  route('GET', '/v1/dashboards', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'dashboard.view');
    const rows = await q(
      `select d.*, p.display_name as owner_name,
              (select count(*) from citadel.dashboard_widget w where w.dashboard_id = d.id) widgets
         from citadel.dashboard d
         left join citadel.principal p on p.id = d.owner_id
        where d.tenant_id=$1 and (d.is_shared or d.owner_id=$2 or d.is_builtin)
        order by d.is_builtin desc, d.name`, [ctx.tenantId, ctx.principalId]);
    return { data: rows };
  });

  /** Role-appropriate default; DSH-FR-01. */
  route('GET', '/v1/dashboards/default', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'dashboard.view');
    const roles = ctx.principalId ? await q(
      `select ar.name from citadel.admin_role_assignment a
         join citadel.admin_role ar on ar.id = a.role_id
        where a.principal_id=$1
          and (a.valid_until is null or a.valid_until > now())`, [ctx.principalId]) : [];
    const names = roles.map(r => r.name);

    let rows = [];
    if (names.length) {
      rows = await q(
        `select * from citadel.dashboard
          where tenant_id=$1 and role_default = any($2::text[]) limit 1`,
        [ctx.tenantId, names]);
    }
    if (!rows.length) {
      rows = await q(
        `select * from citadel.dashboard where tenant_id=$1 and is_builtin
          order by name limit 1`, [ctx.tenantId]);
    }
    if (!rows.length) throw new HttpError(404, 'not_found', 'no dashboard available');
    return { ...rows[0], matched_role: names.find(n =>
      rows[0].role_default === n) ?? null };
  });

  route('GET', '/v1/dashboards/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'dashboard.view');
    const d = await q(
      `select * from citadel.dashboard where id=$1 and tenant_id=$2`, [params.id, ctx.tenantId]);
    if (!d.length) throw new HttpError(404, 'not_found', 'dashboard');
    const widgets = await q(
      `select * from citadel.dashboard_widget where dashboard_id=$1 order by created_at`,
      [params.id]);
    return { ...d[0], widgets };
  });

  /**
   * Widget data. DSH-BR-02: each widget is filtered by the VIEWER's permissions,
   * so a shared dashboard shows different content to different people.
   */
  route('GET', '/v1/dashboards/:id/data', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'dashboard.view');
    const d = await q(`select * from citadel.dashboard where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!d.length) throw new HttpError(404, 'not_found', 'dashboard');

    const widgets = await q(
      `select * from citadel.dashboard_widget where dashboard_id=$1 order by created_at`,
      [params.id]);

    const out = [];
    let permissionFiltered = 0;

    for (const w of widgets) {
      // viewer permission gate — silently hiding would be dishonest, so we
      // return the widget marked as permission-limited instead
      if (w.required_permission && !ctx.serviceRole) {
        const ok = await q(`select citadel.has_permission($1,$2) ok`,
          [ctx.principalId, w.required_permission]);
        if (!ok[0]?.ok) {
          permissionFiltered++;
          out.push({
            widget_id: w.id, kind: w.kind, title: w.title, position: w.position,
            state: 'permission_limited',
            required_permission: w.required_permission,
            meta: { generated_at: new Date().toISOString() }
          });
          continue;
        }
      }

      const fn = SOURCES[w.source];
      if (!fn) {
        out.push({
          widget_id: w.id, kind: w.kind, title: w.title, position: w.position,
          state: 'error', error: `unknown source ${w.source}`,
          meta: { generated_at: new Date().toISOString() }
        });
        continue;
      }

      try {
        const started = Date.now();
        const data = await fn(q, ctx, w.params ?? {});
        out.push({
          widget_id: w.id, kind: w.kind, title: w.title, position: w.position,
          drill_to: w.drill_to,
          // DSH-BR-04: empty is distinct from zero
          state: data.empty ? 'empty' : 'ok',
          ...data,
          meta: {
            generated_at: new Date().toISOString(),
            max_age_seconds: w.refresh_seconds,      // DSH-BR-01
            query_ms: Date.now() - started
          }
        });
      } catch (e) {
        // one failing widget must not fail the dashboard
        out.push({
          widget_id: w.id, kind: w.kind, title: w.title, position: w.position,
          state: 'error', error: e.message,
          meta: { generated_at: new Date().toISOString() }
        });
      }
    }

    return {
      dashboard_id: params.id, name: d[0].name,
      widgets: out,
      permission_filtered: permissionFiltered,
      generated_at: new Date().toISOString()
    };
  });

  route('POST', '/v1/dashboards', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'dashboard.create');
    if (!body.name) throw new HttpError(400, 'validation_error', 'name is required');
    const slug = (body.slug ?? body.name).toLowerCase().replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '');

    const rows = await q(
      `insert into citadel.dashboard (tenant_id, name, slug, owner_id, layout, is_shared)
       values ($1,$2,$3,$4,$5::jsonb,coalesce($6,false)) returning *`,
      [ctx.tenantId, body.name, slug, ctx.principalId,
       JSON.stringify(body.layout ?? { cols: 12, rowHeight: 80 }), body.is_shared]);

    for (const w of body.widgets ?? []) {
      if (!SOURCES[w.source])
        throw new HttpError(400, 'validation_error', `unknown widget source ${w.source}`);
      await q(
        `insert into citadel.dashboard_widget
           (dashboard_id, kind, title, source, params, position, refresh_seconds,
            drill_to, required_permission)
         values ($1,$2,$3,$4,$5::jsonb,$6::jsonb,coalesce($7,60),$8,$9)`,
        [rows[0].id, w.kind, w.title, w.source, JSON.stringify(w.params ?? {}),
         JSON.stringify(w.position ?? {}), w.refresh_seconds, w.drill_to ?? null,
         w.required_permission ?? null]);
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'platform', action: 'dashboard.created',
      actor: actorOf(ctx), target: { kind: 'dashboard', id: rows[0].id, name: body.name },
      data: { widgets: (body.widgets ?? []).length, shared: !!body.is_shared }
    });
    return rows[0];
  });

  route('POST', '/v1/dashboards/:id/share', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'dashboard.share');
    const upd = await q(
      `update citadel.dashboard set is_shared=$3, updated_at=now()
        where id=$1 and tenant_id=$2 returning *`,
      [params.id, ctx.tenantId, body.shared !== false]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'dashboard');
    await emit(q, {
      tenantId: ctx.tenantId, category: 'platform', action: 'dashboard.shared',
      actor: actorOf(ctx), target: { kind: 'dashboard', id: params.id, name: upd[0].name },
      data: { shared: upd[0].is_shared,
              note: 'viewers see only data their permissions allow' }
    });
    return upd[0];
  });

  /** The catalogue a dashboard builder offers. */
  route('GET', '/v1/dashboards/sources', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'dashboard.view');
    return {
      data: Object.keys(SOURCES).sort().map(k => ({
        source: k,
        category: k.split('.')[0],
        suggested_kinds: k.includes('timeseries') ? ['timeseries']
          : k.includes('grid') || k.includes('recent') || k.includes('status') ? ['table', 'status_grid']
          : k.includes('by_') ? ['distribution']
          : k.includes('coverage') ? ['gauge']
          : ['counter']
      }))
    };
  });
}
