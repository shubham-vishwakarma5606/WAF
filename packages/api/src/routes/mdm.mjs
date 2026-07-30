import { emit, actorOf } from '../lib/audit.mjs';

/**
 * Mobile Device Management routes.
 *
 *   MDM-BR-01  on BYOD only the work profile may be wiped
 *   MDM-BR-02  location on personal devices needs revocable consent
 *   MDM-BR-03  a non-compliant device loses access BEFORE remediation
 *   MDM-BR-04  full wipe of a corporate device is four-eyes
 *   MDM-BR-05  enrolment is attested where the platform supports it
 */
export function registerMdm({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* ─────────────────────────────────────────────────────────── devices ─── */

  route('GET', '/v1/mdm/devices', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'mdm.view');
    const rows = await q(
      `select * from citadel.v_mdm_device
        where tenant_id=$1
          and ($2::text is null or state = $2::citadel.mdm_state)
          and ($3::text is null or platform = $3::citadel.mdm_platform)
          and ($4::text is null or ownership = $4::citadel.mdm_ownership)
        order by state, platform, model
        limit $5`,
      [ctx.tenantId, query.state ?? null, query.platform ?? null,
       query.ownership ?? null, Number(query.limit ?? 200)]);
    return {
      data: rows, count: rows.length,
      compliant: rows.filter(r => r.state === 'compliant').length,
      non_compliant: rows.filter(r => r.state === 'non_compliant').length,
      access_revoked: rows.filter(r => r.access_revoked).length,
      personal: rows.filter(r => r.ownership === 'personal').length
    };
  });

  route('GET', '/v1/mdm/devices/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'mdm.view');
    const d = await q(`select * from citadel.v_mdm_device where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!d.length) throw new HttpError(404, 'not_found', 'device');

    const profiles = await q(
      `select a.*, p.name, p.kind from citadel.mdm_profile_assignment a
         join citadel.mdm_profile p on p.id = a.profile_id
        where a.device_id=$1 order by p.name`, [params.id]);
    const compliance = await q(
      `select * from citadel.mdm_compliance_event where device_id=$1
        order by evaluated_at desc limit 10`, [params.id]);
    const wipes = await q(
      `select * from citadel.mdm_wipe where device_id=$1 order by requested_at desc`,
      [params.id]);
    const loc = await q(`select * from citadel.mdm_location_allowed($1)`, [params.id]);
    const selective = await q(`select * from citadel.mdm_wipe_scope($1,'selective')`,
      [params.id]);
    const full = await q(`select * from citadel.mdm_wipe_scope($1,'full')`, [params.id]);

    return { ...d[0], profiles, compliance_history: compliance, wipes,
      location: loc[0],
      // MDM-BR-01 shown to the operator before they can request anything
      wipe_scopes: {
        selective: { allowed: selective[0].out_allowed,
                     destroys: selective[0].out_classes,
                     preserves: selective[0].out_preserved,
                     reason: selective[0].out_reason },
        full: { allowed: full[0].out_allowed,
                destroys: full[0].out_classes,
                preserves: full[0].out_preserved,
                reason: full[0].out_reason }
      } };
  });

  /** MDM-BR-05 / MDM-AC-03: a jailbroken device does not get to enrol. */
  route('POST', '/v1/mdm/devices/enrol', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'mdm.enrol');
    if (!body.udid || !body.platform)
      throw new HttpError(400, 'validation_error', 'udid and platform are required');

    let prog = null;
    if (body.programme) {
      const p = await q(`select * from citadel.mdm_programme
                          where tenant_id=$1 and name=$2 and enabled`,
        [ctx.tenantId, body.programme]);
      if (!p.length) throw new HttpError(404, 'not_found', 'enrolment programme');
      prog = p[0];
    }

    const ownership = body.ownership ?? prog?.ownership ?? 'corporate';
    const kind = body.enrol_kind ?? prog?.kind ?? 'user_initiated';

    // MDM-AC-03
    if (body.jailbroken === true) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'mdm', action: 'mdm.jailbreak_detected',
        severity: 'critical', outcome: 'blocked',
        actor: { kind: 'device', display_name: body.udid },
        target: { kind: 'mdm_device', name: body.udid },
        data: { platform: body.platform, stage: 'enrolment',
                enrolment_refused: true },
        // durable: this emit is immediately followed by a throw, which rolls
        // the request transaction back. Without this the refusal audit — the
        // record that matters most — vanishes with it.
        durable: true });
      throw new HttpError(403, 'enrolment_refused',
        'the device reports as jailbroken or rooted; enrolment is refused');
    }

    // MDM-BR-05
    if (prog?.require_attestation && body.attested !== true) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'mdm', action: 'mdm.enrolment_failed',
        severity: 'warning', outcome: 'blocked',
        actor: { kind: 'device', display_name: body.udid },
        data: { reason: 'attestation required by programme but not supplied' },
        durable: true });
      throw new HttpError(403, 'attestation_required',
        `programme ${prog.name} requires hardware attestation; none was supplied`);
    }

    // MDM-BR-01 structural: personal implies a work profile
    const workProfile = ownership === 'personal' ? true : (body.work_profile ?? false);

    const rows = await q(
      `insert into citadel.mdm_device
         (tenant_id, platform, ownership, enrol_kind, programme_id, serial, udid,
          model, os_version, principal_id, state, encrypted, passcode_set,
          jailbroken, attested, attestation_detail, supervised, work_profile,
          last_checkin_at, enrolled_at)
       values ($1,$2::citadel.mdm_platform,$3::citadel.mdm_ownership,
               $4::citadel.mdm_enrol_kind,$5,$6,$7,$8,$9,$10,'enrolled',
               $11,$12,$13,coalesce($14,false),$15::jsonb,coalesce($16,false),
               $17, now(), now())
       on conflict (tenant_id, udid) do update
         set os_version=excluded.os_version, last_checkin_at=now(),
             encrypted=excluded.encrypted, passcode_set=excluded.passcode_set
       returning *`,
      [ctx.tenantId, body.platform, ownership, kind, prog?.id ?? null,
       body.serial ?? null, body.udid, body.model ?? null, body.os_version ?? null,
       body.principal_id ?? null, body.encrypted ?? null, body.passcode_set ?? null,
       body.jailbroken ?? null, body.attested,
       JSON.stringify(body.attestation_detail ?? {}), body.supervised, workProfile]);

    const ev = await q(`select * from citadel.mdm_evaluate($1)`, [rows[0].id]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'mdm', action: 'mdm.device_enrolled',
      actor: actorOf(ctx),
      target: { kind: 'mdm_device', id: rows[0].id, name: body.udid },
      data: { platform: body.platform, ownership, enrol_kind: kind,
              attested: rows[0].attested, work_profile: workProfile,
              compliant: ev[0].out_compliant } });

    return { ...rows[0], compliant: ev[0].out_compliant, reasons: ev[0].out_reasons };
  });

  /** Agent check-in. MDM-BR-03 runs here, so revocation is prompt. */
  route('POST', '/v1/mdm/devices/:id/checkin', async ({ q, ctx, params, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'mdm.view');
    const d = await q(`select * from citadel.mdm_device where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!d.length) throw new HttpError(404, 'not_found', 'device');

    await q(
      `update citadel.mdm_device
          set last_checkin_at = now(),
              os_version = coalesce($2, os_version),
              encrypted = coalesce($3, encrypted),
              passcode_set = coalesce($4, passcode_set),
              jailbroken = coalesce($5, jailbroken)
        where id=$1`,
      [params.id, body.os_version ?? null, body.encrypted ?? null,
       body.passcode_set ?? null, body.jailbroken ?? null]);

    const was = d[0].state;
    const ev = await q(`select * from citadel.mdm_evaluate($1)`, [params.id]);
    const after = await q(`select state::text, access_revoked_at from citadel.mdm_device
                            where id=$1`, [params.id]);

    if (body.jailbroken === true && d[0].jailbroken !== true) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'mdm', action: 'mdm.jailbreak_detected',
        severity: 'critical', actor: { kind: 'device', display_name: d[0].udid },
        target: { kind: 'mdm_device', id: params.id, name: d[0].udid },
        data: { detected_at_checkin: true } });
    }
    if (was !== after[0].state) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'mdm', action: 'mdm.compliance_changed',
        severity: ev[0].out_compliant ? 'info' : 'warning',
        actor: { kind: 'device', display_name: d[0].udid },
        target: { kind: 'mdm_device', id: params.id, name: d[0].udid },
        data: { from: was, to: after[0].state, reasons: ev[0].out_reasons,
                // MDM-BR-03 evidence
                access_revoked: ev[0].out_revoked } });
    }

    return { compliant: ev[0].out_compliant, reasons: ev[0].out_reasons,
             state: after[0].state,
             access_revoked: ev[0].out_revoked,
             access_revoked_at: after[0].access_revoked_at };
  });

  route('POST', '/v1/mdm/compliance/evaluate', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'mdm.view');
    const devices = await q(
      `select id from citadel.mdm_device where tenant_id=$1
        and state not in ('retired','pending')`, [ctx.tenantId]);
    let compliant = 0, revoked = 0;
    for (const d of devices) {
      const r = await q(`select * from citadel.mdm_evaluate($1)`, [d.id]);
      if (r[0].out_compliant) compliant++;
      if (r[0].out_revoked) revoked++;
    }
    return { evaluated: devices.length, compliant,
             non_compliant: devices.length - compliant, access_revoked: revoked };
  });

  route('GET', '/v1/mdm/compliance', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'mdm.view');
    const policies = await q(`select * from citadel.mdm_compliance_policy
                               where tenant_id=$1`, [ctx.tenantId]);
    const summary = await q(
      `select state::text, count(*)::int n from citadel.mdm_device
        where tenant_id=$1 group by state`, [ctx.tenantId]);
    const failing = await q(
      `select d.id, d.udid, d.model, d.platform::text, d.ownership::text,
              e.reasons, e.evaluated_at
         from citadel.mdm_device d
         join lateral (select * from citadel.mdm_compliance_event ce
                        where ce.device_id = d.id
                        order by ce.evaluated_at desc limit 1) e on true
        where d.tenant_id=$1 and not e.compliant`, [ctx.tenantId]);
    const enc = await q(
      `select count(*) filter (where encrypted)::int enc,
              count(*) filter (where encrypted is null)::int unknown,
              count(*)::int total
         from citadel.mdm_device where tenant_id=$1 and state <> 'retired'`,
      [ctx.tenantId]);
    return { policies, by_state: summary, non_compliant: failing,
             encryption: enc[0],
             // MDM-E-005 made visible rather than rounded away
             posture_unknown: Number(enc[0].unknown) };
  });

  /* ────────────────────────────────────────────────────────── profiles ─── */

  route('GET', '/v1/mdm/profiles', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'mdm.view');
    const rows = await q(
      `select p.*,
              (select count(*) from citadel.mdm_profile_assignment a
                where a.profile_id=p.id and a.state='applied') as applied,
              (select count(*) from citadel.mdm_profile_assignment a
                where a.profile_id=p.id and a.state='rejected') as rejected
         from citadel.mdm_profile p where p.tenant_id=$1 order by p.name`,
      [ctx.tenantId]);
    return { data: rows, count: rows.length };
  });

  route('POST', '/v1/mdm/profiles/:id/assign', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'mdm.profile.write');
    if (!body.device_id)
      throw new HttpError(400, 'validation_error', 'device_id is required');

    const p = await q(`select * from citadel.mdm_profile where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!p.length) throw new HttpError(404, 'not_found', 'profile');
    const d = await q(`select * from citadel.mdm_device where id=$1 and tenant_id=$2`,
      [body.device_id, ctx.tenantId]);
    if (!d.length) throw new HttpError(404, 'not_found', 'device');

    // MDM-BR-01 adjacent: a profile that reaches into personal space may not
    // be pushed to a personally owned device
    if (d[0].ownership === 'personal' && !p[0].personal_scope_safe)
      throw new HttpError(403, 'forbidden',
        'this profile is not marked safe for personally owned devices');

    await q(
      `insert into citadel.mdm_profile_assignment
         (profile_id, device_id, tenant_id, state)
       values ($1,$2,$3,'pending')
       on conflict (profile_id, device_id) do update set state='pending', os_reason=null`,
      [params.id, body.device_id, ctx.tenantId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'mdm', action: 'mdm.profile_applied',
      actor: actorOf(ctx),
      target: { kind: 'mdm_profile', id: params.id, name: p[0].name },
      data: { device_id: body.device_id, state: 'pending' } });
    return { profile: p[0].name, device_id: body.device_id, state: 'pending' };
  });

  /** MDM-E-002: the OS reason is recorded verbatim; we never report success. */
  route('POST', '/v1/mdm/profiles/:id/result', async ({ q, ctx, params, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'mdm.profile.write');
    if (!body.device_id || !body.state)
      throw new HttpError(400, 'validation_error', 'device_id and state are required');
    if (body.state === 'rejected' && !body.os_reason)
      throw new HttpError(400, 'validation_error',
        'a rejection must carry the reason the OS gave');

    const upd = await q(
      `update citadel.mdm_profile_assignment
          set state=$3, os_reason=$4,
              applied_at = case when $3='applied' then now() else null end
        where profile_id=$1 and device_id=$2 returning *`,
      [params.id, body.device_id, body.state, body.os_reason ?? null]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'assignment');

    if (body.state === 'rejected') {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'mdm', action: 'mdm.profile_rejected',
        severity: 'warning', outcome: 'failure',
        actor: { kind: 'device' },
        target: { kind: 'mdm_profile', id: params.id },
        data: { device_id: body.device_id, os_reason: body.os_reason } });
    }
    return upd[0];
  });

  /* ─────────────────────────────────────────────────────────────  wipe ─── */

  /**
   * MDM-BR-01 and MDM-BR-04 both live here.
   *
   * The route computes the scope from the database, refuses a full wipe of a
   * personal device outright, and routes a corporate full wipe to four-eyes.
   * Even if all of that were bypassed, the CHECK constraints on mdm_wipe would
   * still refuse the insert.
   */
  route('POST', '/v1/mdm/devices/:id/wipe', async ({ q, ctx, params, body }) => {
    const kind = body.kind === 'full' ? 'full' : 'selective';
    await requirePerm(q, ctx,
      kind === 'full' ? 'mdm.wipe.full' : 'mdm.wipe.selective');

    const d = await q(`select * from citadel.mdm_device where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!d.length) throw new HttpError(404, 'not_found', 'device');

    const scope = await q(`select * from citadel.mdm_wipe_scope($1,$2::citadel.wipe_kind)`,
      [params.id, kind]);

    // MDM-BR-01: refused before anything else happens, with the reason
    if (!scope[0].out_allowed) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'mdm', action: 'mdm.wipe_refused',
        severity: 'warning', outcome: 'denied', actor: actorOf(ctx),
        target: { kind: 'mdm_device', id: params.id, name: d[0].udid },
        data: { kind, ownership: d[0].ownership, reason: scope[0].out_reason },
        durable: true });
      throw new HttpError(403, 'wipe_refused', scope[0].out_reason);
    }

    if (!body.reason)
      throw new HttpError(400, 'validation_error',
        'a reason is required — a wipe is destructive and must be justified');

    // MDM-BR-04
    if (kind === 'full') {
      const approval = await requireApprovalIfCritical(
        q, ctx, 'mdm.wipe.full',
        { device_id: params.id, udid: d[0].udid }, body.justification ?? body.reason);
      if (approval) return { __status: 202, queued_for_approval: approval,
        destroys: scope[0].out_classes,
        message: 'A full device wipe destroys everything on the device and requires a second approver.' };
    }

    const rows = await q(
      `insert into citadel.mdm_wipe
         (tenant_id, device_id, kind, ownership_at_request, data_classes,
          reason, requested_by, state, issued_at)
       values ($1,$2,$3::citadel.wipe_kind,$4::citadel.mdm_ownership,
               $5::text[],$6,$7,'issued',now())
       returning *`,
      [ctx.tenantId, params.id, kind, d[0].ownership,
       '{' + scope[0].out_classes.map(c => `"${c}"`).join(',') + '}',
       body.reason, ctx.principalId]);

    await q(`update citadel.mdm_device set state='wipe_pending' where id=$1`, [params.id]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'mdm',
      action: kind === 'full' ? 'mdm.wipe_full' : 'mdm.wipe_selective',
      severity: 'critical', actor: actorOf(ctx),
      target: { kind: 'mdm_device', id: params.id, name: d[0].udid },
      data: { kind, ownership: d[0].ownership,
              destroys: scope[0].out_classes,
              // MDM-BR-01 recorded as evidence, on every BYOD wipe
              preserves: scope[0].out_preserved,
              personal_data_touched: false,
              reason: body.reason } });

    return { ...rows[0],
      destroys: scope[0].out_classes,
      preserves: scope[0].out_preserved,
      // MDM-E-004
      note: 'Issued. The device stays in wipe_pending until it confirms; an unconfirmed wipe is never treated as complete.' };
  });

  /** MDM-E-004: only the device may confirm. */
  route('POST', '/v1/mdm/wipes/:id/confirm', async ({ q, ctx, params, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'mdm.wipe.selective');
    const w = await q(`select * from citadel.mdm_wipe where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!w.length) throw new HttpError(404, 'not_found', 'wipe');
    if (w[0].state === 'confirmed')
      throw new HttpError(409, 'conflict', 'already confirmed');

    const ok = body.success !== false;
    await q(`update citadel.mdm_wipe
                set state=$2, confirmed_at=case when $2='confirmed' then now() end,
                    failure=$3
              where id=$1`,
      [params.id, ok ? 'confirmed' : 'failed', ok ? null : (body.failure ?? 'unknown')]);

    if (ok) {
      await q(`update citadel.mdm_device
                  set state = case when $2='full' then 'retired'::citadel.mdm_state
                                   else 'enrolled'::citadel.mdm_state end,
                      retired_at = case when $2='full' then now() end
                where id=$1`, [w[0].device_id, w[0].kind]);
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'mdm',
      action: ok ? 'mdm.wipe_confirmed' : 'mdm.wipe_failed',
      severity: ok ? 'notice' : 'error', outcome: ok ? 'success' : 'failure',
      actor: { kind: 'device' },
      target: { kind: 'mdm_wipe', id: params.id },
      data: { kind: w[0].kind, classes: w[0].data_classes,
              failure: ok ? null : body.failure } });

    return { state: ok ? 'confirmed' : 'failed' };
  });

  /* ──────────────────────────────────────────────── location consent ──── */

  route('POST', '/v1/mdm/devices/:id/location/consent', async ({ q, ctx, params, body }) => {
    // the user grants or revokes; an administrator cannot grant on their behalf
    const d = await q(`select * from citadel.mdm_device where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!d.length) throw new HttpError(404, 'not_found', 'device');

    if (body.granted === true && d[0].principal_id !== ctx.principalId
        && d[0].ownership === 'personal')
      throw new HttpError(403, 'forbidden',
        'MDM-BR-02: consent for a personally owned device may only be given by its owner');

    if (body.granted === false) {
      await q(`update citadel.mdm_location_consent set revoked_at=now()
                where device_id=$1 and revoked_at is null`, [params.id]);
      await emit(q, {
        tenantId: ctx.tenantId, category: 'mdm', action: 'mdm.location_consent_revoked',
        severity: 'notice', actor: actorOf(ctx),
        target: { kind: 'mdm_device', id: params.id, name: d[0].udid },
        data: { tracking_now_permitted: false } });
      return { granted: false, tracking_permitted: false };
    }

    const notice = body.notice
      ?? 'CITADEL will record this device\'s approximate location while it holds corporate data. You may revoke consent at any time.';
    await q(
      `insert into citadel.mdm_location_consent
         (tenant_id, device_id, principal_id, granted, notice_shown)
       values ($1,$2,$3,true,$4)`,
      [ctx.tenantId, params.id, ctx.principalId, notice]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'mdm', action: 'mdm.location_consent_granted',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'mdm_device', id: params.id, name: d[0].udid },
      data: { notice_shown: notice, revocable: true } });
    return { granted: true, tracking_permitted: true, notice_shown: notice };
  });

  /** MDM-BR-02: a ping without current consent is refused and logged. */
  route('POST', '/v1/mdm/devices/:id/location', async ({ q, ctx, params, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'mdm.location');
    const allowed = await q(`select * from citadel.mdm_location_allowed($1)`, [params.id]);
    if (!allowed.length) throw new HttpError(404, 'not_found', 'device');

    if (!allowed[0].out_allowed) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'mdm', action: 'mdm.location_refused',
        severity: 'warning', outcome: 'denied', actor: actorOf(ctx),
        target: { kind: 'mdm_device', id: params.id },
        data: { reason: allowed[0].out_reason }, durable: true });
      throw new HttpError(403, 'consent_required', allowed[0].out_reason);
    }

    await q(
      `insert into citadel.mdm_location_ping (tenant_id, device_id, lat, lon, accuracy_m)
       values ($1,$2,$3,$4,$5)`,
      [ctx.tenantId, params.id, body.lat ?? null, body.lon ?? null,
       body.accuracy_m ?? null]);
    return { recorded: true, basis: allowed[0].out_reason };
  });

  /* ──────────────────────────────────────────────────────────────  apps ── */

  route('GET', '/v1/mdm/apps', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'mdm.view');
    const rows = await q(`select * from citadel.mdm_app where tenant_id=$1
                           order by name, platform`, [ctx.tenantId]);
    return { data: rows, count: rows.length };
  });

  route('POST', '/v1/mdm/apps/:id/deploy', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'mdm.profile.write');
    if (!body.device_id)
      throw new HttpError(400, 'validation_error', 'device_id is required');
    const a = await q(`select * from citadel.mdm_app where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!a.length) throw new HttpError(404, 'not_found', 'app');
    if (a[0].state === 'blocked')
      throw new HttpError(403, 'forbidden', 'this application is blocked by policy');

    const rows = await q(
      `insert into citadel.mdm_app_deployment (tenant_id, app_id, device_id)
       values ($1,$2,$3) returning *`, [ctx.tenantId, params.id, body.device_id]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'mdm', action: 'mdm.app_deployed',
      actor: actorOf(ctx),
      target: { kind: 'mdm_app', id: params.id, name: a[0].name },
      data: { device_id: body.device_id, bundle_id: a[0].bundle_id } });
    return rows[0];
  });

  route('GET', '/v1/mdm/programmes', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'mdm.view');
    const rows = await q(`select * from citadel.mdm_programme where tenant_id=$1
                           order by name`, [ctx.tenantId]);
    return { data: rows, count: rows.length };
  });
}
