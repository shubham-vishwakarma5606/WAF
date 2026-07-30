/**
 * Telemetry driver.
 *
 * Telemetry has opposite characteristics to audit: enormous volume, short
 * retention, downsampled, small loss tolerable. Audit is small, immutable and
 * kept for years. Mixing them means either paying audit-grade durability for
 * telemetry volume, or accepting telemetry-grade loss for audit — both wrong.
 *
 * Two drivers behind one interface:
 *   postgres    partitioned tables. The reference implementation and test target.
 *   clickhouse  columnar, for production volume.
 *
 * Selected by TELEMETRY_DRIVER. Postgres is the default so a deployment works
 * before anyone stands up ClickHouse.
 */

const DRIVERS = {};

/* ───────────────────────────────────────────────── PostgreSQL driver ────── */

DRIVERS.postgres = {
  name: 'postgres',

  async ingest(q, { tenantId, hostId, events }) {
    const rows = await q(
      `select * from citadel.telemetry_ingest($1,$2,$3::jsonb)`,
      [tenantId, hostId, JSON.stringify(events)]);
    return {
      accepted: rows[0].accepted,
      gap: rows[0].gap_from
        ? { from: Number(rows[0].gap_from), to: Number(rows[0].gap_to) }
        : null
    };
  },

  async search(q, { tenantId, days, filters = {}, expression, limit }) {
    if (expression) {
      return q(
        `select host_id, ts, kind::text, process_name, process_pid, parent_name,
                parent_pid, user_name, file_path, file_hash, remote_ip,
                remote_port, command_line
           from citadel.telemetry_event
          where tenant_id=$1 and ts > now() - ($2 || ' days')::interval
            and citadel.edr_eval($3::jsonb, to_jsonb(telemetry_event))
          order by ts desc limit $4`,
        [tenantId, String(days), JSON.stringify(expression), limit]);
    }
    return q(
      `select host_id, ts, kind::text, process_name, process_pid, parent_name,
              parent_pid, user_name, file_path, file_hash, remote_ip,
              remote_port, command_line
         from citadel.telemetry_event
        where tenant_id=$1 and ts > now() - ($2 || ' days')::interval
          and ($3::text is null or kind = $3::citadel.telemetry_kind)
          and ($4::text is null or process_name ilike '%'||$4||'%')
          and ($5::text is null or file_hash = $5)
          and ($6::text is null or host(remote_ip) = $6)
        order by ts desc limit $7`,
      [tenantId, String(days), filters.kind ?? null, filters.process ?? null,
       filters.hash ?? null, filters.remote_ip ?? null, limit]);
  },

  async processTree(q, { tenantId, hostId, pid, at }) {
    return q(`select * from citadel.edr_process_tree($1,$2,$3,coalesce($4::timestamptz, now()))`,
      [tenantId, hostId, pid, at ?? null]);
  },

  async rollup(q, { tenantId, grain, from, to }) {
    const rows = await q(`select citadel.telemetry_rollup_build($1,$2::citadel.rollup_grain,$3,$4) n`,
      [tenantId, grain, from, to]);
    return rows[0].n;
  },

  async provision(q, daysAhead = 3) {
    const rows = await q(`select citadel.telemetry_provision($1) n`, [daysAhead]);
    return rows[0].n;
  },

  async expire(q, retainDays = 7) {
    const rows = await q(`select * from citadel.telemetry_expire($1)`, [retainDays]);
    return rows.map(r => r.dropped);
  },

  async coverage(q, tenantId) {
    const rows = await q(`select * from citadel.edr_coverage($1)`, [tenantId]);
    return rows[0];
  }
};

/* ───────────────────────────────────────────────── ClickHouse driver ────── */
/**
 * Production driver. Same interface; the query language differs.
 * Requires CLICKHOUSE_URL and @clickhouse/client.
 *
 * The schema this expects:
 *
 *   CREATE TABLE telemetry_event (
 *     tenant_id UUID, host_id UUID, ts DateTime64(3,'UTC'),
 *     kind LowCardinality(String), seq UInt64,
 *     process_name LowCardinality(String), process_pid UInt32,
 *     parent_name LowCardinality(String), parent_pid UInt32,
 *     user_name LowCardinality(String), file_path String, file_hash String,
 *     remote_ip IPv6, remote_port UInt16, direction LowCardinality(String),
 *     command_line String, payload String
 *   ) ENGINE = MergeTree
 *   PARTITION BY (tenant_id, toYYYYMMDD(ts))
 *   ORDER BY (tenant_id, host_id, ts, seq)
 *   TTL ts + INTERVAL 7 DAY;
 */
DRIVERS.clickhouse = {
  name: 'clickhouse',
  _client: null,

  async _conn() {
    if (this._client) return this._client;
    const { createClient } = await import('@clickhouse/client');
    this._client = createClient({
      url: process.env.CLICKHOUSE_URL,
      username: process.env.CLICKHOUSE_USER ?? 'default',
      password: process.env.CLICKHOUSE_PASSWORD ?? '',
      database: process.env.CLICKHOUSE_DB ?? 'citadel'
    });
    return this._client;
  },

  /**
   * Sequence-gap detection stays in PostgreSQL even on this driver: it is a
   * small, strongly-consistent counter and ClickHouse is the wrong tool for
   * read-modify-write. The events themselves go to ClickHouse.
   */
  async ingest(q, { tenantId, hostId, events }) {
    const ch = await this._conn();
    await ch.insert({
      table: 'telemetry_event',
      values: events.map(e => ({
        tenant_id: tenantId, host_id: hostId,
        ts: e.ts ?? new Date().toISOString(),
        kind: e.kind, seq: e.seq,
        process_name: e.process_name ?? '', process_pid: e.process_pid ?? 0,
        parent_name: e.parent_name ?? '', parent_pid: e.parent_pid ?? 0,
        user_name: e.user_name ?? '', file_path: e.file_path ?? '',
        file_hash: e.file_hash ?? '', remote_ip: e.remote_ip ?? '::',
        remote_port: e.remote_port ?? 0, direction: e.direction ?? '',
        command_line: e.command_line ?? '',
        payload: JSON.stringify(e.payload ?? {})
      })),
      format: 'JSONEachRow'
    });

    const rows = await q(
      `insert into citadel.telemetry_ingest_state (tenant_id, host_id, last_seq, last_ts, events_total)
       values ($1,$2,$3,now(),$4)
       on conflict (tenant_id, host_id) do update
         set gaps_detected = citadel.telemetry_ingest_state.gaps_detected
               + case when $5 > citadel.telemetry_ingest_state.last_seq + 1 then 1 else 0 end,
             last_gap_at = case when $5 > citadel.telemetry_ingest_state.last_seq + 1
                                then now() else citadel.telemetry_ingest_state.last_gap_at end,
             last_seq = greatest(citadel.telemetry_ingest_state.last_seq, $3),
             last_ts = now(),
             events_total = citadel.telemetry_ingest_state.events_total + $4
       returning last_seq, gaps_detected`,
      [tenantId, hostId,
       Math.max(...events.map(e => e.seq)), events.length,
       Math.min(...events.map(e => e.seq))]);

    return { accepted: events.length, gap: null, state: rows[0] };
  },

  async search(_q, { tenantId, days, filters = {}, limit }) {
    const ch = await this._conn();
    const where = [`tenant_id = {tenant:UUID}`, `ts > now() - INTERVAL {days:UInt16} DAY`];
    const params = { tenant: tenantId, days, lim: limit };
    if (filters.kind)      { where.push(`kind = {kind:String}`); params.kind = filters.kind; }
    if (filters.process)   { where.push(`positionCaseInsensitive(process_name, {proc:String}) > 0`); params.proc = filters.process; }
    if (filters.hash)      { where.push(`file_hash = {hash:String}`); params.hash = filters.hash; }
    if (filters.remote_ip) { where.push(`remote_ip = {rip:IPv6}`); params.rip = filters.remote_ip; }

    const rs = await ch.query({
      query: `select host_id, ts, kind, process_name, process_pid, parent_name,
                     parent_pid, user_name, file_path, file_hash,
                     IPv6NumToString(remote_ip) as remote_ip, remote_port, command_line
                from telemetry_event where ${where.join(' and ')}
               order by ts desc limit {lim:UInt32}`,
      query_params: params, format: 'JSONEachRow'
    });
    return rs.json();
  },

  async processTree(_q, { tenantId, hostId, pid, at }) {
    const ch = await this._conn();
    // ClickHouse has no recursive CTE; walk iteratively, bounded like the SQL version
    const tree = []; let current = pid; let depth = 0;
    while (current && depth < 12) {
      const rs = await ch.query({
        query: `select process_pid as pid, process_name as name, parent_pid,
                       command_line, user_name, ts
                  from telemetry_event
                 where tenant_id = {t:UUID} and host_id = {h:UUID}
                   and process_pid = {p:UInt32} and kind = 'process'
                   and ts <= {at:DateTime64(3)}
                 order by ts desc limit 1`,
        query_params: { t: tenantId, h: hostId, p: current,
                        at: at ?? new Date().toISOString() },
        format: 'JSONEachRow'
      });
      const [row] = await rs.json();
      if (!row) break;
      tree.push({ depth, ...row });
      current = row.parent_pid; depth++;
    }
    return tree.reverse().map((r, i) => ({ ...r, depth: tree.length - 1 - i }));
  },

  async rollup(_q, { tenantId, grain, from, to }) {
    const ch = await this._conn();
    const unit = grain === 'minute' ? 'toStartOfMinute'
               : grain === 'hour'   ? 'toStartOfHour' : 'toStartOfDay';
    await ch.command({
      query: `insert into telemetry_rollup
              select tenant_id, host_id, ${unit}(ts) as bucket, {g:String} as grain, kind,
                     count() as event_count, uniq(process_name), uniq(file_hash),
                     uniq(remote_ip), 0, 0
                from telemetry_event
               where tenant_id = {t:UUID} and ts >= {f:DateTime64(3)} and ts < {to:DateTime64(3)}
               group by tenant_id, host_id, bucket, kind`,
      query_params: { t: tenantId, g: grain, f: from, to }
    });
    return 1;
  },

  async provision() { return 0; },   // ClickHouse partitions are implicit

  async expire(_q, retainDays = 7) {
    const ch = await this._conn();
    await ch.command({
      query: `alter table telemetry_event
              delete where ts < now() - INTERVAL {d:UInt16} DAY`,
      query_params: { d: retainDays }
    });
    return [`ttl:${retainDays}d`];
  },

  async coverage(q, tenantId) {
    // host inventory and gap counters live in PostgreSQL either way
    const rows = await q(`select * from citadel.edr_coverage($1)`, [tenantId]);
    return rows[0];
  }
};

/* ───────────────────────────────────────────────────────── selection ────── */

let active = null;

export function telemetry() {
  if (!active) {
    const want = process.env.TELEMETRY_DRIVER ?? 'postgres';
    active = DRIVERS[want];
    if (!active) throw new Error(`unknown TELEMETRY_DRIVER: ${want}`);
    if (want === 'clickhouse' && !process.env.CLICKHOUSE_URL)
      throw new Error('TELEMETRY_DRIVER=clickhouse requires CLICKHOUSE_URL');
  }
  return active;
}

export function driverName() { return telemetry().name; }

/** Test hook. */
export function _setDriver(name) { active = DRIVERS[name] ?? null; }

export { DRIVERS };
