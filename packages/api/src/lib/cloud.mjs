/**
 * Cloud provider driver interface.
 *
 * ── What is real ──────────────────────────────────────────────────────────
 * Everything above this file: the assessment engine, benchmark citation,
 * drift detection, suppression lifecycle, the remediation allow-list and the
 * audit trail. Those run against real PostgreSQL and are tested.
 *
 * ── What is not ───────────────────────────────────────────────────────────
 * There is no AWS, Azure or GCP account reachable from this environment, so
 * the connectors are an interface with a `simulated` driver behind it. The
 * simulated driver returns resource documents in exactly the shape the real
 * one would, which is what makes the rules testable — but it has never spoken
 * to a cloud API, and the SDK-specific failure modes (throttling shapes,
 * pagination edge cases, regional endpoint quirks) are therefore unproven.
 *
 * This mirrors the ClickHouse telemetry driver from Phase 2, and carries the
 * same caveat: the interface is exercised, the integration is not.
 */

/** CSP-BR-04: every driver must produce a session under an hour. */
const MAX_SESSION_SECONDS = 3600;

export class CloudDriverError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

/**
 * Simulated provider. Reads resource documents that were previously ingested,
 * so the assessment path is genuinely end to end even without a cloud account.
 */
const simulated = {
  name: 'simulated',

  async assumeRole(account) {
    if (!account.role_ref)
      throw new CloudDriverError('CREDENTIAL_EXPIRED', 'no role reference configured');
    // CSP-AC-04: never longer than the cap, whatever the account asks for
    const seconds = Math.min(account.session_seconds ?? 3600, MAX_SESSION_SECONDS);
    return {
      assumed_at: new Date(),
      expires_at: new Date(Date.now() + seconds * 1000),
      seconds,
      role: account.role_ref,
      simulated: true
    };
  },

  /**
   * In a real driver this enumerates the provider's APIs. Here it reports what
   * has been ingested, so `coverage` is honest about the difference between
   * "assessed and clean" and "never looked at".
   */
  async discover(q, account) {
    const rows = await q(
      `select service, resource_kind, count(*)::int n
         from citadel.cloud_resource
        where account_id=$1 and deleted_at is null
        group by service, resource_kind`, [account.id]);
    return { services: [...new Set(rows.map(r => r.service))], resources: rows };
  },

  /**
   * Apply a remediation. The simulated driver mutates the stored resource
   * document, which is what the real provider would cause to happen on the
   * next collection — so the follow-up assessment genuinely re-evaluates and
   * genuinely resolves the finding, rather than us marking it resolved by fiat.
   */
  async remediate(q, { account, finding, rule }) {
    const action = rule.remediation_action;
    if (!action) throw new CloudDriverError('REMEDIATION_DENIED',
      'this rule has no automated remediation defined');

    const res = await q(
      `select * from citadel.cloud_resource where id=$1`, [finding.resource_id]);
    if (!res.length) throw new CloudDriverError('REMEDIATION_DENIED',
      'the resource no longer exists');

    const doc = structuredClone(res[0].document ?? {});
    switch (action.action) {
      case 'put_public_access_block':
        doc.public_access_block = { block_public_acls: true, block_public_policy: true };
        if (doc.acl) doc.acl.public = false;
        break;
      case 'put_bucket_encryption':
        doc.encryption = { enabled: true, algorithm: action.algorithm ?? 'AES256' };
        break;
      case 'set_https_only':
        doc.supports_https_traffic_only = true;
        break;
      case 'set_container_acl':
        doc.public_access = 'none';
        break;
      case 'remove_iam_binding':
        if (doc.iam) delete doc.iam[action.member];
        break;
      case 'create_trail':
        doc.multi_region = true; doc.enabled = true;
        break;
      default:
        throw new CloudDriverError('REMEDIATION_DENIED',
          `unknown remediation action ${action.action}`);
    }

    await q(
      `select * from citadel.cloud_ingest_resource($1,$2,$3,$4,$5,$6,$7::jsonb)`,
      [account.id, res[0].resource_kind, res[0].resource_ref, res[0].service,
       res[0].region, res[0].name, JSON.stringify(doc)]);

    return { applied: action.action, simulated: true };
  }
};

/**
 * A driver that refuses everything, for accounts configured read-only.
 * CSP-BR-01: the read-only default is enforced by there being no write path,
 * not by a conditional someone can invert.
 */
const readOnly = {
  name: 'read_only',
  assumeRole: simulated.assumeRole,
  discover: simulated.discover,
  async remediate() {
    throw new CloudDriverError('REMEDIATION_DENIED',
      'this account is connected read-only; remediation requires opt-in write access');
  }
};

export const DRIVERS = { simulated, read_only: readOnly };

export function driverFor(account) {
  if (account.access !== 'remediate') return readOnly;
  const name = process.env.CLOUD_DRIVER ?? 'simulated';
  const d = DRIVERS[name];
  if (!d) throw new CloudDriverError('REMEDIATION_DENIED',
    `unknown cloud driver ${name}`);
  return d;
}

/**
 * Parse an IaC document into resource-shaped records the same rules evaluate.
 * CSP-AC-05 wants the offending line, so the parser keeps an index.
 */
export function parseIac(format, doc) {
  const out = [];
  if (format === 'terraform-json') {
    const resources = doc?.planned_values?.root_module?.resources
      ?? doc?.resources ?? [];
    resources.forEach((r, i) => {
      out.push({
        address: r.address ?? `${r.type}.${r.name}`,
        kind: mapTerraformKind(r.type),
        index: i,
        document: normaliseTerraform(r.type, r.values ?? {})
      });
    });
  } else if (format === 'k8s') {
    const items = Array.isArray(doc) ? doc : (doc.items ?? [doc]);
    items.forEach((r, i) => {
      const containers = r?.spec?.containers ?? r?.spec?.template?.spec?.containers ?? [];
      containers.forEach((c, j) => {
        out.push({
          address: `${r.kind ?? 'Pod'}/${r.metadata?.name ?? '?'}:${c.name ?? j}`,
          kind: 'pod_spec',
          index: i,
          document: {
            allow_privilege_escalation:
              c.securityContext?.allowPrivilegeEscalation !== false,
            privileged: c.securityContext?.privileged === true,
            image: c.image
          }
        });
      });
    });
  } else if (format === 'cloudformation') {
    const res = doc?.Resources ?? {};
    Object.entries(res).forEach(([name, r], i) => {
      out.push({
        address: name,
        kind: mapCfnKind(r.Type),
        index: i,
        document: normaliseCfn(r.Type, r.Properties ?? {})
      });
    });
  }
  return out.filter(r => r.kind);
}

function mapTerraformKind(t) {
  return ({
    aws_s3_bucket: 's3_bucket',
    aws_s3_bucket_public_access_block: 's3_bucket',
    aws_security_group: 'security_group',
    aws_ebs_volume: 'ebs_volume',
    aws_cloudtrail: 'cloudtrail',
    azurerm_storage_account: 'storage_account',
    google_storage_bucket: 'gcs_bucket'
  })[t] ?? null;
}

function mapCfnKind(t) {
  return ({
    'AWS::S3::Bucket': 's3_bucket',
    'AWS::EC2::SecurityGroup': 'security_group',
    'AWS::EC2::Volume': 'ebs_volume'
  })[t] ?? null;
}

function normaliseTerraform(type, v) {
  if (type === 'aws_s3_bucket' || type === 'aws_s3_bucket_public_access_block') {
    return {
      public_access_block: {
        block_public_acls: v.block_public_acls ?? false,
        block_public_policy: v.block_public_policy ?? false
      },
      acl: { public: v.acl === 'public-read' || v.acl === 'public-read-write' },
      encryption: {
        enabled: Boolean(v.server_side_encryption_configuration
                         || v.sse_algorithm || v.kms_key_id)
      }
    };
  }
  if (type === 'aws_security_group') {
    const ing = v.ingress ?? [];
    const open = (port) => ing.some(r =>
      (r.cidr_blocks ?? []).includes('0.0.0.0/0') &&
      Number(r.from_port) <= port && Number(r.to_port) >= port);
    return { ingress: { ssh_from_anywhere: open(22), rdp_from_anywhere: open(3389) } };
  }
  if (type === 'aws_ebs_volume') return { encrypted: v.encrypted === true };
  if (type === 'aws_cloudtrail')
    return { enabled: v.enable_logging !== false,
             multi_region: v.is_multi_region_trail === true };
  if (type === 'azurerm_storage_account')
    return { supports_https_traffic_only: v.enable_https_traffic_only !== false };
  if (type === 'google_storage_bucket')
    return { iam: {} };
  return v;
}

function normaliseCfn(type, p) {
  if (type === 'AWS::S3::Bucket') {
    const pab = p.PublicAccessBlockConfiguration ?? {};
    return {
      public_access_block: {
        block_public_acls: pab.BlockPublicAcls === true,
        block_public_policy: pab.BlockPublicPolicy === true
      },
      acl: { public: p.AccessControl === 'PublicRead' },
      encryption: { enabled: Boolean(p.BucketEncryption) }
    };
  }
  if (type === 'AWS::EC2::SecurityGroup') {
    const ing = p.SecurityGroupIngress ?? [];
    const open = (port) => ing.some(r =>
      r.CidrIp === '0.0.0.0/0' && Number(r.FromPort) <= port && Number(r.ToPort) >= port);
    return { ingress: { ssh_from_anywhere: open(22), rdp_from_anywhere: open(3389) } };
  }
  if (type === 'AWS::EC2::Volume') return { encrypted: p.Encrypted === true };
  return p;
}
