# Deploying CITADEL to Supabase

## 1. Create the project

Supabase dashboard → New project. Choose a region near your users
(`ap-south-1` Mumbai for India).

## 2. Apply migrations

```bash
# Direct connection (port 5432) — Settings → Database → Connection string → URI
export DATABASE_URL='postgresql://postgres.<ref>:<pw>@aws-0-ap-south-1.pooler.supabase.com:5432/postgres'

npm run db:check     # list what will run
npm run db:deploy    # apply, tracked in citadel_migrations
```

Expected output:

```
 ✓ 20260729000100_core.sql
 ✓ 20260729000200_modules.sql
 ✓ 20260729000300_functions.sql
 ✓ 20260729000400_rls.sql
 ✓ 20260729000500_seed.sql
tenants: 5 · hosts: windows=3 linux=1 macos=1
```

> **Do not skip the `*_seed.sql` files.** That advice used to be here and it
> was wrong: measured, migrations-without-seeds gives you **2 permissions and
> zero roles** — an install where nothing can be granted and the console is a
> set of locked doors. Every seed file mixes essential reference data with the
> demo tenant.
>
> Use `npm run go-live` instead. It splits each seed at its `-- DEMO TENANT`
> marker, applies the reference half (129 permissions, 18 WAF rules, the
> setting catalogue, threat feeds), skips the fake companies, and creates your
> real tenant and first administrator. See `GO-LIVE-SUPABASE.md`.

## 3. Expose the schema (optional)

Settings → API → Exposed schemas → add `citadel`, if you want PostgREST
alongside the Node API.

## 4. Run the API

```bash
# POOLED connection (port 6543) for the app
export DATABASE_URL='postgresql://postgres.<ref>:<pw>@...pooler.supabase.com:6543/postgres'
export CITADEL_SERVICE_TOKEN="$(openssl rand -hex 32)"
npm run api
```

Deploy anywhere that runs Node 20: Fly.io, Railway, Render, ECS, a VM.
The API is stateless — scale horizontally behind a load balancer.

## 5. Roll out agents

**Linux (systemd)**

```bash
sudo install -m755 citadel-agent /usr/local/bin/
sudo mkdir -p /etc/citadel
sudo tee /etc/citadel/agent.env >/dev/null <<EOF
CITADEL_API=https://api.your-domain.com
CITADEL_TOKEN=<service-token>
CITADEL_TENANT=<tenant-uuid>
CITADEL_POOL=Finance-Pool
EOF
sudo systemctl enable --now citadel-agent
```

**Windows (elevated PowerShell)**

```powershell
New-Service -Name citadel-agent `
  -BinaryPathName "C:\Program Files\Citadel\agent.exe" `
  -DisplayName "Citadel Host Agent" -StartupType Automatic
Start-Service citadel-agent
```

**macOS**

```bash
sudo cp dev.citadel.agent.plist /Library/LaunchDaemons/
sudo launchctl load -w /Library/LaunchDaemons/dev.citadel.agent.plist
```

macOS additionally needs a PPPC/TCC profile pushed via MDM granting
**Full Disk Access** and **Screen Recording**. The agent never prompts
interactively — if the grants are missing it reports degraded capability
rather than hanging.

Set `CITADEL_DRY_RUN=1` on first rollout: agents will enrol, poll and report
the exact commands they *would* run without touching the host.

## 6. Production hardening checklist

- [ ] Replace `dev:<upn>` auth with Supabase JWT verification in `resolveContext()`
- [ ] Rotate `CITADEL_SERVICE_TOKEN`; issue one per host if you need revocation granularity
- [ ] Put agents on mTLS in addition to the bearer token
- [ ] Move vault refs from the stub to Supabase Vault / AWS KMS / HashiCorp
- [ ] Schedule `POST /v1/audit/anchor` every 5 minutes (pg_cron or an external scheduler)
- [ ] Sign anchors with KMS and ship them off-box
- [ ] Set `retention_policy` rows per stream; wire archive_target to S3 with Object Lock
- [ ] Point real threat feeds at `ip_reputation` (AbuseIPDB, Spamhaus, TOR exit list)
- [ ] Enable PITR on the Supabase project
- [ ] Review that every `admin_role` grant is intentional — start from Auditor and add

## 7. Verifying a deployment

```bash
curl https://api.your-domain.com/health
curl -H "Authorization: Bearer <jwt>" -H "X-Tenant-Id: <uuid>" \
     https://api.your-domain.com/v1/audit/verify
```

`audit/verify` should return `{"ok":true,"checked":N,"broken_at":null}`.
If `ok` is false, the chain has been tampered with — investigate before
trusting any other data in the system.
