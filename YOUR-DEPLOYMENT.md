# Your deployment — project `yxxwfidsnikxqqbrrrvc`

Everything below was verified against your live Supabase project.

---

## Before anything else: rotate that password

You pasted a working database password into a chat. Treat it as public.

**Supabase → Settings → Database → Reset database password.**

Pick something **alphanumeric** while you are there. The one you sent contains
`$` and two `@`, all of which must be percent-encoded in every connection
string — a permanent source of authentication failures for a password that is
completely correct. A generated 24-character alphanumeric avoids the problem
entirely:

```bash
openssl rand -base64 24 | tr -d '/+=' | head -c 24
```

The password is deliberately not written down anywhere in this project, and it
should not be. Credentials belong in Supabase's and Render's environment
variable stores. If you ever do need to encode one by hand:

```bash
node -e "console.log(encodeURIComponent(process.argv[1]))" 'your-password'
```

---

## Two things I found that would have broken your deployment

### 1. Your direct connection cannot be reached from Render

```
db.yxxwfidsnikxqqbrrrvc.supabase.co
  IPv4 A    : none
  IPv6 AAAA : 2406:da1a:b00:1302:cc24:c15f:474e:b0e8
```

Supabase direct connections are **IPv6-only** unless you pay for the IPv4
add-on. **Render is IPv4-only.** So is Railway, GitHub Actions, and most
corporate networks. The connection string you sent me cannot be used by the
thing you want to deploy to.

Confirmed from this machine — DNS resolves, the TCP connect fails:

```
IPv6 TCP connect: FAILED — OSError [Errno 101] Network is unreachable
```

**Use the session pooler instead.** Same port 5432, works over IPv4, fine for
migrations.

### 2. Your project is on `aws-1`, not `aws-0`

I probed both clusters with a deliberately wrong password:

| host | result |
|---|---|
| `aws-0-ap-south-1` | `tenant/user postgres.yxxwfidsnikxqqbrrrvc not found` |
| **`aws-1-ap-south-1`** | **`password authentication failed`** ← reached you |

A password rejection means the host found your project. Most guides say
`aws-0`; yours is `aws-1`. That mistake produces "Tenant or user not found",
which sounds like a username problem and sends you looking in the wrong place.

`go-live` now detects all of this up front and names the fix.

### 3. Your project signs tokens with ES256, not RS256

Your live JWKS:

```json
{"keys":[{"alg":"ES256","crv":"P-256","kid":"0922ec04-7ad5-4eef-8dc3-7413956a7a1d",...}]}
```

The verifier claimed to support ES256 but had only ever been tested with
RS256. ECDSA has a trap RSA does not: JWS requires the signature as raw R||S
(64 bytes, IEEE P1363), while Node's `crypto.sign` defaults to DER (71 bytes).
Get it wrong and every valid token is rejected.

Tested against a P-256 key: verification works, and a DER-encoded signature is
correctly rejected. Five ES256 tests added.

---

## What I need from Render: nothing

Render needs things from *you*, not the other way round. There is no Render API
key, no token, no integration to configure. `render.yaml` is a blueprint the
dashboard reads from your repository; every credential in it is marked
`sync: false`, so Render prompts you for it and never stores it in git.

Two prerequisites you have to do first, though:

**1. This project is not in Git yet.** Render Blueprints deploy from a
repository.

```bash
cd citadel
git init && git add -A && git commit -m "CITADEL"
gh repo create citadel --private --source=. --push
```

A `.gitignore` is now in place — without it that first commit would have
included `node_modules` and any `.env` you later create.

**2. Region.** Render has no Indian region on the free tier. Singapore is the
closest (~60 ms to your Mumbai Supabase project). Unavoidable on free tiers,
fine for a console, noticeable on requests that make many round trips.

### A defect this found

Testing the blueprint the way Render actually runs it — `npm ci --omit=dev`,
then `node packages/api/src/server.mjs`, pointed at your project with a
deliberately wrong password — the server started and:

```
GET /health → 200  {"status":"ok","engine":"postgres"}
```

**`/health` never touched the database.** Render would have marked the service
healthy and routed live traffic to an API where every single request 500s. A
health check that cannot fail is a green light wired to nothing.

It now runs a real query and distinguishes the failure modes:

| state | response |
|---|---|
| working database | `200 {"status":"ok","db":"reachable","latency_ms":14}` |
| wrong password | `503 {"reason":"authentication failed"}` |
| migrations not applied | `503 {"reason":"schema missing — migrations not applied"}` |
| host unreachable | `503 {"reason":"host unreachable"}` |

All four verified. `/healthz` was added separately for liveness — "is the
process up" is a different question from "can it serve", and conflating them is
how a dead database looks healthy.

The second query it runs is `select 1 from permission limit 1` — deliberately
unqualified, so it also proves `search_path` is set on that pooled connection.
That was the defect that took the whole API down on real Postgres.

---

## Your exact values

Replace `<NEW-PASSWORD>` with the rotated one. If it contains symbols,
percent-encode them.

### Migrations — run from your machine

```bash
export DATABASE_URL='postgresql://postgres.yxxwfidsnikxqqbrrrvc:<NEW-PASSWORD>@aws-1-ap-south-1.pooler.supabase.com:5432/postgres'
export CITADEL_TENANT_SLUG='acme'
export CITADEL_TENANT_NAME='Acme Corporation'
export CITADEL_ADMIN_EMAIL='you@yourcompany.com'
export CITADEL_ADMIN_NAME='Your Name'

npm run go-live -- --check     # plan only
npm run go-live                # 26 migrations + your tenant + your admin
npm run add-admin -- colleague@yourcompany.com "Their Name"
```

Note `postgres.yxxwfidsnikxqqbrrrvc` as the username — pooler connections need
the project ref, not plain `postgres`.

**Copy the tenant UUID it prints.** Netlify needs it.

### Render — API

```
DATABASE_URL           postgresql://postgres.yxxwfidsnikxqqbrrrvc:<NEW-PASSWORD>@aws-1-ap-south-1.pooler.supabase.com:6543/postgres
SUPABASE_JWKS_URL      https://yxxwfidsnikxqqbrrrvc.supabase.co/auth/v1/.well-known/jwks.json
SUPABASE_JWT_ISSUER    https://yxxwfidsnikxqqbrrrvc.supabase.co/auth/v1
SUPABASE_JWT_AUDIENCE  authenticated
CITADEL_CORS_ORIGINS   https://<your-site>.netlify.app
CITADEL_SERVICE_TOKEN  (Render generates — copy it, agents need it)
NODE_ENV               production
```

Note **6543** here, not 5432: the API wants transaction pooling. Migrations
want 5432. That is the one asymmetry worth remembering.

Do **not** set `SUPABASE_JWT_SECRET` — your project uses JWKS. Setting both
makes JWKS win anyway, but leaving the secret unset is one less thing to leak.

### Netlify — console

```
CITADEL_API_URL    https://<your-api>.onrender.com
CITADEL_TENANT_ID  (the UUID go-live printed)
```

Then set `CITADEL_CORS_ORIGINS` on Render to your real Netlify URL.

### CSP — after your Netlify URL is fixed

Add to `netlify.toml` under `[[headers]] for = "/*"`:

```toml
Content-Security-Policy = "default-src 'self'; connect-src 'self' https://<your-api>.onrender.com; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
```

`'unsafe-inline'` is required because the portal is a single file with inline
script and style. Removing that need is a refactor, not a config change.

---

## Guards now in `go-live`

Each was tested against your real project:

| | |
|---|---|
| Port 6543 for migrations | refused — transaction mode cannot hold DDL locks |
| IPv6-only host, no IPv6 route | refused, prints your pooler string with your ref filled in |
| `postgres` instead of `postgres.<ref>` | refused with the correct form |
| Unencoded `@` or `$` in the password | refused, prints the encoded string |
| Wrong region (`aws-0` vs `aws-1`) | explains that they are different clusters |
| Wrong password on the right host | says so plainly, so you stop hunting for a network problem |

---

## Then verify

```bash
curl https://<your-api>.onrender.com/health

# dev auth MUST be dead in production
curl -H 'authorization: Bearer dev:you@yourcompany.com' \
     https://<your-api>.onrender.com/v1/fleet
# → 401. If this returns 200, stop.

# the full request path against your real pooled connection
DATABASE_URL='postgresql://postgres.yxxwfidsnikxqqbrrrvc:<NEW-PASSWORD>@aws-1-ap-south-1.pooler.supabase.com:6543/postgres' \
  npm run test:postgres
```

---

## A note on the Agent Skills suggestion

`npx skills add supabase/agent-skills` installs instructions for AI coding
tools. It is unrelated to deploying this, and it is not something to run
against a repository holding a security console without reading what it writes
first. Skip it.
