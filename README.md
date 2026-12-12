# secretd

An open-source secrets manager written in Rust. One server speaks several
cloud-secret wire protocols at once, so existing tooling (the Vault CLI, the AWS
SDK, etc.) can talk to it unmodified while your secrets stay on infrastructure
you control.

> **Status: alpha.** The crypto and auth core are implemented and tested, but
> some authorization features are still in progress. Read
> [SECURITY.md](SECURITY.md) before deploying anything that matters.

## Features

- **Envelope encryption** — AES-256-GCM with a fresh per-secret data key (DEK)
  wrapped by a master key (KEK). The KEK is supplied via env/KMS and never
  stored with the data.
- **Multi-protocol compatibility shims** — one backend, many front doors:
  - HashiCorp Vault **KV v2** (`/v1/`) — namespaces, versioning, soft-delete
  - AWS **Secrets Manager** (`/`)
  - GCP **Secret Manager** (`/gcp/`)
  - Azure **Key Vault** (`/azure/`)
  - Bitwarden **Secrets Manager** (`/bitwarden/`)
  - Cloudflare **Secrets Store** (`/client/`)
- **Pluggable storage** — PostgreSQL for production, SQLite for zero-Docker
  local use.
- **Auth** — `sk_live_` API keys and HS256 JWT sessions, Argon2-hashed; optional
  email+password with **TOTP 2FA** (backup codes), **WebAuthn passkeys**, and
  **Sign in with [Kith](https://github.com/CarterCole/kith)** (OpenID Connect);
  role-based access for admin actions and **[per-path token policies](#access-policies)**
  on every secrets API. The web UI uses an httpOnly, `SameSite=Strict` session cookie.
- **Web UI** — a small React dashboard for browsing and editing secrets.

## Quick start (no Docker)

```bash
./demo.sh
```

This builds the UI, compiles the server, generates fresh random secrets, starts
it against a local SQLite database, and prints the dev token and UI URL. The
demo database is wiped on exit.

## Running it yourself

The server is configured entirely through environment variables and **fails
closed** — it will refuse to start without a strong signing secret.

```bash
# Required
export SECRETD_JWT_SECRET="$(openssl rand -base64 48)"   # >= 32 chars
export SECRETD_KEK="$(openssl rand -base64 32)"           # 32-byte master key
export SECRETD_KEK_ID="$(uuidgen)"                        # names the key; keep it with the key
export DATABASE_URL="postgres://secretd:secretd@localhost/secretd"

# Optional
export SECRETD_LISTEN="0.0.0.0:8200"     # default
# export SECRETD_DEV_ROOT_TOKEN=...      # dev only — leave UNSET in production
# export SECRETD_CORS_ORIGINS=https://admin.example.com   # other sites allowed to call the
#                                          API from a browser; none by default

cargo run --release --features embed-ui
```

See [`config.example.toml`](config.example.toml) for the full list. Run behind
TLS (a reverse proxy is fine).

Generate the KEK and its id once and keep them: secrets can only be read with the
same pair.

### With Docker Compose

[`docker-compose.yml`](docker-compose.yml) runs secretd (with the web UI) and
PostgreSQL. It has no default credentials, so put them in an env file outside the repo:

```bash
mkdir -p ~/.config/secretd && (umask 077; cat > ~/.config/secretd/secretd.env <<EOF
POSTGRES_PASSWORD=$(openssl rand -hex 32)
SECRETD_KEK_ID=$(uuidgen)
SECRETD_KEK=$(openssl rand -base64 32)
SECRETD_JWT_SECRET=$(openssl rand -hex 48)
EOF
)
```

```bash
docker compose --env-file ~/.config/secretd/secretd.env up -d --build
```

Back up that file: without the KEK the database cannot be decrypted. secretd listens on
`127.0.0.1:8200`; put TLS in front of it for remote access (for example
`tailscale serve --bg --https=8200 http://127.0.0.1:8200`).

The first account registered becomes the owner and registration then closes, so
create it before exposing the server. Log in with it, then create a long-lived API key
to use as your Vault token or web UI token:

```bash
curl -X POST http://127.0.0.1:8200/api/v1/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"<password>"}'
curl -X POST http://127.0.0.1:8200/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"provider":"email","email":"you@example.com","password":"<password>"}'
curl -X POST http://127.0.0.1:8200/api/v1/keys -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <token from login>' -d '{"name":"owner","role":"owner"}'
```

### Sign in with Kith

secretd can be an OpenID Connect client of a [Kith](https://github.com/CarterCole/kith)
hub (or any OIDC provider), so people sign in with their Kith passkey instead of a
password. It uses the authorization-code flow with PKCE (S256), a `state` bound to the
browser, a `nonce`, and RS256/EdDSA ID tokens checked against the hub's JWKS.

Register secretd with the hub as a client (`clients.json` for `kith hub serve`):

```json
{ "client_id": "secretd", "name": "secretd", "consent": "implied",
  "redirect_uris": ["https://secretd.example.com/api/v1/auth/oidc/kith/callback"] }
```

Then point secretd at the hub (needs the native API, i.e. PostgreSQL):

```bash
export SECRETD_KITH_ISSUER="https://id.example.com"
export SECRETD_KITH_CLIENT_ID="secretd"
export SECRETD_RP_ORIGIN="https://secretd.example.com"   # redirect URI = <origin>/api/v1/auth/oidc/kith/callback
# export SECRETD_KITH_REDIRECT_URI=...         # or give the full URL
# export SECRETD_KITH_CLIENT_SECRET=...        # only if the client is confidential
# export SECRETD_KITH_ACR_VALUES=urn:kith:acr:aal2   # demand a strong login (enforced, see below)
# export SECRETD_KITH_AUTO_PROVISION=true      # create users on first login (default: off)
# export SECRETD_KITH_ROLE_MAP=god=owner       # let the hub's roles decide (see below)
```

The login page then shows **Sign in with Kith**. Who gets in:

- A user already linked to that Kith identity (`sub`) signs in. The link is kept in
  `external_identities`, so a later email change at the hub cannot hand the account to
  someone else.
- The first time, a **verified** email (`email_verified: true`) that matches an active
  user links the identity to them. An unverified email never matches.
- With no matching user, the login is refused, unless `SECRETD_KITH_AUTO_PROVISION` is
  on. Then a user with no roles is created, again only from a verified email, who can
  reach only their own personal scope until given a role or a folder grant.
- Deactivated users cannot sign in this way, and deactivating a user ends the sessions
  and tokens they already hold.

With `SECRETD_KITH_ACR_VALUES` set, secretd asks the hub for that assurance level and
then checks the `acr` in the ID token: a login below it (or with no `acr`) is refused.
A higher level is accepted, so `urn:kith:acr:aal2` also admits AAL3. Without it, any
login the hub accepts gets in, including AAL1 ones (a software key, or an upstream
provider with no second factor). The request alone is not a guarantee, since it passes
through the browser, so set it here and consider `"min_aal": 2` on the hub's client too.

#### Limit access to your organization

Without a role map, anyone with a matching or auto-provisioned account can sign in,
and an administrator assigns roles here. To let your hub's roles decide instead, set
`SECRETD_KITH_ROLE_MAP` rather than auto-provisioning:

```bash
export SECRETD_KITH_ROLE_MAP="god=owner"                # <hub role>=<owner|admin|developer|reader>
export SECRETD_KITH_ACR_VALUES="urn:kith:acr:aal2"
```

secretd then asks for the `groups` scope and reads the ID token's `roles` claim, which a
hub run with `--policy-org` fills from that org's policy. A login needs at least one
mapped role, or membership of a group that has a folder grant (see
[Folders and personal scope](#access-policies)). Members are created on first login (no email needed: without a verified one
the account gets a placeholder address), get only the mapped roles, and sign in again
when their session ends: one hour, or the length the provider sets with its
`session_ttl` claim (whole seconds, 60 to 604800). Tokens they created with
`auth/token/create` end with that session.
The mapped roles are enforced as described under [Access policies](#access-policies).

The hub has already checked the passkey, so secretd does not ask for TOTP after it. Issuers
and endpoints must be `https` (plain `http` only on loopback, for local testing).

### Example: use it as Vault

```bash
export VAULT_ADDR=http://localhost:8200
export VAULT_TOKEN=<your token>
vault kv put secret/myapp/db password=s3cr3t
vault kv get secret/myapp/db
```

### Example: use it as AWS Secrets Manager

```bash
AWS_ENDPOINT_URL=http://localhost:8200 \
  aws secretsmanager get-secret-value --secret-id myapp/db
```

## Access policies

Every secrets API, the Vault one and each cloud-compatible one, checks the caller's
policies. An API key's policy is its role; a session or token carries the user's roles
or the policies it was created with.

| Policy | Grants |
|--------|--------|
| `owner`, `admin` (and the dev root token) | everything |
| `developer` | `read`, `list`, `create`, `update`, `delete` (not `destroy`) |
| `reader` (`default`) | `read`, `list` |
| `"<caps> <path>"`, e.g. `"read,list secret/app/*"` | those capabilities on that path (a trailing `*` matches a prefix) |
| none, `deny` | nothing |

**Folders and personal scope.** A *folder grant* gives a user, or a Kith group, some
capabilities on a path such as `secret/finance/*`. Owners and admins manage grants with
`PUT /api/v1/folders` (body: `principal_kind` `user` or `group`, `principal`, `path`,
`capabilities`), list them with `GET /api/v1/folders`, and remove one with
`DELETE /api/v1/folders/{id}`. A grant is read at sign-in. Any change ends the sessions of
the people it applies to at once, so they sign in again and get what they now hold. A
change to a Kith group reaches the people who last signed in with that group; removing
someone from a group at the hub is seen at their next sign-in. Every person also has a personal
scope, `secret/personal/<their user id>/…`, which only they can reach, owners and admins
included. A folder cannot be named `personal` under a mount. The cloud-compatible list
calls cannot be filtered by folder, so a folder-scoped person cannot use them.

An API key with **no role** can reach no secrets. A person signed in with no role reaches
only their personal scope. A user created on first
OpenID Connect login starts this way, unless a
[role map](#limit-access-to-your-organization) is set: then each session gets the mapped
roles and roles assigned here are ignored. Give an API key a `role` when you create it;
give a user one with `PUT /api/v1/users/{id}/roles/{role}` (and take it back with
`DELETE` on the same path), then have them sign in again. Only an owner can grant or
remove `owner`, create or revoke an owner API key, or deactivate an owner.

A created token never outlives what made it. Its lifetime is the `ttl` asked for (one
hour by default), at most 32 days, and never past the end of the session or the expiry
of the API key that created it. It also stops working as soon as that user is
deactivated or that API key is revoked.

On the Vault API, permanently deleting a secret and all its versions
(`vault kv metadata delete`) needs `destroy`; an ordinary delete is recoverable and needs
`delete`. Creating and deleting namespaces needs `owner` or `admin`; listing and reading
them needs `reader`, `developer` or higher (path rules do not grant it).

`auth/token/create` never widens access. A token that is not `owner` or `admin` can ask
for policies it holds, or for narrower rules: each capability in a requested rule must be
granted by the parent on every path that rule can match. So `developer` can create a token
for `read secret/app/db`, and one holding `read,list secret/app/*` can create one for
`read secret/app/prod/*`. If any requested policy goes further, the request fails with 403
and no token is created. A request naming no policies yields `default` if the parent can
already read everything, and fails with 403 otherwise. The built-ins `reader` and
`default` need a parent that holds a read-everything built-in (they also open namespace
listing), and `developer` needs `developer`, `owner` or `admin`.

`ttl` is a number of seconds or a duration such as `"90s"`, `"15m"`, `"2h"`, `"1d"` or
`"1h30m"`; it defaults to one hour. An unreadable `ttl`, an unknown field, or an option
that is not implemented (including `num_uses`: tokens cannot be use-limited) fails with
400 rather than being ignored.

The cloud-compatible APIs need the same capabilities as the Vault API, on the Vault path
of the secret they name. Any write, including a create, needs `update`.

| API | Secret path | `read` | `update` | `delete` | `list` |
|-----|-------------|--------|----------|----------|--------|
| AWS | `secret/<name>` | GetSecretValue, BatchGetSecretValue, DescribeSecret, ListSecretVersionIds | CreateSecret, PutSecretValue, UpdateSecret, RestoreSecret, RotateSecret, TagResource, UntagResource | DeleteSecret | ListSecrets, on `secret/` |
| GCP | `secret/<id>` | get, access | create, addVersion | delete | list, on `secret/` |
| Azure | `secret/<name>` | get, versions, get deleted | set, recover | delete | list, on `secret/` |
| Cloudflare | `secret/cf/<store>/<name>` (a store is `secret/cf/<store>`) | get store or secret | create store, write secrets | delete store or secret | secrets of a store, on the store; stores, on `secret/cf`; quota, on `secret/` |
| Bitwarden | `secret/` for every call | get a collection or policy | create or update a collection | delete a collection | collections, policies, events |

Also: purging an Azure deleted secret needs `destroy`; the Bitwarden member list needs
`owner` or `admin`; AWS GetRandomPassword needs only a valid credential. The AWS, GCP and
Azure list calls return every secret, so a rule scoped to a subfolder does not allow
them. The shims serve the root namespace only and refuse tokens from other namespaces.

## Audit log

Every API writes to the `audit_logs` table: who (user, API key or token), what, on which
secret or account, and when. Secret values are never recorded.

| Recorded | Actions |
|----------|---------|
| Secrets (Vault and cloud-compatible APIs) | `secret.read`, `secret.write`, `secret.delete`, `secret.undelete`, `secret.restore`, `secret.destroy`, `secret.purge`, `secret.list`, `secret.describe` |
| Refused secret access | `secret.denied`: a caller whose policy does not allow the operation, or a credential that could not be verified (recorded as actor type `anonymous`). The entry names the path and the capability asked for. |
| Failed secret operations | `secret.failed`: the request got through and the operation errored, such as a missing secret or a bad request. The entry names the path, and the status. |
| Tokens and namespaces | `token.create`, `namespace.create`, `namespace.delete` |
| Sign-ins | `auth.login` (password, passkey, OpenID Connect), `auth.login_failed` (wrong second factor), `auth.identity_linked`, `user.register` |
| Administration | `apikey.create`, `apikey.revoke`, `role.assign`, `role.remove`, `user.deactivate`, `totp.enable`, `totp.disable`, `passkey.register` |

Refusals and failures are recorded by default. Two switches turn them off, each read at
startup (`true`/`false`, unset means on):

```bash
export SECRETD_AUDIT_DENIALS=true    # secret.denied
export SECRETD_AUDIT_FAILURES=true   # secret.failed
```

Client IP addresses are not recorded. A failed AWS call names its operation, but not the
secret, because AWS puts the secret's name in the request body.

Owners and admins read their organization's log in the web UI or with
`GET /api/v1/audit` (PostgreSQL only), newest first:

| Parameter | Meaning |
|-----------|---------|
| `q` | Text to find in the actor, action or resource (case-insensitive) |
| `from`, `to` | RFC 3339 times; `from` is inclusive, `to` exclusive |
| `limit` | Page size: 100 by default, at most 500 |
| `before` | The previous page's `next_before`, for older entries |

## Architecture

```
          ┌────────── wire-compat shims ──────────┐
 Vault ─▶ /v1    AWS ─▶ /    GCP ─▶ /gcp    Azure ─▶ /azure   …
          └───────────────────┬───────────────────┘
                              ▼
                    SecretStore (core)
                 envelope encryption (KEK/DEK)
                              ▼
               SecretBackend  →  PostgreSQL | SQLite
```

- `src/core/` — crypto engine and the storage-agnostic secret store
- `src/db/` — the `SecretBackend` trait and its Postgres/SQLite implementations
- `src/api/` — the per-protocol HTTP shims and the native `/api/v1` management API
- `src/auth/` — API keys, JWT sessions, password hashing, RBAC
- `web/` — the React dashboard

## Development

```bash
cargo test          # unit + wire-compat integration tests
# also test against PostgreSQL (a database the tests may write to):
SECRETD_TEST_DATABASE_URL=postgres://user:pass@localhost/db cargo test
cargo run           # start the server (set env vars first)
cd web && npm run dev
```

## Security

Please report vulnerabilities privately — see [SECURITY.md](SECURITY.md), which
also documents the secure-configuration requirements and current known
limitations.

## License

[MIT](LICENSE) © Carter Cole
