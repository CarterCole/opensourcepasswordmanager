# Security Policy

`secretd` is early-stage software. It handles secrets, so please read this
before deploying it anywhere that matters.

## Project status

**Alpha — not yet recommended for production.** The cryptographic core
(AES-256-GCM envelope encryption with per-secret data keys wrapped by a master
KEK) and the authentication primitives (Argon2 password/key hashing, HS256 JWT
sessions) are implemented and tested, but several authorization features are
still in progress (see "Known limitations").

## Reporting a vulnerability

Please report security issues privately via GitHub Security Advisories
("Report a vulnerability" on the repository's Security tab) rather than opening
a public issue. We aim to acknowledge reports within a few days.

## Secure configuration (required)

The server **fails closed** and will refuse to start without a strong secret:

| Variable | Requirement |
|----------|-------------|
| `SECRETD_JWT_SECRET` | **Required.** ≥ 32 chars, not the example value. Generate with `openssl rand -base64 48`. Anyone who knows this can forge sessions. |
| `SECRETD_KEK` / `SECRETD_KEK_ID` | **Required.** 32-byte base64 master key. Generate with `openssl rand -base64 32` (key) and `uuidgen` (id). Loss of the KEK means loss of all secrets. |
| `SECRETD_LEGACY_CIPHERTEXT` | **Recommended after upgrading:** `reject`. Values written by earlier releases are not bound to their record; the default `accept` reads them and re-encrypts them bound at startup. Set `reject` once every instance is upgraded and has started once, so the old format cannot be used to move a value. Startup logs how many legacy values are left. |
| `SECRETD_DEV_ROOT_TOKEN` | **Optional, dev only.** A master bypass token. Leave **unset** in production — there is no default. |

Run the server behind TLS (a reverse proxy is fine); it does not terminate TLS
itself.

## Known limitations (tracked, not yet fixed)

These are documented so operators can make informed decisions:

- **WebAuthn ceremonies need browser verification.** Passkey registration and
  login are implemented but, being an interactive FIDO2 ceremony, cannot be
  exercised by the server-side test suite — validate them end-to-end in a
  browser before relying on passkeys in production. Passkey ceremony state is
  held in-memory, so it is single-instance for now.
- **Sign-in throttling is per account, not per source address.** The built-in
  throttle (shared by all replicas through Postgres) limits guesses against one
  login identifier; it does not stop one client spraying many accounts. Put a WAF
  or reverse proxy with per-IP limits in front for that.
- **API keys made before scopes were enforced keep their old `scopes` as labels.**
  Those strings never limited the key and still do not; the role alone governs it
  (`"scoped": false` in the key list). Revoke and recreate such a key to scope it.
- **OpenID Connect links accounts by verified email.** The first time someone signs in
  through the provider, a verified email that matches an existing user (an owner
  included) signs them in as that user, without that account's password or TOTP.
  Whoever controls that mailbox at the provider controls the account, so only connect
  a provider you trust for that. Each link is recorded as `auth.identity_linked`.
- **The audit log is an ordinary table.** It is not tamper-evident, the database
  role the server uses can rewrite it, and refused requests and client IP addresses
  are not recorded. Reading it (`GET /api/v1/audit`, admin only) is not recorded
  either.
- **Values stored before binding (below) can be laundered once.** The upgrade
  re-encrypts each legacy row bound to the row it is in, so a value that had
  already been moved under another name before the upgrade stays there. Until
  `SECRETD_LEGACY_CIPHERTEXT=reject` is set, a row marked as legacy is still read
  without the binding check, so an old backup's ciphertext can be put back.
- **The Compose file runs the server as the PostgreSQL superuser** (`POSTGRES_USER`).
  Create a separate, unprivileged role for production.
- **One open dependency advisory in the build:** RUSTSEC-2026-0459 (the SQLite C
  library bundled by `libsqlite3-sys`). The fix needs sqlx 0.9, which needs Rust 1.94.
  It affects SQLite mode only.
- **Role changes wait for the next sign-in.** Roles are read at sign-in and carried
  in the JWT, so a role added or removed in the database takes effect when the
  session expires (7 days; one hour when an OpenID Connect role map is used).
  Deactivating a user or revoking an API key does take effect at once. A single
  session cannot be revoked by itself, and removing someone at the OpenID Connect
  provider is only noticed at their next sign-in: deactivate the user here to cut
  them off sooner. A token created with the dev root token cannot be revoked.
- **Wallet keys are as safe as the KEK and the server.** A delegate never gets a key,
  but secretd holds it, sealed under the KEK, and opens it in memory to sign. Anyone
  with the KEK and the database, or control of the running server, can sign with every
  wallet. An owner can export a key (recorded as `wallet.export`). Keep amounts in
  delegated wallets to what you would accept losing to a compromised server.
- **A seed phrase is every account it derives, now and later.** secretd holds seed
  mnemonics sealed under the KEK, like keys; an owner can export one (recorded as
  `wallet_seed.export`), and with it every account on every path and chain. An owner
  can also export a BIP-32 account's extended public key (`wallet_seed.xpub`) for a
  watch-only wallet. Exporting one derived account's key (`wallet.export`) does not
  reveal the others on its own, but **an xpub plus any one non-hardened child key
  from the same account gives the account's private key**: never hand both to the
  same party. Agents never receive either.
- **Other chains sign only plain transfers.** Bitcoin (P2WPKH inputs of the wallet's
  own key), SOL, XLM and XRP payments are built by secretd from the delegate's fields,
  so a grant's recipients and caps cover everything signed: no SPL tokens, Stellar
  assets, XRPL issued currencies or other programs. Bitcoin fees are input amounts
  less outputs, and BIP-143 signatures commit to each input's amount, so a misstated
  amount gives an invalid transaction rather than a larger fee. A Solana "message" must
  be text that cannot parse as a transaction; XRP Ledger message signing is not offered.
- **Lightning payments go through someone else's wallet.** A `lightning` wallet is a
  Nostr Wallet Connect connection: secretd checks each invoice (payee, network,
  amount, expiry, BOLT 11 signature) against the grant before asking the wallet to
  pay, but the wallet service and its relay see the payment, and NWC gives no way to
  cap routing fees. Fees count toward a grant's 24-hour cap once paid, not per
  payment, so set a budget on the connection in the Lightning wallet as well. A
  payment with no answer in time (`SECRETD_NWC_TIMEOUT_SECS`) is counted as paid; one
  the wallet refused is not. Anyone holding the exported URI can spend up to that
  connection's budget.
- **Wallet grants decode ERC-20 calls only.** Transfers and approvals on tokens listed
  in a grant's `tokens` are capped per token, and recognized ERC-20 calls on other
  contracts are refused. Other contract calls (`allow_contract_calls`, off by default)
  are not decoded: a router, a multicall or an NFT contract can move assets the wei
  caps do not see, including tokens through an allowance the grant approved. Restrict
  `to` to contracts you trust. An approved allowance is counted once, when it is
  signed; what the spender later pulls is not tracked. A token that does not follow
  ERC-20 (fee-on-transfer, rebasing, hooks such as ERC-777) may move a different
  amount than the call names.
- **A Kith agent token is a bearer token for up to its lifetime** (15 minutes at a Kith
  hub). Revoking a grant takes effect at once; revoking the agent's device at the hub
  stops new tokens, not one already issued. secretd does not follow the hub's
  revocation feed.
- **A Vaultwarden sync source holds that account's master password.** It is sealed
  with the KEK, bound to its row, and never returned, but secretd must open it to
  decrypt the vault on each sync, so anyone with the KEK and the database can read the
  whole Vaultwarden vault. Prefer a dedicated account, shared through an organization
  collection, over your main one. Owners and admins can point a source at any URL the
  server can reach; the sign-in follows no redirects.
- **AWS SigV4 signatures are not verified.** The access key id must itself be an API
  key (or the dev token) and works as a bearer credential; use TLS.

## Recently hardened

- **The sign-in throttle and TOTP replay record are shared by every replica.** Both
  were kept in each server's memory, so behind a load balancer every replica gave an
  attacker a fresh budget of password and 2FA guesses, and a TOTP code used on one
  replica could be used again on another. They now live in Postgres
  (`auth_throttle`, `users.totp_last_step`), each attempt is one atomic statement
  using the database's clock, and expired throttle rows are purged every minute.
- **API key scopes are enforced.** `scopes` used to be stored and ignored, so a key
  meant for one path held its whole role. Keys created now can be limited to path
  rules, one namespace, or particular wallets, and scopes can only narrow the role
  (checked when the key is made and again on every use; stored scopes that do not
  parse leave the key with nothing). A scoped key can never manage keys, users or
  seed phrases. Existing keys are unchanged (migration `0010_api_key_scopes`).
- **Email and passkey sign-in ignore the case of the address.** `Ada@Example.com`
  and `ada@example.com` reach the same account, and the login throttle counts every
  spelling against one budget, so changing case does not buy more password guesses.
  A new account cannot differ from an existing one only in case (a unique index on
  `lower(email)`, migration 0011). A database that already holds such a pair keeps
  working: an exact match still signs in to its own account, any other spelling is
  refused rather than guessed, and the server logs a warning at every start (with
  the query that lists them) until an administrator renames or deactivates the
  extras; the next start then makes the index unique.
- **Ciphertext is bound to its secret.** Someone who could write to the database
  could copy one secret's encrypted value, its nonce and its data key into another
  secret's row (or move a secret's row to another path), and the server would serve
  it as that secret; the same held for TOTP seeds between users. Each value is now
  encrypted with its record as AES-GCM associated data (environment, path, name,
  secret id and version number, and the data key's own id for the wrapped key), and
  a TOTP seed with its user's id, so a moved value fails to decrypt. Existing data is
  re-encrypted at startup, in batches that each commit atomically: an interrupted
  start leaves every row readable, and the next one carries on. Once every instance
  runs this release and has started once, set `SECRETD_LEGACY_CIPHERTEXT=reject` so
  the old unbound format is refused outright (see "Secure configuration").
- **An `admin` can no longer mint an `owner` token.** `auth/token/create` let any
  root-equivalent token (`admin`, `root`, `sudo`) create a child holding `owner`, and
  the admin API accepted it as an owner: an admin could then grant itself the owner
  role, deactivate owners or revoke owner keys. Only an `owner` may now delegate
  `owner`.
- **A TOTP code works once.** A code that has signed a user in (or confirmed or
  disabled 2FA) is refused if presented again, as is any older code (RFC 6238
  §5.2). The newest step used is stored with the user, so this holds across
  replicas too (see below).
- **A list-only token can no longer read metadata.** The policy gate took any query
  containing `list=true` (such as `?xlist=true`) for a listing, which the handler
  then served as a metadata read.
- **OpenID Connect matches stored addresses regardless of case.** An account saved
  as `Ada@Example.com` was not found, so with auto-provisioning on a second account
  was made for the same person. Two accounts whose addresses differ only in case are
  now refused (`ambiguous_account`) rather than one being picked.
- **Internal error text no longer reaches clients.** 5xx responses on every API say
  only "internal error"; the detail (database messages included) goes to the log.
- Also: a damaged nonce or key row is an error instead of crashing the request; the
  dev root token is compared in constant time; a failure to sign a Bitwarden access
  token returns 500 instead of a made-up token; and a Vault write to a path with no
  name (`/secret/data//`) is refused instead of creating a secret no listing shows.

- **Only an owner can revoke an owner API key.** Up to 0.2.6 an `admin` could.
- **Other sites can no longer drive the API from a browser.** Every response used to
  carry permissive CORS headers. Now none are sent unless `SECRETD_CORS_ORIGINS`
  lists exact origins, and never with credentials. If you call the API from a web
  page on another origin, list that origin.
- **Security headers on every response:** a Content-Security-Policy, no framing, no
  MIME sniffing, no referrer, `no-store` caching for everything but the UI's static
  assets, and HSTS behind HTTPS. The UI no longer loads fonts from a third party.
- **A token confined to a namespace is refused by the admin API** (`/api/v1`), where
  an `admin` or `owner` one could previously create a root API key.
- **Only an owner can grant or remove `owner`**, create an owner API key, or
  deactivate an owner; an `admin` could do all three. Roles can now be removed
  (`DELETE /api/v1/users/{id}/roles/{role}`), and an API key with a misspelt role is
  rejected instead of being created with no role.
- **The audit log covers reads and administration.** It recorded only Vault writes
  and namespace changes; see "Audit log" in the README for what it records now.
- **First-user registration cannot be raced** into two owners, and it can no longer
  be reached from another site's page (see CORS above).
- **Login gives nothing away:** an unknown account, an account without a password
  and a wrong password get the same answer after the same hashing work, and
  provider or database errors are no longer echoed.
- **The all-zero example KEK is refused at startup.** Compose files up to 0.2.2
  shipped it. If your data was written under it, set
  `SECRETD_ALLOW_INSECURE_KEK=true` to start, then move the secrets to a real key.
- **Batch calls are bounded:** AWS `BatchGetSecretValue` takes at most 20 ids and a
  Cloudflare batch write at most 100 secrets.
- Also: a backup code can no longer be spent twice by simultaneous logins; a token
  containing non-ASCII characters no longer crashes the request; an https OpenID
  Connect issuer may not name plain-http endpoints; the container runs as an
  unprivileged user; and vulnerable dependencies were updated (rustls, rustls-webpki,
  webpki-roots, tokio, sqlx 0.8).
- **`acr_values` is enforced on OpenID Connect sign-in.** `SECRETD_KITH_ACR_VALUES`
  used to be sent to the provider but never checked, so a user who removed it from
  the sign-in URL could get in with a weaker login (and skip the linked account's
  TOTP). The ID token's `acr` must now meet it.
- **Created tokens cannot outlive their parent.** `auth/token/create` accepted any
  `ttl`, so a 12-hour session could mint a token valid for years. A created token
  now lasts at most 32 days and never past the end of the session, or the expiry of
  the API key, that made it. If you minted longer-lived tokens, mint them again
  from an API key and renew them within 32 days.
- **Deactivation and key revocation reach existing tokens.** A deactivated user's
  sessions, and tokens created by them or by a revoked or expired API key
  (including Bitwarden access tokens), are refused at once instead of at expiry.
  This costs one database lookup per request made with a session or created token.
- **TOTP guessing is throttled.** The login throttle was cleared as soon as the
  password matched, leaving the 6-digit code open to unlimited guessing by anyone
  holding the password; it is now cleared only when the whole login succeeds.
  Confirming and disabling TOTP are throttled per user too.
- **Token policies are enforced on every secrets API.** Earlier releases (up to
  0.2.4) let the AWS, GCP, Azure, Bitwarden and Cloudflare APIs read, write and
  delete any secret with any valid API key or token of the organization, whatever
  its role or policies. Each operation now needs the same capability on the same
  `secret/<path>` as the Vault API (see "Access policies" in the README), tokens
  confined to a child namespace are refused, and the Bitwarden member list is
  admin only.
- **No roles means no access.** A session or API key without a role used to get
  the `default` policy, which reads every secret. It is now refused by the Vault
  API and the shims. If you rely on a key created without a role, create a new one
  with `"role": "reader"` (or higher).
- **`auth/token/create` no longer widens access.** A path-scoped or `deny` token
  could request a child holding `default`.
- **Asking for a narrow token no longer yields a broad one.** Up to 0.2.5, a
  `developer` or `reader` token that requested a path rule such as
  `read secret/app/db` received `default` (read and list on everything) with a
  success status. Rules within the parent's access are now granted as written, and
  anything else fails with 403. Tokens created this way keep `default` until they
  expire; revoke the API key or deactivate the user that made them to cut them off.
- **`auth/token/create` no longer ignores what it cannot do.** `num_uses` was dropped,
  giving an unlimited-use token, and a `ttl` such as `15m` silently became one hour.
  Duration strings are now read, and anything else unsupported fails with 400.
- A Cloudflare store listing no longer includes secrets of other stores whose
  names start with the same characters.
- **Namespace administration needs owner or admin.** Any token, however narrow,
  could create and delete namespaces. Listing and reading them now needs read
  access to everything (`reader`, `developer` or higher).
- **Permanent deletion needs `destroy`.** `DELETE /v1/{mount}/metadata/{path}`
  removes every version but needed only `delete`, so `developer` could destroy.
- **`HEAD` is checked like `GET`.** It skipped the policy check, so any token
  could learn which secrets exist.
- **WebAuthn / passkey authentication** (via `webauthn-rs`): registration for
  signed-in users and passwordless passkey login. Opt-in — enabled only when
  `SECRETD_RP_ID` and `SECRETD_RP_ORIGIN` are configured; disabled (501)
  otherwise. Credentials are stored per user; ceremony challenges expire.
- **Per-path token policies** are now enforced on the KV API. A token carries
  policies (built-ins `root`/`owner`/`admin`, `developer`, `reader`/`default`,
  or inline `"read,list,update secret/app/*"` rules), and every KV read/write/
  delete/destroy/list is checked against them. `token/create` restricts what a
  child token may hold, preventing privilege escalation.
- **TOTP 2FA** (RFC 6238) with single-use backup codes; login enforces the
  second factor for enrolled accounts. The TOTP seed is stored encrypted.
- **Web session uses an httpOnly, `SameSite=Strict` cookie** set by the server
  at login, instead of `localStorage`. The token is no longer readable by JS, so
  an XSS cannot exfiltrate it, and `SameSite=Strict` defends against CSRF. Set
  `X-Forwarded-Proto: https` (any TLS proxy does) to get the `Secure` attribute.
- Cloud-compat shims (AWS/GCP/Azure/Bitwarden/Cloudflare) now reject credentials
  that do not belong to the shim's organization, closing a cross-tenant access
  path.
- Online password guessing is throttled on `/api/v1/auth/login` and
  `/api/v1/auth/register` (fixed-window attempt counter with lockout).
- The SQLite backend no longer serves soft-deleted secret versions, matching the
  PostgreSQL backend.

## Supported versions

Pre-1.0: only the latest `main` receives fixes.
