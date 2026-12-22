![SECRETD](.github/banner.png)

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
- **[Crypto wallets for agents](#crypto-wallets-delegated-to-kith-agents)** — EVM,
  Bitcoin, Solana, Stellar and XRP Ledger wallets whose keys stay sealed in secretd,
  which signs for a Kith agent identity within the limits of a revocable grant. The
  agent never gets the key. One seed phrase derives accounts on every chain.
- **[Passwords from other managers](#passwords-from-google-apple-and-vaultwarden)** —
  ongoing sync from Vaultwarden (or Bitwarden) accounts, and re-runnable imports of
  Google Password Manager, Apple Passwords, Bitwarden and Credential Exchange exports.
- **Web UI** — a small React dashboard for browsing and editing secrets, managing API
  keys, and managing wallets, seed phrases and agent grants.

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
# export SECRETD_LEGACY_CIPHERTEXT=reject  # after upgrading every instance from a release
#                                          before record-bound encryption (see SECURITY.md)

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
# export SECRETD_KITH_ORG=acme                 # slug of the org new users join (default: the oldest)
```

The login page then shows **Sign in with Kith**. Who gets in:

- A user already linked to that Kith identity (`sub`) signs in. The link is kept in
  `external_identities`, so a later email change at the hub cannot hand the account to
  someone else.
- The first time, a **verified** email (`email_verified: true`) that matches an active
  user links the identity to them. An unverified email never matches.
- With no matching user, the login is refused, unless `SECRETD_KITH_AUTO_PROVISION` is
  on. Then a user with no roles is created, again only from a verified email, who can
  reach only their own personal scope until given a role or a folder grant. New users
  join the organization named by `SECRETD_KITH_ORG` (default: the oldest); existing users
  always sign in to the one they belong to.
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

## Crypto wallets delegated to Kith agents

secretd can hold wallets on EVM chains (Ethereum, Base, any EVM chain), Bitcoin,
Solana, Stellar and the XRP Ledger ([other chains](#other-chains-bitcoin-solana-stellar-xrp-ledger)),
and Lightning through Nostr Wallet Connect ([Lightning](#lightning-through-nostr-wallet-connect)),
and sign or pay with them for an
AI agent or other non-human identity from your [Kith](https://github.com/CarterCole/kith)
hub. The agent proves who it is with a Kith access token and asks secretd to sign; it
**never receives the private key**. What it may sign is set by a grant you can revoke
at any time.

Needs the native API (PostgreSQL). Turn it on by naming the audience the agents' tokens
are minted for:

```bash
export SECRETD_KITH_AGENT_AUDIENCE="api://secretd"
# the hub that signs them; defaults to SECRETD_KITH_ISSUER
# export SECRETD_KITH_AGENT_ISSUER="https://id.example.com"
```

secretd checks each token as a Kith resource server (Kith spec §3.5, and its
conformance vectors are part of the test suite): `typ: at+jwt`, EdDSA, a `kid` from the
hub's JWKS, `iss`, a single `aud`, times with 60 s of leeway, and a well-formed `inst`.

### Wallets (owner or admin)

Everything below can also be done on the web UI's **Wallets** page: create or import
wallets and seed phrases, derive accounts, grant and revoke agent access, see what was
signed, and (owners only, after typing the address back) export a key or phrase.

```bash
# Generate a key in secretd (or import one with "private_key": "0x…")
curl -X POST $SECRETD/api/v1/wallets -H "Authorization: Bearer $ADMIN" \
  -d '{"name": "trading"}'
# → {"id": "…", "chain": "evm", "address": "0x…"}   (never the key)
```

| Call | What |
|------|------|
| `POST /api/v1/wallets` | create (`name`, optional `private_key` to import) |
| `GET /api/v1/wallets`, `GET /api/v1/wallets/{id}` | list, read (addresses only) |
| `DELETE /api/v1/wallets/{id}` | archive: no more signing, every grant revoked; the key is kept |
| `POST /api/v1/wallets/{id}/export` | **owner only**: the private key, with `{"confirm_address": "0x…"}` |
| `POST /api/v1/wallets/{id}/grants` | delegate it (below) |
| `GET /api/v1/wallets/{id}/grants` | grants, live and revoked |
| `DELETE /api/v1/wallets/{id}/grants/{grant}` | revoke, effective at once |
| `GET /api/v1/wallets/{id}/signatures` | what was signed, by which agent and instance |

Keys are sealed under the KEK (AES-256-GCM) and are opened only to sign. Each sealed
key is bound, as associated data, to its organization, wallet id and address: copied
into another wallet's row, or with the row moved to another organization, it does not
open.

An address has at most one live wallet in an organization: importing a key that a
live wallet (or an account derived from a live seed) already holds is refused with
409. Archive the other first.

### Seed-phrase wallets (owner or admin)

A seed is a BIP-39 mnemonic (English, 12 to 24 words), generated in secretd or
imported, with an optional BIP-39 passphrase. Its accounts are derived with BIP-32,
by default on the BIP-44 Ethereum path `m/44'/60'/0'/0/{index}` that MetaMask and most
wallets use, so the same words restore the same addresses elsewhere. Each derived
account is an ordinary wallet named `{seed} #{index}`: grant it, sign with it and audit
it exactly as above. An agent sees only the account's address.

```bash
# Import (omit "mnemonic" to generate 24 words; "words": 12 for fewer)
curl -X POST $SECRETD/api/v1/wallet-seeds -H "Authorization: Bearer $ADMIN" \
  -d '{"name": "ops", "mnemonic": "word word …", "passphrase": "optional", "accounts": 3}'
# → {"id": "…", "words": 12, "has_passphrase": true, "first_address": "0x…",
#    "accounts": [{"id": "…", "address": "0x…", "derivation_path": "m/44'/60'/0'/0/0", …}, …]}
```

| Call | What |
|------|------|
| `POST /api/v1/wallet-seeds` | generate or import (`name`, `mnemonic`, `words`, `passphrase`, `accounts` 1–20 per chain, `chains`, default `["evm"]`) |
| `GET /api/v1/wallet-seeds`, `GET /api/v1/wallet-seeds/{id}` | list, read, with their accounts (never the words) |
| `POST /api/v1/wallet-seeds/{id}/accounts` | derive another account: optional `chain` (default `evm`), then the next index, `{"index": n}`, or any path `{"path": "m/44'/60'/1'/0/0"}`, optional `name` |
| `POST /api/v1/wallet-seeds/{id}/xpub` | **owner only**: an account's extended public key for a watch-only wallet, `{"chain": "bitcoin", "account": 0}` (BIP-32 chains: `evm`, `bitcoin`, `bitcoin-testnet`, `xrpl`) |
| `DELETE /api/v1/wallet-seeds/{id}` | archive the seed and every account from it, revoking their grants; the words are kept |
| `POST /api/v1/wallet-seeds/{id}/export` | **owner only**: the mnemonic (and passphrase), with `{"confirm_address": "<first_address>"}` |

The mnemonic is never returned when created, even when generated: an owner exports it
(recorded as `wallet_seed.export`) to back it up. The mnemonic and passphrase are
sealed under the KEK, each bound as associated data to its organization, seed id and
first address (account `m/44'/60'/0'/0/0`), so copied into another seed's row they do
not open; each derived account's key is bound to its own wallet row like any other.
The same seed with the same passphrase can be held only once per organization at a
time. A bad phrase is refused with the position of the unknown word or a checksum
error, never the words.

### Grants

A grant names one Kith identity and says exactly what it may sign:

```bash
curl -X POST $SECRETD/api/v1/wallets/$WALLET/grants -H "Authorization: Bearer $ADMIN" -d '{
  "delegate": { "subject": "did:kith:…", "device": "dev_…", "instance": "worker-*" },
  "limits": {
    "chain_ids": [8453],
    "to": ["0x…", "0x…"],
    "max_per_tx_wei": "50000000000000000",
    "max_per_day_wei": "200000000000000000",
    "tokens": [{
      "chain_id": 8453,
      "contract": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      "symbol": "USDC",
      "to": ["0x…"],
      "max_per_tx": "50000000",
      "max_per_day": "200000000",
      "spenders": ["0x…"]
    }],
    "allow_contract_calls": false,
    "allow_message_signing": false
  },
  "expires_at": "2027-01-31T00:00:00Z",
  "note": "research agent"
}'
```

`subject` is the identity's DID (the token's `sub`). `device` (the token's `dev`) and
`instance` (its `inst`: one label, or a prefix ending in `*`) are optional and narrow
the grant to one agent device or some of its instances. `to` is a list of recipients,
or `"*"` for any. `chain_ids`, `to` and `max_per_tx_wei` must be given; unknown fields
are refused.

- By default only an **agent** sign-in matches (the token's `amr` has `agent`: an agent
  device, `kith device add --kind agent`, or an instance it certified with
  `kith agent certify`). Set `"require_agent": false` to allow any sign-in of that
  identity.
- A token in which someone acts for the identity (an `act` claim, a Kith delegated
  login) never matches: the grant itself is the delegation.
- A transaction's cost is `value + gas_limit × max_fee_per_gas`, the most it can take
  from the wallet. It must fit `max_per_tx_wei`, and with what the grant signed in the
  last 24 hours, `max_per_day_wei`. Concurrent requests cannot overspend it.
- **ERC-20 tokens** are listed in `tokens`, one entry per contract and chain, with
  amounts in the token's base units (`50000000` is 50 USDC). A call to a listed
  contract is decoded and must be `transfer`, `transferFrom`, `approve`,
  `increaseAllowance` or `decreaseAllowance`; anything else on it is refused, and it
  must not send `value`. The recipient must be in the entry's `to`, and the amount must
  fit `max_per_tx` and, with what the grant moved or approved of that token in the last
  24 hours, `max_per_day`. Concurrent requests cannot overspend it. Approvals are
  refused unless the entry lists `spenders`; an approval counts in full against the
  caps, and an unlimited one never fits. Setting an allowance to zero or lowering one
  is always allowed and counts nothing. Gas still counts against the wei caps. The
  grant's own `to` and `allow_contract_calls` do not apply to a listed token.
- **Other contract calls** (`data`) are off unless `allow_contract_calls` is set, and
  then go only to the addresses in `to`. Their effects are not decoded, so the caps
  limit only their wei: list only contracts you trust. An ERC-20 transfer or approval
  on a contract not in `tokens` is refused even then.
- **Message signing** (EIP-191 `personal_sign`) is off unless allowed, because a signed
  message can authorize things off-chain. Typed data (EIP-712) is not offered.
- Contract creation is never allowed.

### What an agent calls

With `Authorization: Bearer <Kith access token for SECRETD_KITH_AGENT_AUDIENCE>`, for
example from `kith agent login --key child.key --grant "$GRANT" --hub …` (a token
minted for that audience):

| Call | What |
|------|------|
| `GET /api/v1/agent/wallets` | the wallets granted to it, with each grant's limits |
| `POST /api/v1/agent/wallets/{id}/transactions` | sign an EIP-1559 transaction |
| `POST /api/v1/agent/wallets/{id}/messages` | sign `{"message": "…"}` or `{"message_hex": "0x…"}` |

```text
POST /api/v1/agent/wallets/{id}/transactions
{ "chain_id": 8453, "nonce": 12, "to": "0x…", "value": "1000000000000000",
  "gas_limit": 21000, "max_fee_per_gas": "1000000000", "max_priority_fee_per_gas": "1000000",
  "data": "0x" }
→ { "raw_transaction": "0x02…", "hash": "0x…", "from": "0x…", "cost_wei": "…", "grant_id": "…" }
```

Amounts are decimal strings, `0x` hex strings or JSON integers. secretd signs but does
not broadcast: the agent sends `raw_transaction` with `eth_sendRawTransaction`, so it
picks the nonce and fees itself (within the grant). A wallet that is not granted to the
caller answers 404, whether or not it exists; a request outside the grant answers 403
with the reason.

### Other chains: Bitcoin, Solana, Stellar, XRP Ledger

Create or import a wallet with `"chain"`, or derive seed accounts on it. Keys import
and export in the form each chain's wallets use, and seed accounts are on the paths
those wallets use, so the same words show the same addresses in Sparrow, Phantom,
Freighter or Xaman. Signing is checked byte for byte against bitcoinjs-lib,
@solana/web3.js, @stellar/stellar-sdk and xrpl.js (`tests/chain_vectors.rs`).

| `chain` | Address | Key import / export | Seed path | Signs | Messages |
|---------|---------|---------------------|-----------|-------|----------|
| `bitcoin`, `bitcoin-testnet` | P2WPKH `bc1q…` / `tb1q…` | WIF (compressed) or hex | BIP-84 `m/84'/0'/0'/0/{i}` (`1'` on testnet) | BTC from the wallet's own UTXOs | BIP-137 |
| `solana` | Base58 | Base58 64-byte keypair (Phantom), `solana-keygen` JSON, or hex seed | `m/44'/501'/{i}'/0'` (SLIP-10) | SOL transfers, optional priority fee | text (`signMessage`) |
| `stellar` | `G…` | `S…` secret seed, or hex | SEP-5 `m/44'/148'/{i}'` (SLIP-10) | XLM payments and `create_account` | SEP-53 |
| `xrpl` | classic `r…` | `s…` family seed (secp256k1) or hex | `m/44'/144'/0'/0/{i}` | XRP payments | — |

```bash
curl -X POST $SECRETD/api/v1/wallets -H "Authorization: Bearer $ADMIN" \
  -d '{"name": "btc-ops", "chain": "bitcoin"}'          # or "private_key": "L…" to import
curl -X POST $SECRETD/api/v1/wallet-seeds -H "Authorization: Bearer $ADMIN" \
  -d '{"name": "ops", "accounts": 2, "chains": ["evm", "bitcoin", "solana", "stellar", "xrpl"]}'
```

A grant on one of these wallets takes these limits, with amounts in the chain's
smallest unit (sat, lamport, stroop, drop):

```text
{ "to": ["bc1q…", "3J98t1…"],          // or "*"
  "max_per_tx": "250000",              // what it sends to others plus the fee
  "max_per_day": "1000000",            // optional, over any 24 hours
  "networks": ["public"],              // Stellar only, and required there: public / testnet
  "allow_message_signing": false }     // not available on the XRP Ledger
```

Only plain transfers of the chain's coin are signed: no tokens, assets or programs.
What an agent sends to `POST /api/v1/agent/wallets/{id}/transactions`:

```text
bitcoin   { "inputs": [{"txid": "…", "vout": 0, "amount": 120000}],
            "outputs": [{"address": "bc1q…", "amount": 100000}, {"address": "<own>", "amount": 19000}],
            "locktime": 0, "replaceable": true }
          → { "raw_transaction": "02000000…", "txid": "…", "fee": "1000", "cost": "101000", … }
solana    { "to": "…", "lamports": 1000000, "recent_blockhash": "…",
            "compute_unit_price": 2500, "compute_unit_limit": 1000 }     (priority fee optional)
          → { "transaction": "<base64>", "signature": "…", "fee": "5003", … }
stellar   { "network": "public", "to": "G…", "amount": "123456789", "sequence": "<account seq + 1>",
            "fee": 100, "create_account": false, "memo": {"text": "…"} | {"id": "…"}, "valid_until": 1900000000 }
          → { "envelope_xdr": "…", "hash": "…", … }
xrpl      { "to": "r…", "amount": "25000000", "fee": "12", "sequence": 77,
            "last_ledger_sequence": 95000000, "destination_tag": 31337 }
          → { "tx_blob": "1200…", "hash": "…", … }
```

Bitcoin inputs must be the wallet's own P2WPKH outputs; outputs back to the wallet are
change and do not count against the grant, and the fee is inputs less outputs (each
signature commits to its input's amount, so a wrong amount only makes the transaction
invalid). secretd does not broadcast, look up UTXOs, sequences or blockhashes: the
agent does, and submits what comes back.

### Lightning through Nostr Wallet Connect

A `lightning` wallet is a [Nostr Wallet Connect](https://github.com/nostr-protocol/nips/blob/master/47.md)
(NIP-47) connection to a Lightning wallet you already run: Alby Hub, LNbits, Coinos,
Primal, or anything else that offers NWC. secretd seals the connection URI (its
`secret` is what authorizes payments), and an agent asks secretd to **pay an invoice**:
secretd decodes it, checks it against the grant, and sends the encrypted request
through the connection's relay (NIP-44 v2, or NIP-04 for wallets that only speak that).
The agent never sees the URI.

```bash
curl -X POST $SECRETD/api/v1/wallets -H "Authorization: Bearer $ADMIN" \
  -d '{"name": "agent-sats", "chain": "lightning",
       "nwc_uri": "nostr+walletconnect://<wallet pubkey>?relay=wss://…&secret=…"}'
# → {"chain": "lightning", "address": "<the connection's client pubkey>", …}
curl $SECRETD/api/v1/wallets/$ID/balance -H "Authorization: Bearer $ADMIN"   # asked live
```

Grants use the same limits as other chains, in **millisatoshis**; `to` lists payee
node public keys (or `"*"`), and `networks` the Bitcoin networks invoices may be for
(`bitcoin`, `testnet`, `signet`, `regtest`; `["bitcoin"]` when left out). An agent:

```text
POST /api/v1/agent/wallets/{id}/transactions  { "invoice": "lnbc…", "amount_msat": 21000 }
     (amount_msat only for an invoice that names no amount)
  → 200 { "status": "paid", "preimage": "…", "payment_hash": "…", "fees_paid_msat": "1000", "cost": "22000", … }
  → 502 { "status": "failed", "code": "INSUFFICIENT_BALANCE", … }      nothing paid, nothing counted
  → 504 { "status": "unknown", … }                                     no answer: counted as paid
POST /api/v1/agent/wallets/{id}/invoices      { "amount_msat": 21000, "description": "…" }
  → { "invoice": "lnbc…", "payment_hash": "…" }                          to be paid
```

A payment is recorded before the wallet is asked, so concurrent payments cannot pass
the daily cap together. Routing fees are added to the record once paid, so they count
toward `max_per_day` but are not capped per payment (NWC cannot cap them): **also set a
budget on the connection in your Lightning wallet**. `SECRETD_NWC_TIMEOUT_SECS` (default
60) is how long secretd waits for the wallet's answer. An owner's export of a Lightning
wallet returns its connection URI.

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

## Passwords from Google, Apple and Vaultwarden

Website logins land in the `secret` mount, one secret per site and username, at
`<folder>/<site>/<username>` (folder `logins` by default), e.g.
`logins/github.com/carter` holding `title`, `url`, `username`, `password`, `notes`,
`totp` and `source`. A login for the same site and username is the same secret
whichever manager it came from, so bringing in several managers makes no duplicates.
The web UI's **Passwords** page does all of this; the API is below (owner or admin).

**Vaultwarden (and Bitwarden) sync.** These have an API, so secretd keeps them in step:
it signs in like a Bitwarden client, decrypts the vault with the master password
(PBKDF2 or Argon2id accounts, personal and organization items, per-item keys) and
writes each login, every `interval_minutes` (60 by default). Use the account's
personal API key (Account settings → Security → Keys) when two-step login is on. The
master password and key secret are sealed with the KEK. The sync is one way, into
secretd; a login deleted from the account is removed here too, unless someone changed
it here since (`"remove_missing": false` keeps everything).

```bash
curl -X POST $SECRETD/api/v1/passwords/sources -H "Authorization: Bearer $TOKEN" -d '{
  "name": "Home", "server_url": "https://vault.example.com", "email": "me@example.com",
  "master_password": "…", "client_id": "user.…", "client_secret": "…"}'
# → {"source": {...}, "report": {"created": 412, ...}}    (the first sync runs at once)
curl -X POST $SECRETD/api/v1/passwords/sources/$ID/sync -H "Authorization: Bearer $TOKEN"
```

**Google and Apple.** Neither offers an API for reading saved passwords (Apple's
Credential Exchange works only between apps on the device), so they come in as an export
file: Google Password Manager → Settings → Export passwords, or the Passwords app on a Mac
→ File → Export All Passwords to File. Import a fresh export whenever you like: changed
logins get a new version, unchanged ones are left alone. `dry_run` previews;
`"on_existing": "keep"` never overwrites. Bitwarden/Vaultwarden CSV and unencrypted
JSON exports and Credential Exchange Format JSON files work the same way.

```bash
jq -Rs '{content: ., source: "google"}' "Google Passwords.csv" |
  curl -X POST $SECRETD/api/v1/passwords/import -H "Authorization: Bearer $TOKEN" -d @-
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

### API key scopes

A key can be limited beneath its role with `scopes` when it is created. Scopes only
narrow a key; a key created without them is governed by its role alone, as every key
made before scopes existed still is.

```bash
curl -X POST http://127.0.0.1:8200/api/v1/keys -H 'Authorization: Bearer <admin token>' \
  -H 'Content-Type: application/json' \
  -d '{"name":"ci","role":"developer","scopes":["read,list secret/app/*"]}'
```

| Scope | Effect |
|-------|--------|
| `"<caps> <path>"`, e.g. `"read,list secret/app/*"` | on every secrets API the key holds exactly these rules instead of its role; each must be within the role (as for `auth/token/create`) |
| `"namespace:<path>"` | confines the key to that namespace and those below it, like a token issued there (at most one) |
| `"wallet:<id>"` | an `owner` or `admin` key may manage only this wallet: read it, grant and revoke agents, read its signatures, archive it, and (owner) export it |

A key with any scope holds only what its scopes give: without a path rule it reaches no
secrets, without a wallet scope it manages no wallets, and it can never manage API keys,
users, roles or seed phrases or create a wallet. Tokens and Bitwarden sessions made from
a scoped key are held to its scopes. A scope the role does not permit, an unknown scope,
or a wallet outside the organization is refused with 400. The key list and
`/api/v1/auth/me` show a key's scopes; `"scoped": false` marks a key made before scopes
were enforced, whose stored `scopes` are labels only.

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
| Wallets | `wallet.create`, `wallet.grant`, `wallet.revoke`, `wallet.archive`, `wallet.export`, `wallet.sign_transaction`, `wallet.sign_message`, and `wallet.sign_denied` (an agent's request its grant refused) |
| Wallet seeds | `wallet_seed.create`, `wallet_seed.derive`, `wallet_seed.export`, `wallet_seed.archive` |

Refusals and failures are recorded by default. Two switches turn them off, each read at
startup (`true`/`false`, unset means on):

```bash
export SECRETD_AUDIT_DENIALS=true    # secret.denied
export SECRETD_AUDIT_FAILURES=true   # secret.failed
```

A wallet signing request that a grant refused is recorded as `wallet.sign_denied`, which can be the first sign of a misbehaving agent.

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
- `src/auth/` — API keys, JWT sessions, password hashing, RBAC, Kith access tokens
- `src/wallet/` — EVM keys and signing, BIP-39/BIP-32 seed phrases, and what a wallet grant allows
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
