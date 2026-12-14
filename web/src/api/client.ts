const BASE = ''

// The session token lives in an httpOnly cookie the server sets at login, so it
// is never readable by JS (XSS can't exfiltrate it). We keep only a
// non-sensitive "are we logged in" flag in localStorage to drive routing.
const AUTHED_FLAG = 'secretd_authed'

export function isAuthed(): boolean {
  try {
    return localStorage.getItem(AUTHED_FLAG) === '1'
  } catch {
    return false
  }
}

function setAuthed(v: boolean) {
  try {
    if (v) localStorage.setItem(AUTHED_FLAG, '1')
    else localStorage.removeItem(AUTHED_FLAG)
  } catch {
    /* ignore storage errors (private mode, etc.) */
  }
}

/** A non-2xx response. `detail` is the server's `error` text when it sent one. */
export class ApiError extends Error {
  status: number
  detail: string

  constructor(status: number, body: string) {
    super(`HTTP ${status}: ${body}`)
    this.status = status
    this.detail = body
    try {
      const parsed = JSON.parse(body)
      if (typeof parsed?.error === 'string') this.detail = parsed.error
    } catch {
      /* not JSON: keep the raw text */
    }
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    ...options,
    credentials: 'include', // send the httpOnly session cookie
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers ?? {}),
    },
  })

  // The native API (/api/v1) refuses some working sessions (the dev root token,
  // namespace tokens) and answers 403 to non-admins, so it says nothing about
  // whether the session is gone.
  if ((res.status === 401 || res.status === 403) && !path.startsWith('/api/v1/')) {
    // Session is gone/invalid — drop the local flag so routing sends us to login.
    setAuthed(false)
  }

  if (!res.ok) {
    const text = await res.text().catch(() => res.statusText)
    throw new ApiError(res.status, text)
  }

  // Some DELETE endpoints return empty body
  const text = await res.text()
  if (!text) return undefined as T
  return JSON.parse(text) as T
}

// ── Session ───────────────────────────────────────────────────────────────────

/** Exchange a token for an httpOnly session cookie. Validated server-side. */
export async function cookieLogin(token: string): Promise<void> {
  const res = await fetch(`${BASE}/v1/auth/cookie/login`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token }),
  })
  if (!res.ok) {
    setAuthed(false)
    throw new Error('Invalid token')
  }
  setAuthed(true)
}

export interface RedirectProvider {
  id: string
  display_name: string
  url: string
}

/** External sign-in providers (e.g. "Sign in with Kith") the server has enabled. */
export async function listRedirectProviders(): Promise<RedirectProvider[]> {
  try {
    const res = await fetch(`${BASE}/api/v1/auth/providers`, { credentials: 'include' })
    if (!res.ok) return []
    const data = await res.json()
    return (data.providers ?? []).filter((p: { kind?: string }) => p.kind === 'redirect')
  } catch {
    return []
  }
}

/** After an OIDC redirect the server has set the cookie; confirm it works. */
export async function confirmSession(): Promise<boolean> {
  try {
    const res = await fetch(`${BASE}/api/v1/auth/me`, { credentials: 'include' })
    setAuthed(res.ok)
    return res.ok
  } catch {
    setAuthed(false)
    return false
  }
}

/** Clear the session cookie and local flag. */
export async function cookieLogout(): Promise<void> {
  try {
    await fetch(`${BASE}/v1/auth/cookie/logout`, { method: 'POST', credentials: 'include' })
  } catch {
    /* ignore network errors on logout */
  }
  setAuthed(false)
}

// ── Health ────────────────────────────────────────────────────────────────────

export interface HealthResponse {
  initialized: boolean
  sealed: boolean
  cluster_name?: string
  version?: string
}

export function checkHealth(): Promise<HealthResponse> {
  return request<HealthResponse>('/v1/sys/health')
}

// ── Mounts ───────────────────────────────────────────────────────────────────

export interface MountInfo {
  type: string
  description: string
  options?: Record<string, string>
}

export type MountsResponse = Record<string, MountInfo>

interface MountsApiResponse {
  request_id: string
  data: MountsResponse
}

export function listMounts(): Promise<MountsResponse> {
  return request<MountsApiResponse>('/v1/sys/mounts').then((r) => r.data)
}

// ── Secrets ───────────────────────────────────────────────────────────────────

export interface ListSecretsResponse {
  data: {
    keys: string[]
  }
}

export function listSecrets(mount: string, path: string): Promise<ListSecretsResponse> {
  const p = path ? `/${path}` : ''
  return request<ListSecretsResponse>(`/v1/${mount}/metadata${p}?list=true`)
}

export interface SecretData {
  data: {
    data: Record<string, string>
    metadata: {
      created_time: string
      updated_time?: string
      version: number
      destroyed: boolean
    }
  }
}

export function readSecret(mount: string, path: string): Promise<SecretData> {
  return request<SecretData>(`/v1/${mount}/data/${path}`)
}

export function writeSecret(mount: string, path: string, data: Record<string, string>): Promise<unknown> {
  return request<unknown>(`/v1/${mount}/data/${path}`, {
    method: 'POST',
    body: JSON.stringify({ data }),
  })
}

export function deleteSecret(mount: string, path: string): Promise<unknown> {
  return request<unknown>(`/v1/${mount}/data/${path}`, {
    method: 'DELETE',
  })
}

export interface VersionMeta {
  created_time: string
  deletion_time: string
  destroyed: boolean
  version: number
}

export interface SecretMetadata {
  current_version: number
  oldest_version: number
  versions: Record<string, VersionMeta>
}

interface MetadataApiResponse {
  data: SecretMetadata
}

export function readSecretMetadata(mount: string, path: string): Promise<SecretMetadata> {
  return request<MetadataApiResponse>(`/v1/${mount}/metadata/${path}`).then((r) => r.data)
}

export function readSecretVersion(mount: string, path: string, version: number): Promise<SecretData> {
  return request<SecretData>(`/v1/${mount}/data/${path}?version=${version}`)
}

export function softDeleteVersions(mount: string, path: string, versions: number[]): Promise<unknown> {
  return request<unknown>(`/v1/${mount}/delete/${path}`, {
    method: 'POST',
    body: JSON.stringify({ versions }),
  })
}

export function undeleteVersions(mount: string, path: string, versions: number[]): Promise<unknown> {
  return request<unknown>(`/v1/${mount}/undelete/${path}`, {
    method: 'POST',
    body: JSON.stringify({ versions }),
  })
}

export function destroyVersions(mount: string, path: string, versions: number[]): Promise<unknown> {
  return request<unknown>(`/v1/${mount}/destroy/${path}`, {
    method: 'PUT',
    body: JSON.stringify({ versions }),
  })
}

// ── API keys ──────────────────────────────────────────────────────────────────

export interface CurrentUser {
  user_id: string
  email: string
  org_id: string
  roles: string[]
}

export function currentUser(): Promise<CurrentUser> {
  return request<CurrentUser>('/api/v1/auth/me')
}

export type KeyRole = 'owner' | 'admin' | 'developer' | 'reader'

export interface ApiKeyMeta {
  id: string
  name: string
  prefix: string
  role: KeyRole | null
  expires_at: string | null
  last_used_at: string | null
  created_at: string
}

export function listApiKeys(): Promise<ApiKeyMeta[]> {
  return request<{ keys: ApiKeyMeta[] }>('/api/v1/keys').then((r) => r.keys)
}

export interface CreateApiKey {
  name: string
  role: KeyRole
  expires_at: string | null
}

export interface CreatedApiKey {
  id: string
  name: string
  /** The full secret. The server returns it only here. */
  key: string
}

export function createApiKey(body: CreateApiKey): Promise<CreatedApiKey> {
  return request<CreatedApiKey>('/api/v1/keys', {
    method: 'POST',
    body: JSON.stringify(body),
  })
}

export function revokeApiKey(id: string): Promise<void> {
  return request<void>(`/api/v1/keys/${id}`, { method: 'DELETE' })
}

// ── Audit ─────────────────────────────────────────────────────────────────────

export interface AuditEvent {
  id: number
  timestamp: string
  action: string
  actor: string | null
  actor_type: string | null
  resource_type: string | null
  resource_id: string | null
  resource: string | null
  metadata: Record<string, unknown>
}

export interface AuditPage {
  events: AuditEvent[]
  /** Pass as `before` to get the next older page; null on the last one. */
  next_before: number | null
}

export interface AuditQuery {
  before?: number
  q?: string
  /** RFC 3339, inclusive. */
  from?: string
  /** RFC 3339, exclusive. */
  to?: string
}

export function listAuditEvents(query: AuditQuery = {}): Promise<AuditPage> {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== '') params.set(key, String(value))
  }
  const qs = params.toString()
  return request<AuditPage>(`/api/v1/audit${qs ? `?${qs}` : ''}`)
}

// ── Sync configs ──────────────────────────────────────────────────────────────

export interface SyncConfig {
  id: string
  provider: string
  direction: string
  path_filter?: string
  last_synced?: string
  created_at: string
}

export interface SyncListResponse {
  configs: SyncConfig[]
}

export function listSyncConfigs(): Promise<SyncListResponse> {
  return request<SyncListResponse>('/api/v1/sync')
}

export interface CreateSyncConfig {
  provider: string
  direction: string
  path_filter?: string
  credentials: Record<string, string>
}

export function createSyncConfig(cfg: CreateSyncConfig): Promise<unknown> {
  return request<unknown>('/api/v1/sync', {
    method: 'POST',
    body: JSON.stringify(cfg),
  })
}

export function deleteSyncConfig(id: string): Promise<unknown> {
  return request<unknown>(`/api/v1/sync/${id}`, {
    method: 'DELETE',
  })
}

// ── Wallets ───────────────────────────────────────────────────────────────────
// Keys, mnemonics and passphrases are sent to the server and never come back,
// except through the owner-only export calls below.

export interface Wallet {
  id: string
  name: string
  chain: string
  address: string
  created_at: string
  archived_at: string | null
  /** Set for an account derived from a seed phrase. */
  seed_id: string | null
  derivation_path: string | null
}

export function listWallets(): Promise<Wallet[]> {
  return request<{ wallets: Wallet[] }>('/api/v1/wallets').then((r) => r.wallets)
}

export function getWallet(id: string): Promise<Wallet> {
  return request<Wallet>(`/api/v1/wallets/${encodeURIComponent(id)}`)
}

/** `evm`, `bitcoin`, `bitcoin-testnet`, `solana`, `stellar` or `xrpl`. */
export type WalletChainId = string

export interface CreateWallet {
  name: string
  /** Default `evm`. */
  chain?: WalletChainId
  /** Import this key, in the chain's usual export format. A new key is generated when absent. */
  private_key?: string
  /** For `lightning`, and required there: the Nostr Wallet Connect URI. */
  nwc_uri?: string
}

export interface LightningBalance {
  balance_msat: number | null
  info: { alias?: string; network?: string; pubkey?: string; methods?: string[] } | null
  wallet_pubkey: string
  relays: string[]
}

/** A Lightning wallet's balance, asked live over its connection. */
export function lightningBalance(id: string): Promise<LightningBalance> {
  return request<LightningBalance>(`/api/v1/wallets/${encodeURIComponent(id)}/balance`)
}

export function createWallet(body: CreateWallet): Promise<Wallet> {
  return request<Wallet>('/api/v1/wallets', { method: 'POST', body: JSON.stringify(body) })
}

export function archiveWallet(id: string): Promise<void> {
  return request<void>(`/api/v1/wallets/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export interface ExportedKey {
  address: string
  chain: WalletChainId
  /** In the chain's usual format: hex (EVM, XRP), WIF (Bitcoin), Base58 keypair (Solana), S… (Stellar). */
  private_key: string
}

/** Owner only. `confirm_address` must be the wallet's address. */
export function exportWalletKey(id: string, confirm_address: string): Promise<ExportedKey> {
  return request<ExportedKey>(`/api/v1/wallets/${encodeURIComponent(id)}/export`, {
    method: 'POST',
    body: JSON.stringify({ confirm_address }),
    cache: 'no-store',
  })
}

/** `"*"` for any address, or a list of addresses. */
export type Recipients = '*' | string[]

export interface Delegate {
  subject: string
  device?: string | null
  instance?: string | null
  require_agent?: boolean
}

export interface TokenLimit {
  chain_id: number
  contract: string
  symbol?: string
  to: Recipients
  /** Base units, as a decimal string. */
  max_per_tx: string
  max_per_day?: string | null
  spenders?: Recipients | null
}

export interface Limits {
  chain_ids: number[]
  to: Recipients
  /** Wei, as a decimal string. */
  max_per_tx_wei: string
  max_per_day_wei?: string | null
  tokens?: TokenLimit[]
  allow_contract_calls?: boolean
  allow_message_signing?: boolean
}

/** Limits for a wallet on a chain other than EVM. Amounts in the chain's smallest unit. */
export interface NativeLimits {
  /** Stellar only: `public` and/or `testnet`. */
  networks?: string[]
  to: Recipients
  max_per_tx: string
  max_per_day?: string | null
  allow_message_signing?: boolean
}

export function isEvmLimits(l: Limits | NativeLimits): l is Limits {
  return 'chain_ids' in l
}

export interface Grant {
  id: string
  wallet_id: string
  issuer: string
  delegate: Delegate
  limits: Limits | NativeLimits
  note: string | null
  created_at: string
  expires_at: string | null
  revoked_at: string | null
}

export interface CreateGrant {
  delegate: Delegate
  limits: Limits | NativeLimits
  expires_at?: string | null
  note?: string | null
}

export function listGrants(walletId: string): Promise<Grant[]> {
  return request<{ grants: Grant[] }>(`/api/v1/wallets/${encodeURIComponent(walletId)}/grants`).then(
    (r) => r.grants
  )
}

export function createGrant(walletId: string, body: CreateGrant): Promise<Grant> {
  return request<Grant>(`/api/v1/wallets/${encodeURIComponent(walletId)}/grants`, {
    method: 'POST',
    body: JSON.stringify(body),
  })
}

export function revokeGrant(walletId: string, grantId: string): Promise<void> {
  return request<void>(
    `/api/v1/wallets/${encodeURIComponent(walletId)}/grants/${encodeURIComponent(grantId)}`,
    { method: 'DELETE' }
  )
}

export interface WalletSignature {
  id: number
  grant_id: string | null
  kind: string
  chain_id: number | null
  to: string | null
  value_wei: string | null
  cost_wei: string | null
  tx_hash: string | null
  /** Lightning payments: pending, paid or unknown (no answer; counted as paid). */
  status?: string | null
  /** Lightning routing fee, in msat, once paid. */
  fee?: string | null
  token: { contract: string; function: string | null; to: string | null; amount: string | null } | null
  agent: { subject: string; device: string | null; instance: string | null }
  created_at: string
}

export function listWalletSignatures(walletId: string): Promise<WalletSignature[]> {
  return request<{ signatures: WalletSignature[] }>(
    `/api/v1/wallets/${encodeURIComponent(walletId)}/signatures`
  ).then((r) => r.signatures)
}

// ── Seed phrases ──────────────────────────────────────────────────────────────

export interface WalletSeed {
  id: string
  name: string
  /** The chains it has accounts on. */
  chains: WalletChainId[]
  words: number
  has_passphrase: boolean
  first_address: string
  created_at: string
  archived_at: string | null
  accounts: Wallet[]
}

export function listSeeds(): Promise<WalletSeed[]> {
  return request<{ seeds: WalletSeed[] }>('/api/v1/wallet-seeds').then((r) => r.seeds)
}

export interface CreateSeed {
  name: string
  /** Import these words. A new mnemonic is generated when absent. */
  mnemonic?: string
  /** Words in a generated mnemonic. */
  words?: number
  passphrase?: string
  /** Accounts to derive now on each chain, from index 0. */
  accounts?: number
  /** Default `["evm"]`. */
  chains?: WalletChainId[]
}

export function createSeed(body: CreateSeed): Promise<WalletSeed> {
  return request<WalletSeed>('/api/v1/wallet-seeds', { method: 'POST', body: JSON.stringify(body) })
}

export interface DeriveAccount {
  /** Default `evm`. */
  chain?: WalletChainId
  index?: number
  path?: string
  name?: string
}

export function deriveAccount(seedId: string, body: DeriveAccount): Promise<Wallet> {
  return request<Wallet>(`/api/v1/wallet-seeds/${encodeURIComponent(seedId)}/accounts`, {
    method: 'POST',
    body: JSON.stringify(body),
  })
}

export function archiveSeed(seedId: string): Promise<void> {
  return request<void>(`/api/v1/wallet-seeds/${encodeURIComponent(seedId)}`, { method: 'DELETE' })
}

export interface AccountXpub {
  chain: WalletChainId
  path: string
  /** SLIP-132 form: zpub (Bitcoin), vpub (testnet), xpub (EVM, XRP). */
  extended_key: string
  xpub: string
  fingerprint: string
  /** Bitcoin only: receive and change output descriptors. */
  descriptors?: string[]
}

/** An account's extended public key, for a watch-only wallet. BIP-32 chains only. */
export function seedXpub(seedId: string, chain: WalletChainId, account = 0): Promise<AccountXpub> {
  return request<AccountXpub>(`/api/v1/wallet-seeds/${encodeURIComponent(seedId)}/xpub`, {
    method: 'POST',
    body: JSON.stringify({ chain, account }),
  })
}

export interface ExportedSeed {
  first_address: string
  words: number
  mnemonic: string
  passphrase?: string
}

/** Owner only. `confirm_address` must be the seed's first address. */
export function exportSeed(seedId: string, confirm_address: string): Promise<ExportedSeed> {
  return request<ExportedSeed>(`/api/v1/wallet-seeds/${encodeURIComponent(seedId)}/export`, {
    method: 'POST',
    body: JSON.stringify({ confirm_address }),
    cache: 'no-store',
  })
}

// ── Passwords from other managers ─────────────────────────────────────────────
// Imports of export files (Google, Apple, Bitwarden/Vaultwarden, CXF) and
// Vaultwarden accounts synced on a schedule. Logins land in the `secret` mount at
// `<folder>/<site>/<username>`.

export type ImportAction = 'created' | 'updated' | 'unchanged' | 'kept' | 'failed' | 'removed'

export interface PasswordReport {
  total: number
  created: number
  updated: number
  unchanged: number
  kept: number
  failed: number
  duplicates: number
  removed: number
  skipped: { row: number; reason: string }[]
  entries: { path: string; action: ImportAction; error?: string }[]
  entries_truncated?: boolean
  dry_run: boolean
  format?: string
  folder?: string
}

export interface ImportPasswords {
  content: string
  source?: string
  folder?: string
  on_existing?: 'update' | 'keep'
  dry_run?: boolean
}

export function importPasswords(body: ImportPasswords): Promise<PasswordReport> {
  return request<PasswordReport>('/api/v1/passwords/import', {
    method: 'POST',
    body: JSON.stringify(body),
  })
}

export interface PasswordSource {
  id: string
  kind: 'vaultwarden'
  name: string
  server_url: string
  email: string
  client_id: string | null
  folder: string
  interval_minutes: number
  remove_missing: boolean
  enabled: boolean
  created_at: string
  next_run_at: string
  last_run_at: string | null
  last_success_at: string | null
  last_error: string | null
  last_report: Omit<PasswordReport, 'entries' | 'skipped' | 'dry_run'> & { skipped: number } | null
}

export function listPasswordSources(): Promise<PasswordSource[]> {
  return request<{ sources: PasswordSource[] }>('/api/v1/passwords/sources').then((r) => r.sources)
}

export interface CreatePasswordSource {
  name: string
  server_url: string
  email: string
  master_password: string
  client_id?: string
  client_secret?: string
  folder?: string
  interval_minutes?: number
  remove_missing?: boolean
}

export function createPasswordSource(
  body: CreatePasswordSource,
): Promise<{ source: PasswordSource; report: PasswordReport | { error: string } }> {
  return request('/api/v1/passwords/sources', { method: 'POST', body: JSON.stringify(body) })
}

export interface UpdatePasswordSource {
  enabled?: boolean
  interval_minutes?: number
  remove_missing?: boolean
  master_password?: string
  client_id?: string
  client_secret?: string
}

export function updatePasswordSource(id: string, body: UpdatePasswordSource): Promise<PasswordSource> {
  return request(`/api/v1/passwords/sources/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify(body),
  })
}

export function deletePasswordSource(id: string): Promise<void> {
  return request(`/api/v1/passwords/sources/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export function syncPasswordSource(id: string): Promise<PasswordReport> {
  return request(`/api/v1/passwords/sources/${encodeURIComponent(id)}/sync`, { method: 'POST' })
}
