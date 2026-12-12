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
