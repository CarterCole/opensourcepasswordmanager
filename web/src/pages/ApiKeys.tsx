import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Fingerprint, Plus, Trash2, X, Copy, Loader2 } from 'lucide-react'
import {
  createApiKey,
  currentUser,
  listApiKeys,
  revokeApiKey,
  type ApiKeyMeta,
  type CreatedApiKey,
  type KeyRole,
} from '../api/client'
import { Badge } from '../components/Badge'
import { EmptyState } from '../components/EmptyState'
import { LoadProblem } from '../components/LoadProblem'
import { errorText } from '../api/errors'
import { useToast } from '../components/Toast'

const ROLES: { value: KeyRole; label: string }[] = [
  { value: 'reader', label: 'Reader — read and list secrets' },
  { value: 'developer', label: 'Developer — read, write and delete (no destroy)' },
  { value: 'admin', label: 'Admin — all secrets, plus keys and users' },
  { value: 'owner', label: 'Owner — everything, including other owners' },
]

const LIFETIMES: { value: string; label: string; days: number | null }[] = [
  { value: '7d', label: '7 days', days: 7 },
  { value: '30d', label: '30 days', days: 30 },
  { value: '90d', label: '90 days', days: 90 },
  { value: '1y', label: '1 year', days: 365 },
  { value: 'never', label: 'Never expires', days: null },
]

const INPUT =
  'w-full bg-bg border border-border rounded-lg px-3 py-2 text-sm text-txt placeholder:text-muted focus:outline-none focus:border-accent'

const PRIMARY_BUTTON =
  'flex items-center gap-1.5 bg-accent hover:bg-accent/90 disabled:opacity-50 disabled:cursor-not-allowed text-white rounded-lg px-3 py-1.5 text-xs font-medium transition-colors'

function CreateKeyForm({
  canCreateOwner,
  onCreated,
  onClose,
}: {
  canCreateOwner: boolean
  onCreated: (key: CreatedApiKey) => void
  onClose: () => void
}) {
  const [name, setName] = useState('')
  const [role, setRole] = useState<KeyRole>('reader')
  const [lifetime, setLifetime] = useState('90d')
  const { toast } = useToast()
  const qc = useQueryClient()

  const mutation = useMutation({
    mutationFn: () => {
      const days = LIFETIMES.find((l) => l.value === lifetime)?.days ?? null
      return createApiKey({
        name: name.trim(),
        role,
        expires_at: days === null ? null : new Date(Date.now() + days * 86_400_000).toISOString(),
      })
    },
    gcTime: 0, // do not keep the secret in the mutation cache
    onSuccess: (key) => {
      qc.invalidateQueries({ queryKey: ['api-keys'] })
      onCreated(key)
    },
    onError: (err: Error) => toast(errorText(err), 'error'),
  })

  return (
    <form
      className="bg-surface border border-border rounded-xl p-5 mb-4"
      onSubmit={(e) => {
        e.preventDefault()
        if (name.trim() && !mutation.isPending) mutation.mutate()
      }}
    >
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-sm font-semibold text-txt">Generate API Key</h3>
        <button type="button" onClick={onClose} className="text-muted hover:text-txt" aria-label="Close">
          <X size={16} />
        </button>
      </div>

      <div className="space-y-4">
        <label className="block">
          <span className="block text-xs text-muted mb-1.5">Name</span>
          <input
            autoFocus
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="ci-deploy"
            maxLength={100}
            className={INPUT}
          />
        </label>

        <div className="grid grid-cols-2 gap-4">
          <label className="block">
            <span className="block text-xs text-muted mb-1.5">Role</span>
            <select value={role} onChange={(e) => setRole(e.target.value as KeyRole)} className={INPUT}>
              {ROLES.filter((r) => r.value !== 'owner' || canCreateOwner).map((r) => (
                <option key={r.value} value={r.value}>{r.label}</option>
              ))}
            </select>
          </label>

          <label className="block">
            <span className="block text-xs text-muted mb-1.5">Expires</span>
            <select value={lifetime} onChange={(e) => setLifetime(e.target.value)} className={INPUT}>
              {LIFETIMES.map((l) => (
                <option key={l.value} value={l.value}>{l.label}</option>
              ))}
            </select>
          </label>
        </div>

        <div className="flex gap-2 pt-1">
          <button type="submit" disabled={!name.trim() || mutation.isPending} className={PRIMARY_BUTTON}>
            {mutation.isPending ? <Loader2 size={12} className="animate-spin" /> : <Fingerprint size={12} />}
            Generate
          </button>
          <button
            type="button"
            onClick={onClose}
            className="px-3 py-1.5 text-xs text-muted hover:text-txt border border-border rounded-lg transition-colors"
          >
            Cancel
          </button>
        </div>
      </div>
    </form>
  )
}

function NewKeyPanel({ created, onDismiss }: { created: CreatedApiKey; onDismiss: () => void }) {
  const { toast } = useToast()

  const copy = async () => {
    try {
      // `clipboard` is missing on plain-HTTP origins other than localhost.
      await navigator.clipboard.writeText(created.key)
      toast('Key copied', 'success')
    } catch {
      toast('Could not copy: select the key and copy it manually', 'error')
    }
  }

  return (
    <div className="bg-surface border border-warn rounded-xl p-5 mb-4">
      <p className="text-sm font-semibold text-txt">Key “{created.name}” created</p>
      <p className="text-xs text-warn mt-1 mb-3">
        Copy it now. It is shown only once and cannot be recovered.
      </p>
      <div className="flex gap-2">
        <input
          readOnly
          value={created.key}
          onFocus={(e) => e.target.select()}
          aria-label="New API key"
          className={`${INPUT} font-mono text-xs`}
        />
        <button onClick={copy} className={PRIMARY_BUTTON}>
          <Copy size={12} />
          Copy
        </button>
        <button
          onClick={onDismiss}
          className="px-3 py-1.5 text-xs text-muted hover:text-txt border border-border rounded-lg transition-colors"
        >
          Done
        </button>
      </div>
    </div>
  )
}

function formatDate(value: string | null, fallback: string): string {
  return value ? new Date(value).toLocaleString() : fallback
}

export default function ApiKeys() {
  const [showCreate, setShowCreate] = useState(false)
  const [created, setCreated] = useState<CreatedApiKey | null>(null)
  const { toast } = useToast()
  const qc = useQueryClient()

  const me = useQuery({ queryKey: ['me'], queryFn: currentUser, retry: false, staleTime: 0 })
  const keys = useQuery({ queryKey: ['api-keys'], queryFn: listApiKeys, retry: false, staleTime: 0 })

  const revoke = useMutation({
    mutationFn: (key: ApiKeyMeta) => revokeApiKey(key.id),
    onSuccess: (_, key) => {
      if (created?.id === key.id) setCreated(null)
      qc.invalidateQueries({ queryKey: ['api-keys'] })
      toast(`Revoked “${key.name}”`, 'success')
    },
    onError: (err: Error) => toast(errorText(err), 'error'),
  })

  const confirmRevoke = (key: ApiKeyMeta) => {
    const own = me.data?.user_id === key.id
    const warning = own
      ? 'You are signed in with this key, so you will lose access. '
      : ''
    if (window.confirm(`Revoke “${key.name}”? ${warning}This cannot be undone.`)) {
      revoke.mutate(key)
    }
  }

  const isOwner = me.data?.roles.includes('owner') ?? false
  const rows = keys.data ?? []

  return (
    <div>
      <div className="flex items-center justify-between px-6 py-4 border-b border-border">
        <h2 className="text-sm font-semibold text-txt">API Keys</h2>
        <button
          onClick={() => setShowCreate((s) => !s)}
          disabled={!keys.isSuccess}
          className={PRIMARY_BUTTON}
        >
          <Plus size={13} />
          Generate Key
        </button>
      </div>

      <div className="px-6 py-4">
        {created && <NewKeyPanel created={created} onDismiss={() => setCreated(null)} />}

        {showCreate && keys.isSuccess && (
          <CreateKeyForm
            canCreateOwner={isOwner}
            onCreated={(key) => {
              setCreated(key)
              setShowCreate(false)
            }}
            onClose={() => setShowCreate(false)}
          />
        )}

        {keys.isLoading ? (
          <div className="flex items-center gap-2 text-muted text-sm py-8">
            <Loader2 size={16} className="animate-spin" />
            Loading API keys…
          </div>
        ) : keys.error ? (
          <LoadProblem error={keys.error} subject="API keys" />
        ) : rows.length === 0 ? (
          <EmptyState
            icon={Fingerprint}
            title="No API keys yet"
            description="Generate a key to give a script, CI job or SDK access to secretd."
          />
        ) : (
          <div className="bg-surface border border-border rounded-xl overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Prefix</th>
                  <th>Role</th>
                  <th>Created</th>
                  <th>Expires</th>
                  <th>Last used</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((key) => {
                  const expired = key.expires_at !== null && new Date(key.expires_at) <= new Date()
                  const ownerOnly = key.role === 'owner' && !isOwner
                  return (
                    <tr key={key.id}>
                      <td>{key.name}</td>
                      <td className="font-mono text-xs text-muted">{key.prefix}…</td>
                      <td>
                        <Badge variant={key.role ? 'default' : 'muted'}>{key.role ?? 'no access'}</Badge>
                      </td>
                      <td className="text-xs text-muted">{formatDate(key.created_at, '—')}</td>
                      <td className="text-xs text-muted">{formatDate(key.expires_at, 'Never')}</td>
                      <td className="text-xs text-muted">{formatDate(key.last_used_at, 'Never')}</td>
                      <td>
                        <Badge variant={expired ? 'warn' : 'success'}>{expired ? 'Expired' : 'Active'}</Badge>
                      </td>
                      <td>
                        <button
                          onClick={() => confirmRevoke(key)}
                          disabled={revoke.isPending || ownerOnly}
                          className="text-muted hover:text-danger disabled:opacity-50 disabled:hover:text-muted disabled:cursor-not-allowed transition-colors"
                          title={ownerOnly ? 'Only an owner can revoke an owner key' : 'Revoke key'}
                          aria-label={`Revoke ${key.name}`}
                        >
                          <Trash2 size={14} />
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
