import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Archive, ArrowLeft, Bot, History, KeyRound, Plus, Trash2 } from 'lucide-react'
import {
  archiveWallet,
  currentUser,
  exportWalletKey,
  getWallet,
  lightningBalance,
  listGrants,
  listSeeds,
  listWalletSignatures,
  revokeGrant,
  isEvmLimits,
  type ExportedKey,
  type Grant,
  type Recipients,
  type Wallet,
} from '../../api/client'
import { Badge } from '../../components/Badge'
import { EmptyState } from '../../components/EmptyState'
import { useToast } from '../../components/Toast'
import { GrantForm } from './GrantForm'
import {
  AddressText,
  DANGER_BUTTON,
  ExportConfirm,
  ExportedSecretPanel,
  Loading,
  PRIMARY_BUTTON,
  Problem,
  chainName,
  errorText,
  formatDate,
  formatCoin,
  formatEth,
  loadProblem,
  walletChain,
  shortAddress,
} from './common'

function grantStatus(g: Grant): { label: string; variant: 'success' | 'warn' | 'muted' } {
  if (g.revoked_at) return { label: 'Revoked', variant: 'muted' }
  if (g.expires_at && new Date(g.expires_at) <= new Date()) return { label: 'Expired', variant: 'warn' }
  return { label: 'Active', variant: 'success' }
}

function recipientsText(r: Recipients | null | undefined): string {
  if (r === '*') return 'any address'
  if (!r || r.length === 0) return 'nobody'
  if (r.length === 1) return shortAddress(r[0])
  return `${r.length} addresses`
}

function GrantLimits({ g, chain }: { g: Grant; chain: string }) {
  const l = g.limits
  if (!isEvmLimits(l)) {
    return (
      <div className="space-y-1 text-xs">
        {l.networks && l.networks.length > 0 && (
          <p>
            <span className="text-muted">Networks:</span> {l.networks.join(', ')}
          </p>
        )}
        <p>
          <span className="text-muted">{walletChain(chain).coin}:</span> {formatCoin(l.max_per_tx, chain)} per tx
          {l.max_per_day ? `, ${formatCoin(l.max_per_day, chain)} per day` : ''} to {recipientsText(l.to)}
        </p>
        {l.allow_message_signing && (
          <div className="flex gap-1.5 pt-0.5">
            <Badge variant="warn">message signing</Badge>
          </div>
        )}
      </div>
    )
  }
  return (
    <div className="space-y-1 text-xs">
      <p>
        <span className="text-muted">Chains:</span> {l.chain_ids.map((c) => chainName(c)).join(', ')}
      </p>
      <p>
        <span className="text-muted">Native:</span> {formatEth(l.max_per_tx_wei)} per tx
        {l.max_per_day_wei ? `, ${formatEth(l.max_per_day_wei)} per day` : ''} to {recipientsText(l.to)}
      </p>
      {(l.tokens ?? []).map((t) => (
        <p key={`${t.chain_id}-${t.contract}`} title={t.contract}>
          <span className="text-muted">{t.symbol ?? shortAddress(t.contract)}:</span> {t.max_per_tx} per tx
          {t.max_per_day ? `, ${t.max_per_day} per day` : ''} to {recipientsText(t.to)}
          {t.spenders ? `, approvals to ${recipientsText(t.spenders)}` : ''}
          <span className="text-muted"> (base units, {chainName(t.chain_id)})</span>
        </p>
      ))}
      <div className="flex gap-1.5 pt-0.5">
        {l.allow_contract_calls && <Badge variant="warn">contract calls</Badge>}
        {l.allow_message_signing && <Badge variant="warn">message signing</Badge>}
      </div>
    </div>
  )
}

function Grants({ wallet }: { wallet: Wallet }) {
  const [showCreate, setShowCreate] = useState(false)
  const [showRevoked, setShowRevoked] = useState(false)
  const { toast } = useToast()
  const qc = useQueryClient()
  const grants = useQuery({
    queryKey: ['wallet-grants', wallet.id],
    queryFn: () => listGrants(wallet.id),
    retry: false,
    staleTime: 0,
  })
  const revoke = useMutation({
    mutationFn: (g: Grant) => revokeGrant(wallet.id, g.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['wallet-grants', wallet.id] })
      toast('Grant revoked', 'success')
    },
    onError: (err: Error) => toast(errorText(err), 'error'),
  })

  const all = grants.data ?? []
  const rows = showRevoked ? all : all.filter((g) => !g.revoked_at)
  const archived = wallet.archived_at !== null

  return (
    <section className="mb-8">
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-2">
          <Bot size={14} className="text-accent" />
          <h3 className="text-sm font-semibold text-txt">Agent access</h3>
        </div>
        <div className="flex items-center gap-3">
          {all.some((g) => g.revoked_at) && (
            <label className="flex items-center gap-1.5 text-xs text-muted">
              <input type="checkbox" checked={showRevoked} onChange={(e) => setShowRevoked(e.target.checked)} />
              Show revoked
            </label>
          )}
          <button
            onClick={() => setShowCreate((s) => !s)}
            disabled={archived || !grants.isSuccess}
            title={archived ? 'An archived wallet cannot be granted' : undefined}
            className={PRIMARY_BUTTON}
          >
            <Plus size={13} />
            Grant access
          </button>
        </div>
      </div>
      {showCreate && <GrantForm walletId={wallet.id} chain={wallet.chain} onClose={() => setShowCreate(false)} />}
      {grants.isLoading ? (
        <Loading label="Loading grants…" />
      ) : grants.error ? (
        <Problem title="Could not load grants" body={errorText(grants.error)} />
      ) : rows.length === 0 ? (
        <div className="bg-surface border border-border rounded-xl">
          <EmptyState
            icon={Bot}
            title="No agent can use this wallet"
            description="Grant a Kith agent identity access to let it ask secretd for signatures, within limits you set."
          />
        </div>
      ) : (
        <div className="bg-surface border border-border rounded-xl overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Agent</th>
                <th>Allows</th>
                <th>Expires</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((g) => {
                const status = grantStatus(g)
                return (
                  <tr key={g.id}>
                    <td className="align-top">
                      <p className="font-mono text-xs break-all max-w-[16rem]" title={g.delegate.subject}>
                        {g.delegate.subject}
                      </p>
                      <p className="text-xs text-muted mt-1">
                        {g.delegate.device ? `device ${g.delegate.device}` : 'any device'}
                        {g.delegate.instance ? `, instance ${g.delegate.instance}` : ''}
                        {g.delegate.require_agent === false ? ', any sign-in' : ''}
                      </p>
                      {g.note && <p className="text-xs text-muted mt-1 italic">{g.note}</p>}
                    </td>
                    <td className="align-top">
                      <GrantLimits g={g} chain={wallet.chain} />
                    </td>
                    <td className="align-top text-xs text-muted">{formatDate(g.expires_at, 'Never')}</td>
                    <td className="align-top">
                      <Badge variant={status.variant}>{status.label}</Badge>
                    </td>
                    <td className="align-top">
                      {!g.revoked_at && (
                        <button
                          onClick={() => {
                            if (window.confirm(`Revoke ${g.delegate.subject}'s access to "${wallet.name}"?`)) {
                              revoke.mutate(g)
                            }
                          }}
                          disabled={revoke.isPending}
                          className="text-muted hover:text-danger disabled:opacity-50 transition-colors"
                          title="Revoke grant"
                          aria-label={`Revoke grant for ${g.delegate.subject}`}
                        >
                          <Trash2 size={14} />
                        </button>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}

function Signatures({ walletId, chain }: { walletId: string; chain: string }) {
  const sigs = useQuery({
    queryKey: ['wallet-signatures', walletId],
    queryFn: () => listWalletSignatures(walletId),
    retry: false,
    staleTime: 0,
  })
  const rows = sigs.data ?? []
  return (
    <section className="mb-8">
      <div className="flex items-center gap-2 mb-3">
        <History size={14} className="text-accent" />
        <h3 className="text-sm font-semibold text-txt">Signing history</h3>
      </div>
      {sigs.isLoading ? (
        <Loading label="Loading signatures…" />
      ) : sigs.error ? (
        <Problem title="Could not load signing history" body={errorText(sigs.error)} />
      ) : rows.length === 0 ? (
        <p className="text-xs text-muted bg-surface border border-border rounded-xl p-5">
          Nothing has been signed with this wallet yet.
        </p>
      ) : (
        <div className="bg-surface border border-border rounded-xl overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>When</th>
                <th>Kind</th>
                <th>Chain</th>
                <th>To</th>
                <th>Cost</th>
                <th>Token</th>
                <th>Agent</th>
                <th>Tx hash</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => (
                <tr key={s.id}>
                  <td className="text-xs text-muted whitespace-nowrap">{formatDate(s.created_at)}</td>
                  <td>
                    <Badge variant={s.status === 'unknown' ? 'warn' : 'muted'}>
                      {s.status && s.status !== 'paid' ? `${s.kind} (${s.status})` : s.kind}
                    </Badge>
                  </td>
                  <td className="text-xs">{chain === 'evm' ? chainName(s.chain_id) : walletChain(chain).name}</td>
                  <td>{s.to ? <AddressText address={s.to} /> : <span className="text-muted">—</span>}</td>
                  <td className="text-xs whitespace-nowrap">{s.cost_wei ? (chain === 'evm' ? formatEth(s.cost_wei) : formatCoin(s.cost_wei, chain)) : '—'}</td>
                  <td className="text-xs">
                    {s.token ? (
                      <span title={s.token.contract}>
                        {s.token.function} {s.token.amount ?? ''}
                        {s.token.to ? ` → ${shortAddress(s.token.to)}` : ''}
                      </span>
                    ) : (
                      <span className="text-muted">—</span>
                    )}
                  </td>
                  <td className="text-xs">
                    <span className="font-mono" title={s.agent.subject}>
                      {shortAddress(s.agent.subject)}
                    </span>
                    {s.agent.instance && <span className="text-muted"> · {s.agent.instance}</span>}
                  </td>
                  <td>{s.tx_hash ? <AddressText address={s.tx_hash} /> : <span className="text-muted">—</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}

function DangerZone({ wallet, isOwner }: { wallet: Wallet; isOwner: boolean }) {
  const [confirming, setConfirming] = useState(false)
  const [exported, setExported] = useState<ExportedKey | null>(null)
  const nwc = !!walletChain(wallet.chain).nwc
  const { toast } = useToast()
  const qc = useQueryClient()
  const archive = useMutation({
    mutationFn: () => archiveWallet(wallet.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['wallets'] })
      qc.invalidateQueries({ queryKey: ['wallet', wallet.id] })
      qc.invalidateQueries({ queryKey: ['wallet-grants', wallet.id] })
      qc.invalidateQueries({ queryKey: ['wallet-seeds'] })
      toast(`Archived "${wallet.name}"`, 'success')
    },
    onError: (err: Error) => toast(errorText(err), 'error'),
  })
  const archived = wallet.archived_at !== null

  return (
    <section>
      <div className="flex items-center gap-2 mb-3">
        <KeyRound size={14} className="text-danger" />
        <h3 className="text-sm font-semibold text-txt">Key</h3>
      </div>
      {exported && (
        <ExportedSecretPanel
          title={`${nwc ? 'Connection URI' : 'Private key'} for "${wallet.name}"`}
          fields={[{ label: nwc ? 'Connection URI' : 'Private key', value: exported.private_key }]}
          onDismiss={() => setExported(null)}
        />
      )}
      {confirming && !exported && (
        <ExportConfirm
          what="private key"
          address={wallet.address}
          addressLabel="this wallet's address"
          run={(confirm) => exportWalletKey(wallet.id, confirm)}
          onExported={(r) => {
            setConfirming(false)
            setExported(r)
          }}
          onClose={() => setConfirming(false)}
        />
      )}
      <div className="bg-surface border border-border rounded-xl divide-y divide-border">
        <div className="flex items-center justify-between gap-4 p-5">
          <div>
            <p className="text-sm text-txt">Export private key</p>
            <p className="text-xs text-muted mt-1">
              {wallet.seed_id
                ? "This account's key is derived from its seed phrase. Owners only; every export is recorded."
                : 'Owners only. Every export is recorded in the audit log.'}
            </p>
          </div>
          <button
            onClick={() => setConfirming(true)}
            disabled={!isOwner || confirming || exported !== null}
            title={isOwner ? undefined : 'Only an owner can export a key'}
            className={DANGER_BUTTON}
          >
            <KeyRound size={12} />
            Export key
          </button>
        </div>
        <div className="flex items-center justify-between gap-4 p-5">
          <div>
            <p className="text-sm text-txt">Archive wallet</p>
            <p className="text-xs text-muted mt-1">
              Stops all signing and revokes every grant. The key is kept, so an owner can still export it.
            </p>
          </div>
          <button
            onClick={() => {
              if (window.confirm(`Archive "${wallet.name}"? Every grant on it is revoked. This cannot be undone.`)) {
                archive.mutate()
              }
            }}
            disabled={archived || archive.isPending}
            className={DANGER_BUTTON}
          >
            <Archive size={12} />
            {archived ? 'Archived' : 'Archive'}
          </button>
        </div>
      </div>
    </section>
  )
}

/** A Lightning wallet's balance, asked live from its wallet service. */
function LightningBalancePanel({ walletId }: { walletId: string }) {
  const bal = useQuery({
    queryKey: ['wallet-balance', walletId],
    queryFn: () => lightningBalance(walletId),
    retry: false,
    staleTime: 30_000,
  })
  return (
    <div className="bg-surface border border-border rounded-xl p-5 mb-8 flex items-center gap-8">
      <div>
        <p className="text-xs text-muted mb-1">Balance</p>
        <p className="text-sm text-txt">
          {bal.isLoading
            ? 'Asking the wallet…'
            : bal.error
              ? errorText(bal.error as Error)
              : bal.data?.balance_msat === null || bal.data?.balance_msat === undefined
                ? '—'
                : formatCoin(String(bal.data.balance_msat), 'lightning')}
        </p>
      </div>
      {bal.data?.info?.alias && (
        <div>
          <p className="text-xs text-muted mb-1">Wallet</p>
          <p className="text-sm text-txt">
            {bal.data.info.alias}
            {bal.data.info.network ? ` (${bal.data.info.network})` : ''}
          </p>
        </div>
      )}
      {bal.data && (
        <div>
          <p className="text-xs text-muted mb-1">Relay</p>
          <p className="text-xs font-mono text-txt">{bal.data.relays.join(', ')}</p>
        </div>
      )}
    </div>
  )
}

export default function WalletDetail() {
  const { id = '' } = useParams()
  const me = useQuery({ queryKey: ['me'], queryFn: currentUser, retry: false, staleTime: 0 })
  const wallet = useQuery({ queryKey: ['wallet', id], queryFn: () => getWallet(id), retry: false, staleTime: 0 })
  const seeds = useQuery({
    queryKey: ['wallet-seeds'],
    queryFn: listSeeds,
    retry: false,
    enabled: !!wallet.data?.seed_id,
  })
  const isOwner = me.data?.roles.includes('owner') ?? false
  const w = wallet.data
  const seed = w?.seed_id ? seeds.data?.find((s) => s.id === w.seed_id) : undefined

  return (
    <div>
      <div className="flex items-center gap-3 px-6 py-4 border-b border-border">
        <Link to="/wallets" className="text-muted hover:text-txt" aria-label="Back to wallets">
          <ArrowLeft size={16} />
        </Link>
        <h2 className="text-sm font-semibold text-txt">{w?.name ?? 'Wallet'}</h2>
        {w && <Badge variant={w.archived_at ? 'muted' : 'success'}>{w.archived_at ? 'Archived' : 'Active'}</Badge>}
      </div>
      <div className="px-6 py-4">
        {wallet.isLoading ? (
          <Loading label="Loading wallet…" />
        ) : wallet.error ? (
          <Problem {...loadProblem(wallet.error)} />
        ) : w ? (
          <>
            <div className="bg-surface border border-border rounded-xl p-5 mb-8 grid grid-cols-2 gap-x-8 gap-y-4">
              <div className="col-span-2">
                <p className="text-xs text-muted mb-1">Address</p>
                <AddressText address={w.address} full />
              </div>
              <div>
                <p className="text-xs text-muted mb-1">Chain</p>
                <p className="text-sm text-txt">{w.chain === 'evm' ? 'EVM (any EVM chain)' : walletChain(w.chain).name}</p>
              </div>
              <div>
                <p className="text-xs text-muted mb-1">Source</p>
                <p className="text-sm text-txt">
                  {walletChain(w.chain).nwc ? (
                    'Nostr Wallet Connect connection'
                  ) : w.seed_id ? (
                    <>
                      {seed ? seed.name : 'Seed phrase'}{' '}
                      <span className="font-mono text-xs text-muted">{w.derivation_path}</span>
                    </>
                  ) : (
                    'Single private key'
                  )}
                </p>
              </div>
              <div>
                <p className="text-xs text-muted mb-1">Created</p>
                <p className="text-sm text-txt">{formatDate(w.created_at)}</p>
              </div>
              <div>
                <p className="text-xs text-muted mb-1">Archived</p>
                <p className="text-sm text-txt">{formatDate(w.archived_at, 'No')}</p>
              </div>
            </div>
            {walletChain(w.chain).nwc && !w.archived_at && <LightningBalancePanel walletId={w.id} />}
            <Grants wallet={w} />
            <Signatures walletId={w.id} chain={w.chain} />
            <DangerZone wallet={w} isOwner={isOwner} />
          </>
        ) : null}
      </div>
    </div>
  )
}

