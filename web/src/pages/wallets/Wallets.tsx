import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Archive, ChevronRight, GitBranchPlus, KeyRound, Loader2, Plus, Sprout, Wallet as WalletIcon, X } from 'lucide-react'
import {
  archiveSeed,
  createSeed,
  createWallet,
  currentUser,
  deriveAccount,
  exportSeed,
  listSeeds,
  listWallets,
  type ExportedSeed,
  type Wallet,
  type WalletSeed,
} from '../../api/client'
import { Badge } from '../../components/Badge'
import { EmptyState } from '../../components/EmptyState'
import { useToast } from '../../components/Toast'
import {
  AddressText,
  DANGER_BUTTON,
  ExportConfirm,
  ExportedSecretPanel,
  INPUT,
  Loading,
  PRIMARY_BUTTON,
  Problem,
  SECONDARY_BUTTON,
  errorText,
  formatDate,
  loadProblem,
} from './common'

function useInvalidateWallets() {
  const qc = useQueryClient()
  return () => {
    qc.invalidateQueries({ queryKey: ['wallets'] })
    qc.invalidateQueries({ queryKey: ['wallet-seeds'] })
  }
}

function FormShell({
  title,
  onClose,
  onSubmit,
  children,
}: {
  title: string
  onClose: () => void
  onSubmit: () => void
  children: React.ReactNode
}) {
  return (
    <form
      className="bg-surface border border-border rounded-xl p-5 mb-4"
      autoComplete="off"
      onSubmit={(e) => {
        e.preventDefault()
        onSubmit()
      }}
    >
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-sm font-semibold text-txt">{title}</h3>
        <button type="button" onClick={onClose} className="text-muted hover:text-txt" aria-label="Close">
          <X size={16} />
        </button>
      </div>
      <div className="space-y-4">{children}</div>
    </form>
  )
}

function ModeToggle<T extends string>({
  value,
  onChange,
  options,
}: {
  value: T
  onChange: (v: T) => void
  options: { value: T; label: string }[]
}) {
  return (
    <div className="inline-flex rounded-lg border border-border p-0.5 bg-bg">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          onClick={() => onChange(o.value)}
          className={`px-3 py-1 text-xs rounded-md transition-colors ${
            value === o.value ? 'bg-accent-dim text-accent font-medium' : 'text-muted hover:text-txt'
          }`}
        >
          {o.label}
        </button>
      ))}
    </div>
  )
}

function CreateWalletForm({ onClose, onCreated }: { onClose: () => void; onCreated: (w: Wallet) => void }) {
  const [name, setName] = useState('')
  const [mode, setMode] = useState<'generate' | 'import'>('generate')
  const [key, setKey] = useState('')
  const { toast } = useToast()
  const invalidate = useInvalidateWallets()
  const mutation = useMutation({
    mutationFn: () =>
      createWallet({ name: name.trim(), ...(mode === 'import' ? { private_key: key.trim() } : {}) }),
    gcTime: 0, // the request held a key
    onSuccess: (w) => {
      setKey('')
      invalidate()
      toast(`Wallet "${w.name}" created`, 'success')
      onCreated(w)
    },
    onError: (err: Error) => toast(errorText(err), 'error'),
  })
  const ready = name.trim() && (mode === 'generate' || key.trim())
  return (
    <FormShell title="New wallet" onClose={onClose} onSubmit={() => ready && !mutation.isPending && mutation.mutate()}>
      <ModeToggle
        value={mode}
        onChange={setMode}
        options={[
          { value: 'generate', label: 'Generate a new key' },
          { value: 'import', label: 'Import a private key' },
        ]}
      />
      <label className="block">
        <span className="block text-xs text-muted mb-1.5">Name</span>
        <input
          autoFocus
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="treasury-ops"
          maxLength={128}
          className={INPUT}
        />
      </label>
      {mode === 'import' && (
        <label className="block">
          <span className="block text-xs text-muted mb-1.5">Private key (64 hex digits)</span>
          <input
            type="password"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            placeholder="0x…"
            autoComplete="new-password"
            spellCheck={false}
            className={`${INPUT} font-mono text-xs`}
          />
          <span className="block text-xs text-muted mt-1.5">
            Sealed on the server. It is never shown again except through an owner export.
          </span>
        </label>
      )}
      <div className="flex gap-2 pt-1">
        <button type="submit" disabled={!ready || mutation.isPending} className={PRIMARY_BUTTON}>
          {mutation.isPending ? <Loader2 size={12} className="animate-spin" /> : <WalletIcon size={12} />}
          {mode === 'import' ? 'Import wallet' : 'Create wallet'}
        </button>
        <button type="button" onClick={onClose} className={SECONDARY_BUTTON}>
          Cancel
        </button>
      </div>
    </FormShell>
  )
}

function CreateSeedForm({ onClose, onCreated }: { onClose: () => void; onCreated: (s: WalletSeed, generated: boolean) => void }) {
  const [name, setName] = useState('')
  const [mode, setMode] = useState<'generate' | 'import'>('generate')
  const [words, setWords] = useState(24)
  const [mnemonic, setMnemonic] = useState('')
  const [showMnemonic, setShowMnemonic] = useState(false)
  const [passphrase, setPassphrase] = useState('')
  const [accounts, setAccounts] = useState(1)
  const { toast } = useToast()
  const invalidate = useInvalidateWallets()
  const mutation = useMutation({
    mutationFn: () =>
      createSeed({
        name: name.trim(),
        accounts,
        ...(mode === 'import' ? { mnemonic: mnemonic.trim().split(/\s+/).join(' ') } : { words }),
        ...(passphrase ? { passphrase } : {}),
      }),
    gcTime: 0, // the request held the mnemonic
    onSuccess: (s) => {
      setMnemonic('')
      setPassphrase('')
      invalidate()
      toast(`Seed phrase "${s.name}" created`, 'success')
      onCreated(s, mode === 'generate')
    },
    onError: (err: Error) => toast(errorText(err), 'error'),
  })
  const ready = name.trim() && (mode === 'generate' || mnemonic.trim())
  return (
    <FormShell
      title="New seed phrase"
      onClose={onClose}
      onSubmit={() => ready && !mutation.isPending && mutation.mutate()}
    >
      <ModeToggle
        value={mode}
        onChange={setMode}
        options={[
          { value: 'generate', label: 'Generate a new phrase' },
          { value: 'import', label: 'Import a phrase' },
        ]}
      />
      <div className="grid grid-cols-3 gap-4">
        <label className="block col-span-2">
          <span className="block text-xs text-muted mb-1.5">Name</span>
          <input
            autoFocus
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="agents-hd"
            maxLength={100}
            className={INPUT}
          />
          <span className="block text-xs text-muted mt-1.5">Accounts are named "{name.trim() || 'name'} #0", "#1", …</span>
        </label>
        <label className="block">
          <span className="block text-xs text-muted mb-1.5">Accounts to derive now</span>
          <input
            type="number"
            min={1}
            max={20}
            value={accounts}
            onChange={(e) => setAccounts(Math.max(1, Math.min(20, Number(e.target.value) || 1)))}
            className={INPUT}
          />
        </label>
      </div>
      {mode === 'generate' ? (
        <label className="block">
          <span className="block text-xs text-muted mb-1.5">Words</span>
          <select value={words} onChange={(e) => setWords(Number(e.target.value))} className={INPUT}>
            {[12, 15, 18, 21, 24].map((n) => (
              <option key={n} value={n}>
                {n} words
              </option>
            ))}
          </select>
        </label>
      ) : (
        <div>
          <div className="flex items-center justify-between mb-1.5">
            <span className="text-xs text-muted">Recovery phrase (BIP-39)</span>
            <button type="button" onClick={() => setShowMnemonic((s) => !s)} className="text-xs text-muted hover:text-txt">
              {showMnemonic ? 'Hide' : 'Show'}
            </button>
          </div>
          <textarea
            value={mnemonic}
            onChange={(e) => setMnemonic(e.target.value)}
            rows={3}
            spellCheck={false}
            autoCorrect="off"
            autoCapitalize="off"
            aria-label="Recovery phrase"
            placeholder="twelve to twenty-four words separated by spaces"
            className={`${INPUT} font-mono text-xs resize-none ${showMnemonic ? '' : 'text-security-disc'}`}
          />
        </div>
      )}
      <label className="block">
        <span className="block text-xs text-muted mb-1.5">Passphrase (optional, the "25th word")</span>
        <input
          type="password"
          value={passphrase}
          onChange={(e) => setPassphrase(e.target.value)}
          autoComplete="new-password"
          className={INPUT}
        />
        {mode === 'import' && (
          <span className="block text-xs text-muted mt-1.5">
            A different passphrase gives different accounts. Check the first address after importing.
          </span>
        )}
      </label>
      <div className="flex gap-2 pt-1">
        <button type="submit" disabled={!ready || mutation.isPending} className={PRIMARY_BUTTON}>
          {mutation.isPending ? <Loader2 size={12} className="animate-spin" /> : <Sprout size={12} />}
          {mode === 'import' ? 'Import phrase' : 'Generate phrase'}
        </button>
        <button type="button" onClick={onClose} className={SECONDARY_BUTTON}>
          Cancel
        </button>
      </div>
    </FormShell>
  )
}

function DeriveForm({ seed, onClose }: { seed: WalletSeed; onClose: () => void }) {
  const [mode, setMode] = useState<'next' | 'index' | 'path'>('next')
  const [index, setIndex] = useState('')
  const [path, setPath] = useState("m/44'/60'/0'/0/0")
  const [name, setName] = useState('')
  const { toast } = useToast()
  const invalidate = useInvalidateWallets()
  const mutation = useMutation({
    mutationFn: () =>
      deriveAccount(seed.id, {
        ...(mode === 'index' ? { index: Number(index) } : {}),
        ...(mode === 'path' ? { path: path.trim() } : {}),
        ...(name.trim() ? { name: name.trim() } : {}),
      }),
    onSuccess: (w) => {
      invalidate()
      toast(`Derived ${w.derivation_path}`, 'success')
      onClose()
    },
    onError: (err: Error) => toast(errorText(err), 'error'),
  })
  const ready = mode === 'next' || (mode === 'index' ? /^\d+$/.test(index) : path.trim().startsWith('m/'))
  return (
    <form
      className="border-t border-border p-4 space-y-3 bg-bg/40"
      onSubmit={(e) => {
        e.preventDefault()
        if (ready && !mutation.isPending) mutation.mutate()
      }}
    >
      <ModeToggle
        value={mode}
        onChange={setMode}
        options={[
          { value: 'next', label: 'Next account' },
          { value: 'index', label: 'By index' },
          { value: 'path', label: 'Custom path' },
        ]}
      />
      <div className="grid grid-cols-2 gap-4">
        {mode === 'index' && (
          <label className="block">
            <span className="block text-xs text-muted mb-1.5">Index on m/44'/60'/0'/0/…</span>
            <input value={index} onChange={(e) => setIndex(e.target.value)} inputMode="numeric" className={INPUT} />
          </label>
        )}
        {mode === 'path' && (
          <label className="block">
            <span className="block text-xs text-muted mb-1.5">BIP-32 path</span>
            <input
              value={path}
              onChange={(e) => setPath(e.target.value)}
              spellCheck={false}
              className={`${INPUT} font-mono text-xs`}
            />
          </label>
        )}
        <label className="block">
          <span className="block text-xs text-muted mb-1.5">Name (optional)</span>
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder={`${seed.name} #…`} className={INPUT} />
        </label>
      </div>
      <div className="flex gap-2">
        <button type="submit" disabled={!ready || mutation.isPending} className={PRIMARY_BUTTON}>
          {mutation.isPending ? <Loader2 size={12} className="animate-spin" /> : <GitBranchPlus size={12} />}
          Derive account
        </button>
        <button type="button" onClick={onClose} className={SECONDARY_BUTTON}>
          Cancel
        </button>
      </div>
    </form>
  )
}

function SeedCard({ seed, isOwner, backupPrompt }: { seed: WalletSeed; isOwner: boolean; backupPrompt: boolean }) {
  const [deriving, setDeriving] = useState(false)
  const [confirming, setConfirming] = useState(false)
  const [exported, setExported] = useState<ExportedSeed | null>(null)
  const navigate = useNavigate()
  const { toast } = useToast()
  const invalidate = useInvalidateWallets()
  const archive = useMutation({
    mutationFn: () => archiveSeed(seed.id),
    onSuccess: () => {
      invalidate()
      toast(`Archived "${seed.name}" and its accounts`, 'success')
    },
    onError: (err: Error) => toast(errorText(err), 'error'),
  })
  const archived = seed.archived_at !== null

  return (
    <div className="mb-4">
      {exported && (
        <ExportedSecretPanel
          title={`Recovery phrase for "${seed.name}" (${exported.words} words)`}
          fields={[
            { label: 'Recovery phrase', value: exported.mnemonic, multiline: true },
            ...(exported.passphrase !== undefined ? [{ label: 'Passphrase', value: exported.passphrase }] : []),
          ]}
          onDismiss={() => setExported(null)}
        />
      )}
      {confirming && !exported && (
        <ExportConfirm
          what="recovery phrase"
          address={seed.first_address}
          addressLabel="the seed's first address"
          run={(confirm) => exportSeed(seed.id, confirm)}
          onExported={(r) => {
            setConfirming(false)
            setExported(r)
          }}
          onClose={() => setConfirming(false)}
        />
      )}
      <div className="bg-surface border border-border rounded-xl overflow-hidden">
        <div className="flex items-start justify-between gap-4 p-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <Sprout size={14} className="text-accent flex-shrink-0" />
              <p className="text-sm font-medium text-txt truncate">{seed.name}</p>
              <Badge variant="muted">{seed.words} words</Badge>
              {seed.has_passphrase && <Badge variant="accent">passphrase</Badge>}
              {archived && <Badge variant="muted">Archived</Badge>}
            </div>
            <p className="text-xs text-muted mt-1.5">
              First address <AddressText address={seed.first_address} /> · created {formatDate(seed.created_at)}
            </p>
            {backupPrompt && !archived && (
              <p className="text-xs text-warn mt-2">
                {isOwner
                  ? 'This phrase was generated on the server and has not been shown to anyone. Export it now and store it offline as a backup.'
                  : 'This phrase was generated on the server. Ask an owner to export it and store it offline as a backup.'}
              </p>
            )}
          </div>
          <div className="flex gap-2 flex-shrink-0">
            <button onClick={() => setDeriving((d) => !d)} disabled={archived} className={SECONDARY_BUTTON}>
              <GitBranchPlus size={12} />
              Derive
            </button>
            <button
              onClick={() => setConfirming(true)}
              disabled={!isOwner || confirming || exported !== null}
              title={isOwner ? undefined : 'Only an owner can export a recovery phrase'}
              className={DANGER_BUTTON}
            >
              <KeyRound size={12} />
              Export
            </button>
            <button
              onClick={() => {
                if (
                  window.confirm(
                    `Archive "${seed.name}" and all ${seed.accounts.length} of its accounts? Every grant on them is revoked. This cannot be undone.`
                  )
                ) {
                  archive.mutate()
                }
              }}
              disabled={archived || archive.isPending}
              className={DANGER_BUTTON}
              aria-label={`Archive ${seed.name}`}
              title="Archive seed and its accounts"
            >
              <Archive size={12} />
            </button>
          </div>
        </div>
        {deriving && <DeriveForm seed={seed} onClose={() => setDeriving(false)} />}
        {seed.accounts.length > 0 && (
          <table className="data-table border-t border-border">
            <thead>
              <tr>
                <th>Account</th>
                <th>Path</th>
                <th>Address</th>
                <th>Status</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {seed.accounts.map((a) => (
                <tr key={a.id} className="cursor-pointer" onClick={() => navigate(`/wallets/${a.id}`)}>
                  <td>{a.name}</td>
                  <td className="font-mono text-xs text-muted">{a.derivation_path}</td>
                  <td>
                    <AddressText address={a.address} />
                  </td>
                  <td>
                    <Badge variant={a.archived_at ? 'muted' : 'success'}>{a.archived_at ? 'Archived' : 'Active'}</Badge>
                  </td>
                  <td className="text-right">
                    <ChevronRight size={14} className="text-muted inline" />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}

function WalletTable({ wallets, seeds }: { wallets: Wallet[]; seeds: WalletSeed[] }) {
  const navigate = useNavigate()
  return (
    <div className="bg-surface border border-border rounded-xl overflow-x-auto">
      <table className="data-table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Address</th>
            <th>Source</th>
            <th>Created</th>
            <th>Status</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {wallets.map((w) => {
            const seed = w.seed_id ? seeds.find((s) => s.id === w.seed_id) : undefined
            return (
              <tr key={w.id} className="cursor-pointer" onClick={() => navigate(`/wallets/${w.id}`)}>
                <td>{w.name}</td>
                <td>
                  <AddressText address={w.address} />
                </td>
                <td className="text-xs text-muted">
                  {w.seed_id ? (
                    <>
                      {seed?.name ?? 'Seed phrase'} <span className="font-mono">{w.derivation_path}</span>
                    </>
                  ) : (
                    'Private key'
                  )}
                </td>
                <td className="text-xs text-muted">{formatDate(w.created_at)}</td>
                <td>
                  <Badge variant={w.archived_at ? 'muted' : 'success'}>{w.archived_at ? 'Archived' : 'Active'}</Badge>
                </td>
                <td className="text-right">
                  <ChevronRight size={14} className="text-muted inline" />
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

export default function Wallets() {
  const [creating, setCreating] = useState<'wallet' | 'seed' | null>(null)
  const [showArchived, setShowArchived] = useState(false)
  const [newSeed, setNewSeed] = useState<string | null>(null)
  const navigate = useNavigate()
  const me = useQuery({ queryKey: ['me'], queryFn: currentUser, retry: false, staleTime: 0 })
  const wallets = useQuery({ queryKey: ['wallets'], queryFn: listWallets, retry: false, staleTime: 0 })
  const seeds = useQuery({ queryKey: ['wallet-seeds'], queryFn: listSeeds, retry: false, staleTime: 0 })
  const isOwner = me.data?.roles.includes('owner') ?? false
  const error = wallets.error ?? seeds.error
  const ready = wallets.isSuccess && seeds.isSuccess

  const allWallets = wallets.data ?? []
  const allSeeds = seeds.data ?? []
  const visibleSeeds = showArchived ? allSeeds : allSeeds.filter((s) => !s.archived_at)
  const visibleWallets = (showArchived ? allWallets : allWallets.filter((w) => !w.archived_at)).filter(
    (w) => !w.seed_id
  )
  const anyArchived = allWallets.some((w) => w.archived_at) || allSeeds.some((s) => s.archived_at)

  return (
    <div>
      <div className="flex items-center justify-between px-6 py-4 border-b border-border">
        <h2 className="text-sm font-semibold text-txt">Wallets</h2>
        <div className="flex items-center gap-3">
          {anyArchived && (
            <label className="flex items-center gap-1.5 text-xs text-muted">
              <input type="checkbox" checked={showArchived} onChange={(e) => setShowArchived(e.target.checked)} />
              Show archived
            </label>
          )}
          <button
            onClick={() => setCreating((c) => (c === 'seed' ? null : 'seed'))}
            disabled={!ready}
            className={SECONDARY_BUTTON}
          >
            <Sprout size={13} />
            New seed phrase
          </button>
          <button
            onClick={() => setCreating((c) => (c === 'wallet' ? null : 'wallet'))}
            disabled={!ready}
            className={PRIMARY_BUTTON}
          >
            <Plus size={13} />
            New wallet
          </button>
        </div>
      </div>

      <div className="px-6 py-4">
        {creating === 'wallet' && (
          <CreateWalletForm onClose={() => setCreating(null)} onCreated={(w) => navigate(`/wallets/${w.id}`)} />
        )}
        {creating === 'seed' && (
          <CreateSeedForm
            onClose={() => setCreating(null)}
            onCreated={(s, generated) => {
              setCreating(null)
              setNewSeed(generated ? s.id : null)
            }}
          />
        )}

        {wallets.isLoading || seeds.isLoading ? (
          <Loading label="Loading wallets…" />
        ) : error ? (
          <Problem {...loadProblem(error)} />
        ) : allWallets.length === 0 && allSeeds.length === 0 ? (
          <EmptyState
            icon={WalletIcon}
            title="No wallets yet"
            description="Create or import a wallet or a seed phrase, then grant Kith agents limited signing access. Agents never receive the key."
          />
        ) : (
          <>
            {visibleSeeds.length > 0 && (
              <section className="mb-8">
                <p className="text-xs text-muted font-medium uppercase tracking-widest mb-3">Seed phrases</p>
                {visibleSeeds.map((s) => (
                  <SeedCard key={s.id} seed={s} isOwner={isOwner} backupPrompt={newSeed === s.id} />
                ))}
              </section>
            )}
            <section>
              <p className="text-xs text-muted font-medium uppercase tracking-widest mb-3">Single-key wallets</p>
              {visibleWallets.length > 0 ? (
                <WalletTable wallets={visibleWallets} seeds={allSeeds} />
              ) : (
                <p className="text-xs text-muted bg-surface border border-border rounded-xl p-5">
                  No single-key wallets{showArchived ? '' : ' that are active'}.
                </p>
              )}
            </section>
          </>
        )}
      </div>
    </div>
  )
}
