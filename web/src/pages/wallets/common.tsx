import { useState } from 'react'
import { AlertCircle, Copy, Eye, EyeOff, Loader2, ShieldAlert, X } from 'lucide-react'
import { useMutation } from '@tanstack/react-query'
import { ApiError } from '../../api/client'
import { useToast } from '../../components/Toast'

export const INPUT =
  'w-full bg-bg border border-border rounded-lg px-3 py-2 text-sm text-txt placeholder:text-muted focus:outline-none focus:border-accent'

export const PRIMARY_BUTTON =
  'flex items-center gap-1.5 bg-accent hover:bg-accent/90 disabled:opacity-50 disabled:cursor-not-allowed text-white rounded-lg px-3 py-1.5 text-xs font-medium transition-colors'

export const SECONDARY_BUTTON =
  'flex items-center gap-1.5 px-3 py-1.5 text-xs text-muted hover:text-txt border border-border rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed'

export const DANGER_BUTTON =
  'flex items-center gap-1.5 px-3 py-1.5 text-xs text-danger border border-danger/40 hover:bg-danger/10 rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed'

export function errorText(err: Error): string {
  return err instanceof ApiError ? err.detail : err.message
}

/** Why wallets cannot be shown, in terms of what to do about it. */
export function loadProblem(err: Error): { title: string; body: string } {
  const status = err instanceof ApiError ? err.status : 0
  if (status === 401) {
    return {
      title: 'This sign-in cannot manage wallets',
      body: 'Log out, then sign in with an owner or admin account or API key. The dev root token and namespace tokens are not accepted here, and an expired session has to sign in again.',
    }
  }
  if (status === 403) {
    return {
      title: 'Admin role required',
      body: 'Only owners and admins can see and manage wallets.',
    }
  }
  if (status === 404) {
    return {
      title: 'Wallets are not available on this server',
      body: 'Wallets need the PostgreSQL backend.',
    }
  }
  return { title: 'Could not load wallets', body: errorText(err) }
}

export function Problem({ title, body }: { title: string; body: string }) {
  return (
    <div className="flex items-start gap-3 bg-surface border border-border rounded-xl p-5">
      <AlertCircle size={16} className="text-warn flex-shrink-0 mt-0.5" />
      <div>
        <p className="text-sm font-medium text-txt">{title}</p>
        <p className="text-xs text-muted mt-1">{body}</p>
      </div>
    </div>
  )
}

export function Loading({ label }: { label: string }) {
  return (
    <div className="flex items-center gap-2 text-muted text-sm py-8">
      <Loader2 size={16} className="animate-spin" />
      {label}
    </div>
  )
}

export function formatDate(value: string | null | undefined, fallback = '—'): string {
  return value ? new Date(value).toLocaleString() : fallback
}

export const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/

export function sameAddress(a: string, b: string): boolean {
  return a.trim().toLowerCase() === b.trim().toLowerCase()
}

export function shortAddress(a: string): string {
  return a.length > 14 ? `${a.slice(0, 8)}…${a.slice(-6)}` : a
}

export async function copyText(text: string, toast: ReturnType<typeof useToast>['toast'], what: string) {
  try {
    // `clipboard` is missing on plain-HTTP origins other than localhost.
    await navigator.clipboard.writeText(text)
    toast(`${what} copied`, 'success')
  } catch {
    toast('Could not copy: select it and copy it manually', 'error')
  }
}

/** An address in monospace, shortened unless `full`, with a copy button. */
export function AddressText({ address, full = false }: { address: string; full?: boolean }) {
  const { toast } = useToast()
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-xs" title={address}>
      <span className={full ? 'break-all' : ''}>{full ? address : shortAddress(address)}</span>
      <button
        type="button"
        onClick={(e) => {
          e.preventDefault()
          e.stopPropagation()
          void copyText(address, toast, 'Address')
        }}
        className="text-muted hover:text-txt flex-shrink-0"
        aria-label="Copy address"
      >
        <Copy size={12} />
      </button>
    </span>
  )
}

export const CHAINS: { id: number; name: string }[] = [
  { id: 1, name: 'Ethereum' },
  { id: 8453, name: 'Base' },
  { id: 10, name: 'Optimism' },
  { id: 42161, name: 'Arbitrum One' },
  { id: 137, name: 'Polygon' },
  { id: 11155111, name: 'Sepolia' },
  { id: 84532, name: 'Base Sepolia' },
]

/** The chains a wallet can be on. */
export interface WalletChain {
  id: string
  name: string
  coin: string
  unit: string
  decimals: number
  /** What an imported key may look like. */
  keyHint: string
  keyPlaceholder: string
  /** Account `{i}` on the path common wallets for this chain use. */
  path: string
  /** Has extended public keys (BIP-32). */
  xpub: boolean
  /** What signed messages are, or null if the chain has no standard. */
  messages: string | null
  /** A Nostr Wallet Connect connection, not a key: no seed accounts, pays invoices. */
  nwc?: boolean
}

export const WALLET_CHAINS: WalletChain[] = [
  { id: 'evm', name: 'EVM', coin: 'ETH', unit: 'wei', decimals: 18, keyHint: '64 hex digits', keyPlaceholder: '0x…',
    path: "m/44'/60'/0'/0/{i}", xpub: true, messages: 'personal_sign' },
  { id: 'bitcoin', name: 'Bitcoin', coin: 'BTC', unit: 'sat', decimals: 8, keyHint: 'WIF (compressed) or 64 hex digits',
    keyPlaceholder: 'K… or L…', path: "m/84'/0'/0'/0/{i}", xpub: true, messages: 'Bitcoin signed messages (BIP-137)' },
  { id: 'bitcoin-testnet', name: 'Bitcoin testnet', coin: 'tBTC', unit: 'sat', decimals: 8,
    keyHint: 'WIF (compressed) or 64 hex digits', keyPlaceholder: 'c…', path: "m/84'/1'/0'/0/{i}", xpub: true,
    messages: 'Bitcoin signed messages (BIP-137)' },
  { id: 'solana', name: 'Solana', coin: 'SOL', unit: 'lamport', decimals: 9,
    keyHint: 'Base58 keypair (as Phantom exports it), a solana-keygen JSON array, or 64 hex digits',
    keyPlaceholder: 'Base58 keypair', path: "m/44'/501'/{i}'/0'", xpub: false, messages: 'off-chain text messages (signMessage)' },
  { id: 'stellar', name: 'Stellar', coin: 'XLM', unit: 'stroop', decimals: 7, keyHint: 'Secret seed (S…) or 64 hex digits',
    keyPlaceholder: 'S…', path: "m/44'/148'/{i}'", xpub: false, messages: 'SEP-53 signed messages' },
  { id: 'xrpl', name: 'XRP Ledger', coin: 'XRP', unit: 'drop', decimals: 6,
    keyHint: 'Family seed (s…, secp256k1) or 64 hex digits', keyPlaceholder: 's…', path: "m/44'/144'/0'/0/{i}",
    xpub: true, messages: null },
  { id: 'lightning', name: 'Lightning (NWC)', coin: 'sat', unit: 'msat', decimals: 3,
    keyHint: 'the Nostr Wallet Connect URI your Lightning wallet (Alby Hub, LNbits, Coinos…) gave for this connection',
    keyPlaceholder: 'nostr+walletconnect://…', path: '', xpub: false, messages: null, nwc: true },
]

export function walletChain(id: string): WalletChain {
  return WALLET_CHAINS.find((c) => c.id === id) ?? { ...WALLET_CHAINS[0], id, name: id }
}

/** Base units on a wallet's chain as an amount of its coin. */
export function formatCoin(units: string | null | undefined, chain: string): string {
  const c = walletChain(chain)
  return units === null || units === undefined ? '—' : `${formatUnits(units, c.decimals)} ${c.coin}`
}

export function chainName(id: number | null | undefined): string {
  if (id === null || id === undefined) return '—'
  return CHAINS.find((c) => c.id === id)?.name ?? `Chain ${id}`
}

/**
 * A decimal amount ("1.5") in base units (wei for 18 decimals), as a decimal string.
 * Throws on anything that is not a non-negative number with at most `decimals`
 * fractional digits.
 */
export function parseUnits(value: string, decimals: number): string {
  const v = value.trim()
  const m = /^(\d*)(?:\.(\d*))?$/.exec(v)
  if (!v || !m || (m[1] === '' && (m[2] ?? '') === '')) throw new Error(`"${value}" is not a number`)
  const frac = m[2] ?? ''
  if (frac.length > decimals) throw new Error(`"${value}" has more than ${decimals} decimal places`)
  const units = BigInt(m[1] || '0') * 10n ** BigInt(decimals) + BigInt((frac + '0'.repeat(decimals)).slice(0, decimals) || '0')
  return units.toString()
}

/** Base units back to a decimal amount, without trailing zeros. */
export function formatUnits(units: string | null | undefined, decimals: number): string {
  if (units === null || units === undefined) return '—'
  let n: bigint
  try {
    n = BigInt(units)
  } catch {
    return units
  }
  const base = 10n ** BigInt(decimals)
  const whole = n / base
  const frac = (n % base).toString().padStart(decimals, '0').replace(/0+$/, '')
  return frac ? `${whole}.${frac}` : whole.toString()
}

export function formatEth(wei: string | null | undefined): string {
  return wei === null || wei === undefined ? '—' : `${formatUnits(wei, 18)} ETH`
}

/**
 * A secret the owner just exported, hidden until asked for. It lives only in this
 * component's state, so it is gone once the panel is closed or the page is left.
 */
export function ExportedSecretPanel({
  title,
  fields,
  onDismiss,
}: {
  title: string
  fields: { label: string; value: string; multiline?: boolean }[]
  onDismiss: () => void
}) {
  const [shown, setShown] = useState(false)
  const { toast } = useToast()
  return (
    <div className="bg-surface border border-warn rounded-xl p-5 mb-4">
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="text-sm font-semibold text-txt">{title}</p>
          <p className="text-xs text-warn mt-1 mb-3">
            Anyone who sees this controls the funds. Store it offline, then close this panel. The export has been
            recorded in the audit log.
          </p>
        </div>
        <button onClick={onDismiss} className="text-muted hover:text-txt" aria-label="Close">
          <X size={16} />
        </button>
      </div>
      <div className="space-y-3">
        {fields.map((f) => (
          <div key={f.label}>
            <span className="block text-xs text-muted mb-1.5">{f.label}</span>
            <div className="flex gap-2 items-start">
              {f.multiline ? (
                <textarea
                  readOnly
                  value={f.value}
                  rows={3}
                  spellCheck={false}
                  aria-label={f.label}
                  className={`${INPUT} font-mono text-xs resize-none ${shown ? '' : 'text-security-disc'}`}
                />
              ) : (
                <input
                  readOnly
                  type={shown ? 'text' : 'password'}
                  value={f.value}
                  autoComplete="off"
                  aria-label={f.label}
                  onFocus={(e) => e.target.select()}
                  className={`${INPUT} font-mono text-xs`}
                />
              )}
              <button onClick={() => void copyText(f.value, toast, f.label)} className={PRIMARY_BUTTON}>
                <Copy size={12} />
                Copy
              </button>
            </div>
          </div>
        ))}
      </div>
      <div className="flex gap-2 mt-4">
        <button onClick={() => setShown((s) => !s)} className={SECONDARY_BUTTON}>
          {shown ? <EyeOff size={12} /> : <Eye size={12} />}
          {shown ? 'Hide' : 'Show'}
        </button>
        <button onClick={onDismiss} className={SECONDARY_BUTTON}>
          Done
        </button>
      </div>
    </div>
  )
}

/**
 * The owner-only export step: the address must be typed back before the server is
 * asked, and the server checks it again. The result is handed to `onExported` and
 * not kept in the query cache.
 */
export function ExportConfirm<T>({
  what,
  address,
  addressLabel,
  run,
  onExported,
  onClose,
}: {
  what: string
  address: string
  addressLabel: string
  run: (confirm: string) => Promise<T>
  onExported: (result: T) => void
  onClose: () => void
}) {
  const [typed, setTyped] = useState('')
  const { toast } = useToast()
  const mutation = useMutation({
    mutationFn: () => run(typed.trim()),
    gcTime: 0, // do not keep the secret in the mutation cache
    onSuccess: (r) => {
      setTyped('')
      onExported(r)
    },
    onError: (err: Error) => toast(errorText(err), 'error'),
  })
  const matches = sameAddress(typed, address)
  return (
    <form
      className="bg-surface border border-danger/40 rounded-xl p-5 mb-4"
      onSubmit={(e) => {
        e.preventDefault()
        if (matches && !mutation.isPending) mutation.mutate()
      }}
    >
      <div className="flex items-start justify-between gap-4 mb-3">
        <div className="flex items-start gap-2">
          <ShieldAlert size={16} className="text-danger flex-shrink-0 mt-0.5" />
          <div>
            <h3 className="text-sm font-semibold text-txt">Export {what}</h3>
            <p className="text-xs text-muted mt-1">
              This shows the {what} on screen. Anyone who has it can move everything this wallet holds, without any
              grant limits. To confirm, type {addressLabel}:
            </p>
            <p className="font-mono text-xs text-txt mt-2 break-all select-all">{address}</p>
          </div>
        </div>
        <button type="button" onClick={onClose} className="text-muted hover:text-txt" aria-label="Close">
          <X size={16} />
        </button>
      </div>
      <div className="flex gap-2">
        <input
          autoFocus
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          placeholder="0x…"
          autoComplete="off"
          spellCheck={false}
          aria-label={`Type ${addressLabel} to confirm`}
          className={`${INPUT} font-mono text-xs`}
        />
        <button
          type="submit"
          disabled={!matches || mutation.isPending}
          className="flex items-center gap-1.5 bg-danger hover:bg-danger/90 disabled:opacity-50 disabled:cursor-not-allowed text-white rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap"
        >
          {mutation.isPending && <Loader2 size={12} className="animate-spin" />}
          Export {what}
        </button>
      </div>
    </form>
  )
}
