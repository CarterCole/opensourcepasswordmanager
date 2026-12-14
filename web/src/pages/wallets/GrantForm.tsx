import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Bot, Loader2, Plus, Trash2, X } from 'lucide-react'
import { createGrant, type CreateGrant, type Recipients, type TokenLimit } from '../../api/client'
import { useToast } from '../../components/Toast'
import { ADDRESS_RE, CHAINS, INPUT, PRIMARY_BUTTON, SECONDARY_BUTTON, errorText, parseUnits, walletChain } from './common'

const LIFETIMES: { value: string; label: string; days: number | null }[] = [
  { value: '1d', label: '1 day', days: 1 },
  { value: '7d', label: '7 days', days: 7 },
  { value: '30d', label: '30 days', days: 30 },
  { value: '90d', label: '90 days', days: 90 },
  { value: '1y', label: '1 year', days: 365 },
  { value: 'never', label: 'Never expires', days: null },
]

interface RecipientState {
  any: boolean
  list: string
}

interface TokenState {
  key: number
  chainId: string
  contract: string
  symbol: string
  decimals: string
  recipients: RecipientState
  maxPerTx: string
  maxPerDay: string
  approvals: 'none' | 'any' | 'list'
  spenders: string
}

let nextTokenKey = 1

function newToken(chainId: number | undefined): TokenState {
  return {
    key: nextTokenKey++,
    chainId: chainId ? String(chainId) : '',
    contract: '',
    symbol: '',
    decimals: '6',
    recipients: { any: false, list: '' },
    maxPerTx: '',
    maxPerDay: '',
    approvals: 'none',
    spenders: '',
  }
}

/**
 * Addresses, one per line or comma-separated. EVM addresses are checked here;
 * other chains' addresses are checked (and put in canonical form) by the server.
 */
function parseAddresses(text: string, what: string, evm = true): string[] {
  const list = text
    .split(/[\s,]+/)
    .map((a) => a.trim())
    .filter(Boolean)
  if (list.length === 0) throw new Error(`${what}: list at least one address, or allow any`)
  const bad = evm ? list.find((a) => !ADDRESS_RE.test(a)) : undefined
  if (bad) throw new Error(`${what}: "${bad}" is not an address (0x and 40 hex digits)`)
  return list
}

function recipients(r: RecipientState, what: string, evm = true): Recipients {
  return r.any ? '*' : parseAddresses(r.list, what, evm)
}

function RecipientsField({
  label,
  value,
  onChange,
  anyLabel,
  placeholder = '0x… (one per line)',
}: {
  label: string
  value: RecipientState
  onChange: (v: RecipientState) => void
  anyLabel: string
  placeholder?: string
}) {
  return (
    <div>
      <span className="block text-xs text-muted mb-1.5">{label}</span>
      <div className="flex gap-4 mb-2 text-xs text-txt">
        <label className="flex items-center gap-1.5">
          <input type="radio" checked={!value.any} onChange={() => onChange({ ...value, any: false })} />
          Only these addresses
        </label>
        <label className="flex items-center gap-1.5">
          <input type="radio" checked={value.any} onChange={() => onChange({ ...value, any: true })} />
          {anyLabel}
        </label>
      </div>
      {!value.any && (
        <textarea
          value={value.list}
          onChange={(e) => onChange({ ...value, list: e.target.value })}
          rows={2}
          spellCheck={false}
          placeholder={placeholder}
          className={`${INPUT} font-mono text-xs`}
        />
      )}
    </div>
  )
}

function Check({
  checked,
  onChange,
  label,
  hint,
}: {
  checked: boolean
  onChange: (v: boolean) => void
  label: string
  hint?: string
}) {
  return (
    <label className="flex items-start gap-2 text-xs text-txt">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} className="mt-0.5" />
      <span>
        {label}
        {hint && <span className="block text-muted mt-0.5">{hint}</span>}
      </span>
    </label>
  )
}

export function GrantForm({
  walletId,
  chain = 'evm',
  onClose,
}: {
  walletId: string
  /** The wallet's chain: EVM grants name chain ids and tokens; others do not. */
  chain?: string
  onClose: () => void
}) {
  const native = chain !== 'evm'
  const info = walletChain(chain)
  const lightning = chain === 'lightning'
  const [networks, setNetworks] = useState<string[]>([lightning ? 'bitcoin' : 'public'])
  const [subject, setSubject] = useState('')
  const [device, setDevice] = useState('')
  const [instance, setInstance] = useState('')
  const [requireAgent, setRequireAgent] = useState(true)
  const [chainIds, setChainIds] = useState<number[]>([8453])
  const [customChains, setCustomChains] = useState('')
  const [to, setTo] = useState<RecipientState>({ any: false, list: '' })
  const [maxPerTx, setMaxPerTx] = useState('')
  const [maxPerDay, setMaxPerDay] = useState('')
  const [contractCalls, setContractCalls] = useState(false)
  const [messageSigning, setMessageSigning] = useState(false)
  const [tokens, setTokens] = useState<TokenState[]>([])
  const [lifetime, setLifetime] = useState('30d')
  const [note, setNote] = useState('')
  const [formError, setFormError] = useState<string | null>(null)
  const { toast } = useToast()
  const qc = useQueryClient()

  const allChains = (): number[] => {
    const extra = customChains
      .split(/[\s,]+/)
      .filter(Boolean)
      .map((c) => {
        if (!/^\d+$/.test(c) || Number(c) <= 0 || !Number.isSafeInteger(Number(c))) {
          throw new Error(`Other chain ids: "${c}" is not a chain id`)
        }
        return Number(c)
      })
    return [...new Set([...chainIds, ...extra])]
  }

  const build = (): CreateGrant => {
    if (!subject.trim().startsWith('did:')) throw new Error('Agent identity must be a DID, like did:kith:…')
    if (native) {
      if ((chain === 'stellar' || lightning) && networks.length === 0) throw new Error('Choose at least one network')
      const days = LIFETIMES.find((l) => l.value === lifetime)?.days ?? null
      return {
        delegate: {
          subject: subject.trim(),
          device: device.trim() || null,
          instance: instance.trim() || null,
          require_agent: requireAgent,
        },
        limits: {
          ...(chain === 'stellar' || lightning ? { networks } : {}),
          to: recipients(to, 'Recipients', false),
          max_per_tx: parseUnits(maxPerTx, info.decimals),
          max_per_day: maxPerDay.trim() ? parseUnits(maxPerDay, info.decimals) : null,
          allow_message_signing: messageSigning,
        },
        expires_at: days === null ? null : new Date(Date.now() + days * 86_400_000).toISOString(),
        note: note.trim() || null,
      }
    }
    const chains = allChains()
    if (chains.length === 0) throw new Error('Choose at least one chain')
    const tokenLimits: TokenLimit[] = tokens.map((t, i) => {
      const what = `Token ${t.symbol.trim() || i + 1}`
      if (!ADDRESS_RE.test(t.contract.trim())) throw new Error(`${what}: contract must be an address`)
      const decimals = Number(t.decimals)
      if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) {
        throw new Error(`${what}: decimals must be a whole number from 0 to 36`)
      }
      const chainId = Number(t.chainId)
      if (!chains.includes(chainId)) throw new Error(`${what}: choose one of the grant's chains`)
      return {
        chain_id: chainId,
        contract: t.contract.trim(),
        ...(t.symbol.trim() ? { symbol: t.symbol.trim() } : {}),
        to: recipients(t.recipients, `${what} recipients`),
        max_per_tx: parseUnits(t.maxPerTx, decimals),
        max_per_day: t.maxPerDay.trim() ? parseUnits(t.maxPerDay, decimals) : null,
        spenders:
          t.approvals === 'none' ? null : t.approvals === 'any' ? '*' : parseAddresses(t.spenders, `${what} spenders`),
      }
    })
    const days = LIFETIMES.find((l) => l.value === lifetime)?.days ?? null
    return {
      delegate: {
        subject: subject.trim(),
        device: device.trim() || null,
        instance: instance.trim() || null,
        require_agent: requireAgent,
      },
      limits: {
        chain_ids: chains,
        to: recipients(to, 'Recipients'),
        max_per_tx_wei: parseUnits(maxPerTx, 18),
        max_per_day_wei: maxPerDay.trim() ? parseUnits(maxPerDay, 18) : null,
        tokens: tokenLimits,
        allow_contract_calls: contractCalls,
        allow_message_signing: messageSigning,
      },
      expires_at: days === null ? null : new Date(Date.now() + days * 86_400_000).toISOString(),
      note: note.trim() || null,
    }
  }

  const mutation = useMutation({
    mutationFn: (body: CreateGrant) => createGrant(walletId, body),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['wallet-grants', walletId] })
      toast('Access granted', 'success')
      onClose()
    },
    onError: (err: Error) => setFormError(errorText(err)),
  })

  const submit = () => {
    setFormError(null)
    let body: CreateGrant
    try {
      body = build()
    } catch (e) {
      setFormError((e as Error).message)
      return
    }
    mutation.mutate(body)
  }

  const updateToken = (key: number, patch: Partial<TokenState>) =>
    setTokens((ts) => ts.map((t) => (t.key === key ? { ...t, ...patch } : t)))

  let chainOptions: number[] = chainIds
  try {
    chainOptions = allChains()
  } catch {
    /* shown on submit */
  }

  return (
    <form
      className="bg-surface border border-border rounded-xl p-5 mb-4"
      onSubmit={(e) => {
        e.preventDefault()
        if (!mutation.isPending) submit()
      }}
    >
      <div className="flex items-center justify-between mb-1">
        <h3 className="text-sm font-semibold text-txt">Grant an agent access</h3>
        <button type="button" onClick={onClose} className="text-muted hover:text-txt" aria-label="Close">
          <X size={16} />
        </button>
      </div>
      <p className="text-xs text-muted mb-4">
        The agent can ask secretd to sign within these limits. It never receives the key.
      </p>

      <div className="space-y-5">
        <fieldset className="space-y-3">
          <legend className="text-xs font-medium text-txt uppercase tracking-widest mb-2">Who</legend>
          <label className="block">
            <span className="block text-xs text-muted mb-1.5">Kith identity (DID)</span>
            <input
              autoFocus
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              placeholder="did:kith:…"
              spellCheck={false}
              className={`${INPUT} font-mono text-xs`}
            />
          </label>
          <div className="grid grid-cols-2 gap-4">
            <label className="block">
              <span className="block text-xs text-muted mb-1.5">Device (optional)</span>
              <input
                value={device}
                onChange={(e) => setDevice(e.target.value)}
                placeholder="Any device"
                spellCheck={false}
                className={`${INPUT} font-mono text-xs`}
              />
            </label>
            <label className="block">
              <span className="block text-xs text-muted mb-1.5">Instance label (optional, may end in *)</span>
              <input
                value={instance}
                onChange={(e) => setInstance(e.target.value)}
                placeholder="Any instance, e.g. worker-*"
                spellCheck={false}
                className={`${INPUT} font-mono text-xs`}
              />
            </label>
          </div>
          <Check
            checked={requireAgent}
            onChange={setRequireAgent}
            label="Only agent sign-ins"
            hint="Leave on so the person's own devices cannot use this grant by mistake."
          />
        </fieldset>

        {native && (
          <fieldset className="space-y-3">
            <legend className="text-xs font-medium text-txt uppercase tracking-widest mb-2">{info.name}</legend>
            {(chain === 'stellar' || lightning) && (
              <div className="flex gap-4 text-xs text-txt">
                {(lightning ? ['bitcoin', 'testnet', 'signet', 'regtest'] : ['public', 'testnet']).map((n) => (
                  <label key={n} className="flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={networks.includes(n)}
                      onChange={(e) =>
                        setNetworks((ns) => (e.target.checked ? [...ns, n] : ns.filter((x) => x !== n)))
                      }
                    />
                    {n === 'public' ? 'Public network' : n === 'bitcoin' ? 'Mainnet' : n[0].toUpperCase() + n.slice(1)}
                  </label>
                ))}
              </div>
            )}
            <RecipientsField
              label={lightning ? 'Payees' : 'Recipients'}
              value={to}
              onChange={setTo}
              anyLabel={lightning ? 'Any payee' : 'Any address'}
              placeholder={lightning ? 'Payee node public keys (66 hex digits), one per line' : 'Addresses, one per line'}
            />
            <div className="grid grid-cols-2 gap-4">
              <label className="block">
                <span className="block text-xs text-muted mb-1.5">
                  {lightning ? `Max per payment (${info.coin})` : `Max per transaction, fee included (${info.coin})`}
                </span>
                <input value={maxPerTx} onChange={(e) => setMaxPerTx(e.target.value)} inputMode="decimal" className={INPUT} />
              </label>
              <label className="block">
                <span className="block text-xs text-muted mb-1.5">Max per 24 hours ({info.coin}, optional)</span>
                <input
                  value={maxPerDay}
                  onChange={(e) => setMaxPerDay(e.target.value)}
                  placeholder="No daily cap"
                  inputMode="decimal"
                  className={INPUT}
                />
              </label>
            </div>
            {lightning ? (
              <p className="text-xs text-muted">
                The agent asks secretd to pay invoices; secretd checks the invoice against these limits and pays through
                the wallet's connection. Routing fees are counted toward the daily cap once paid, but not capped per
                payment: set a budget on the connection in your Lightning wallet as well. Amounts are in sats, to the
                millisat.
              </p>
            ) : (
            <p className="text-xs text-muted">
              Only {info.coin} transfers are signed. {chain.startsWith('bitcoin') ? 'Change back to the wallet is not counted. ' : ''}
              Amounts have {info.decimals} decimals.
            </p>
            )}
            {info.messages && (
              <Check
                checked={messageSigning}
                onChange={setMessageSigning}
                label={`Allow ${info.messages}`}
                hint="A signed message can be an off-chain authorization, such as a sign-in."
              />
            )}
          </fieldset>
        )}

        {!native && (
        <>
        <fieldset className="space-y-3">
          <legend className="text-xs font-medium text-txt uppercase tracking-widest mb-2">Chains</legend>
          <div className="flex flex-wrap gap-x-4 gap-y-2">
            {CHAINS.map((c) => (
              <label key={c.id} className="flex items-center gap-1.5 text-xs text-txt">
                <input
                  type="checkbox"
                  checked={chainIds.includes(c.id)}
                  onChange={(e) =>
                    setChainIds((ids) => (e.target.checked ? [...ids, c.id] : ids.filter((i) => i !== c.id)))
                  }
                />
                {c.name} <span className="text-muted">{c.id}</span>
              </label>
            ))}
          </div>
          <label className="block">
            <span className="block text-xs text-muted mb-1.5">Other chain ids (optional)</span>
            <input
              value={customChains}
              onChange={(e) => setCustomChains(e.target.value)}
              placeholder="e.g. 324, 59144"
              className={INPUT}
            />
          </label>
        </fieldset>

        <fieldset className="space-y-3">
          <legend className="text-xs font-medium text-txt uppercase tracking-widest mb-2">Native coin</legend>
          <RecipientsField label="Recipients" value={to} onChange={setTo} anyLabel="Any address" />
          <div className="grid grid-cols-2 gap-4">
            <label className="block">
              <span className="block text-xs text-muted mb-1.5">Max per transaction, gas included (ETH)</span>
              <input
                value={maxPerTx}
                onChange={(e) => setMaxPerTx(e.target.value)}
                placeholder="0.05"
                inputMode="decimal"
                className={INPUT}
              />
            </label>
            <label className="block">
              <span className="block text-xs text-muted mb-1.5">Max per 24 hours (ETH, optional)</span>
              <input
                value={maxPerDay}
                onChange={(e) => setMaxPerDay(e.target.value)}
                placeholder="No daily cap"
                inputMode="decimal"
                className={INPUT}
              />
            </label>
          </div>
          <p className="text-xs text-muted">
            Amounts are in the chain's native coin (ETH, or POL on Polygon), with 18 decimals.
          </p>
          <Check
            checked={contractCalls}
            onChange={setContractCalls}
            label="Allow other contract calls to these recipients"
            hint="Their effects are not decoded, so only the native coin they spend is capped."
          />
          <Check
            checked={messageSigning}
            onChange={setMessageSigning}
            label="Allow message signing (personal_sign)"
            hint="A signed message can be an off-chain authorization, such as a sign-in or a permit."
          />
        </fieldset>

        <fieldset className="space-y-3">
          <legend className="text-xs font-medium text-txt uppercase tracking-widest mb-2">ERC-20 tokens</legend>
          {tokens.length === 0 && <p className="text-xs text-muted">No tokens. Transfers of any ERC-20 are refused.</p>}
          {tokens.map((t) => (
            <div key={t.key} className="border border-border rounded-lg p-4 space-y-3">
              <div className="grid grid-cols-12 gap-3">
                <label className="block col-span-3">
                  <span className="block text-xs text-muted mb-1.5">Chain</span>
                  <select
                    value={t.chainId}
                    onChange={(e) => updateToken(t.key, { chainId: e.target.value })}
                    className={INPUT}
                  >
                    <option value="">Choose…</option>
                    {chainOptions.map((id) => (
                      <option key={id} value={id}>
                        {CHAINS.find((c) => c.id === id)?.name ?? `Chain ${id}`}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="block col-span-5">
                  <span className="block text-xs text-muted mb-1.5">Contract</span>
                  <input
                    value={t.contract}
                    onChange={(e) => updateToken(t.key, { contract: e.target.value })}
                    placeholder="0x…"
                    spellCheck={false}
                    className={`${INPUT} font-mono text-xs`}
                  />
                </label>
                <label className="block col-span-2">
                  <span className="block text-xs text-muted mb-1.5">Symbol</span>
                  <input
                    value={t.symbol}
                    onChange={(e) => updateToken(t.key, { symbol: e.target.value })}
                    placeholder="USDC"
                    maxLength={32}
                    className={INPUT}
                  />
                </label>
                <label className="block col-span-2">
                  <span className="block text-xs text-muted mb-1.5">Decimals</span>
                  <input
                    value={t.decimals}
                    onChange={(e) => updateToken(t.key, { decimals: e.target.value })}
                    inputMode="numeric"
                    className={INPUT}
                  />
                </label>
              </div>
              <RecipientsField
                label="Recipients"
                value={t.recipients}
                onChange={(v) => updateToken(t.key, { recipients: v })}
                anyLabel="Any address"
              />
              <div className="grid grid-cols-2 gap-4">
                <label className="block">
                  <span className="block text-xs text-muted mb-1.5">Max per transaction (tokens)</span>
                  <input
                    value={t.maxPerTx}
                    onChange={(e) => updateToken(t.key, { maxPerTx: e.target.value })}
                    placeholder="50"
                    inputMode="decimal"
                    className={INPUT}
                  />
                </label>
                <label className="block">
                  <span className="block text-xs text-muted mb-1.5">Max per 24 hours (tokens, optional)</span>
                  <input
                    value={t.maxPerDay}
                    onChange={(e) => updateToken(t.key, { maxPerDay: e.target.value })}
                    placeholder="No daily cap"
                    inputMode="decimal"
                    className={INPUT}
                  />
                </label>
              </div>
              <div>
                <span className="block text-xs text-muted mb-1.5">Approvals (allowances)</span>
                <select
                  value={t.approvals}
                  onChange={(e) => updateToken(t.key, { approvals: e.target.value as TokenState['approvals'] })}
                  className={INPUT}
                >
                  <option value="none">Refuse approvals</option>
                  <option value="list">Only to these spenders</option>
                  <option value="any">To any spender</option>
                </select>
                {t.approvals === 'list' && (
                  <textarea
                    value={t.spenders}
                    onChange={(e) => updateToken(t.key, { spenders: e.target.value })}
                    rows={2}
                    spellCheck={false}
                    placeholder="0x… (one per line)"
                    className={`${INPUT} font-mono text-xs mt-2`}
                  />
                )}
                {t.approvals !== 'none' && (
                  <p className="text-xs text-muted mt-1.5">An approval counts against the caps in full.</p>
                )}
              </div>
              <button
                type="button"
                onClick={() => setTokens((ts) => ts.filter((x) => x.key !== t.key))}
                className="flex items-center gap-1.5 text-xs text-muted hover:text-danger"
              >
                <Trash2 size={12} />
                Remove token
              </button>
            </div>
          ))}
          <button
            type="button"
            onClick={() => setTokens((ts) => [...ts, newToken(chainOptions[0])])}
            className={SECONDARY_BUTTON}
          >
            <Plus size={12} />
            Add token
          </button>
        </fieldset>

        </>
        )}

        <fieldset className="grid grid-cols-2 gap-4">
          <legend className="text-xs font-medium text-txt uppercase tracking-widest mb-2 col-span-2">Grant</legend>
          <label className="block">
            <span className="block text-xs text-muted mb-1.5">Expires</span>
            <select value={lifetime} onChange={(e) => setLifetime(e.target.value)} className={INPUT}>
              {LIFETIMES.map((l) => (
                <option key={l.value} value={l.value}>
                  {l.label}
                </option>
              ))}
            </select>
          </label>
          <label className="block">
            <span className="block text-xs text-muted mb-1.5">Note (optional)</span>
            <input
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="research agent"
              maxLength={1024}
              className={INPUT}
            />
          </label>
        </fieldset>

        {formError && <p className="text-xs text-danger">{formError}</p>}

        <div className="flex gap-2 pt-1">
          <button type="submit" disabled={!subject.trim() || !maxPerTx.trim() || mutation.isPending} className={PRIMARY_BUTTON}>
            {mutation.isPending ? <Loader2 size={12} className="animate-spin" /> : <Bot size={12} />}
            Grant access
          </button>
          <button type="button" onClick={onClose} className={SECONDARY_BUTTON}>
            Cancel
          </button>
        </div>
      </div>
    </form>
  )
}
