import { useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import {
  ChevronDown,
  FileUp,
  Info,
  KeyRound,
  Loader2,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Trash2,
  X,
} from 'lucide-react'
import {
  createPasswordSource,
  deletePasswordSource,
  importPasswords,
  listPasswordSources,
  syncPasswordSource,
  updatePasswordSource,
  type ImportAction,
  type PasswordReport,
  type PasswordSource,
} from '../api/client'
import { Badge } from '../components/Badge'
import { useToast } from '../components/Toast'
import {
  DANGER_BUTTON,
  INPUT,
  PRIMARY_BUTTON,
  SECONDARY_BUTTON,
  Loading,
  Problem,
  errorText,
  loadProblem,
} from './wallets/common'

// ── import ────────────────────────────────────────────────────────────────────

type FileSource = 'google' | 'apple' | 'bitwarden' | 'other'

const FILE_SOURCES: { value: FileSource; label: string; how: string }[] = [
  {
    value: 'google',
    label: 'Google Password Manager',
    how: 'In Chrome, open passwords.google.com (or Google Password Manager → Settings) and choose “Export passwords”. You get a .csv file.',
  },
  {
    value: 'apple',
    label: 'Apple Passwords',
    how: 'On a Mac, open the Passwords app, then File → Export All Passwords to File… (or Safari → File → Export → Passwords). You get a .csv file.',
  },
  {
    value: 'bitwarden',
    label: 'Bitwarden / Vaultwarden file',
    how: 'In the web vault, Tools → Export vault, as “.json” or “.csv” (not encrypted). For an ongoing sync, add the account below instead.',
  },
  {
    value: 'other',
    label: 'Other (CSV or Credential Exchange)',
    how: 'Most managers export a CSV with url, username and password columns; Credential Exchange Format (.json) files work too.',
  },
]

const ACTION_BADGE: Record<ImportAction, 'success' | 'accent' | 'muted' | 'warn' | 'danger'> = {
  created: 'success',
  updated: 'accent',
  unchanged: 'muted',
  kept: 'muted',
  failed: 'danger',
  removed: 'warn',
}

function Counts({ r }: { r: Pick<PasswordReport, 'created' | 'updated' | 'unchanged' | 'kept' | 'failed' | 'duplicates' | 'removed'> & { skipped: number | unknown[] } }) {
  const skipped = Array.isArray(r.skipped) ? r.skipped.length : r.skipped
  const parts: [string, number][] = [
    ['new', r.created],
    ['updated', r.updated],
    ['unchanged', r.unchanged],
    ['kept', r.kept],
    ['removed', r.removed],
    ['merged duplicates', r.duplicates],
    ['skipped rows', skipped as number],
    ['failed', r.failed],
  ]
  return (
    <span className="text-xs text-muted">
      {parts
        .filter(([, n]) => n > 0)
        .map(([l, n]) => `${n} ${l}`)
        .join(' · ') || 'nothing to do'}
    </span>
  )
}

function ReportView({ report }: { report: PasswordReport }) {
  const [all, setAll] = useState(false)
  const changed = report.entries.filter((e) => e.action !== 'unchanged' && e.action !== 'kept')
  const shown = all ? report.entries : changed
  return (
    <div className="mt-4 space-y-3">
      <div className="flex items-center gap-2 flex-wrap">
        {report.dry_run && <Badge variant="warn">Preview, nothing written</Badge>}
        <Counts r={report} />
      </div>
      {report.entries.length > 0 && (
        <div className="bg-bg border border-border rounded-lg max-h-72 overflow-auto">
          <table className="data-table">
            <tbody>
              {shown.map((e) => (
                <tr key={e.path + e.action}>
                  <td className="w-24">
                    <Badge variant={ACTION_BADGE[e.action]}>{e.action}</Badge>
                  </td>
                  <td className="font-mono text-xs">
                    <Link to={`/secrets/secret/${e.path}`} className="hover:text-accent">
                      {e.path}
                    </Link>
                    {e.error && <span className="text-danger ml-2">{e.error}</span>}
                  </td>
                </tr>
              ))}
              {shown.length === 0 && (
                <tr>
                  <td className="text-xs text-muted">No changes.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
      {changed.length !== report.entries.length && (
        <button className="text-xs text-accent hover:underline" onClick={() => setAll((a) => !a)}>
          {all ? 'Show only changes' : `Show all ${report.entries.length} logins`}
        </button>
      )}
      {report.skipped.length > 0 && (
        <details className="text-xs text-muted">
          <summary className="cursor-pointer">{report.skipped.length} rows skipped</summary>
          <ul className="mt-1 space-y-0.5 font-mono">
            {report.skipped.slice(0, 200).map((s) => (
              <li key={s.row}>
                row {s.row}: {s.reason}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}

function Select<T extends string>({
  value,
  onChange,
  options,
}: {
  value: T
  onChange: (v: T) => void
  options: { value: T; label: string }[]
}) {
  return (
    <div className="relative">
      <select
        value={value}
        onChange={(e) => onChange(e.target.value as T)}
        className={`${INPUT} appearance-none pr-8`}
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
      <ChevronDown
        size={13}
        className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted pointer-events-none"
      />
    </div>
  )
}

function ImportCard() {
  const [source, setSource] = useState<FileSource>('google')
  const [folder, setFolder] = useState('logins')
  const [onExisting, setOnExisting] = useState<'update' | 'keep'>('update')
  const [file, setFile] = useState<{ name: string; content: string } | null>(null)
  const [report, setReport] = useState<PasswordReport | null>(null)
  const input = useRef<HTMLInputElement>(null)
  const { toast } = useToast()
  const qc = useQueryClient()

  const run = useMutation({
    mutationFn: (dry_run: boolean) =>
      importPasswords({
        content: file!.content,
        source,
        folder,
        on_existing: onExisting,
        dry_run,
      }),
    onSuccess: (r) => {
      setReport(r)
      if (!r.dry_run) {
        qc.invalidateQueries({ queryKey: ['secrets-list'] })
        toast(`Imported: ${r.created} new, ${r.updated} updated`, 'success')
        // The file holds every password in clear: do not keep it around.
        setFile(null)
        if (input.current) input.current.value = ''
      }
    },
    onError: (e: Error) => toast(errorText(e), 'error'),
  })

  const pick = async (f: File | undefined) => {
    setReport(null)
    if (!f) return setFile(null)
    setFile({ name: f.name, content: await f.text() })
  }

  const how = FILE_SOURCES.find((s) => s.value === source)!.how

  return (
    <section className="bg-surface border border-border rounded-xl p-5">
      <div className="flex items-center gap-2 mb-1">
        <FileUp size={15} className="text-accent" />
        <h3 className="text-sm font-semibold text-txt">Import an export file</h3>
      </div>
      <p className="text-xs text-muted mb-4">
        Google and Apple have no API for reading your passwords, so they come in as an export
        file. Import a fresh export any time: changed logins are updated, the rest are left
        alone, and the same site and username never appear twice.
      </p>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div>
          <label className="block text-xs text-muted mb-1.5">From</label>
          <Select value={source} onChange={setSource} options={FILE_SOURCES} />
        </div>
        <div>
          <label className="block text-xs text-muted mb-1.5">Into folder</label>
          <input
            value={folder}
            onChange={(e) => setFolder(e.target.value)}
            className={`${INPUT} font-mono`}
            placeholder="logins"
          />
        </div>
        <div>
          <label className="block text-xs text-muted mb-1.5">When a login is already here</label>
          <Select
            value={onExisting}
            onChange={setOnExisting}
            options={[
              { value: 'update', label: 'Update it from the file' },
              { value: 'keep', label: 'Keep what is here' },
            ]}
          />
        </div>
      </div>
      <div className="flex items-start gap-2 mt-3 text-xs text-muted">
        <Info size={13} className="flex-shrink-0 mt-0.5" />
        <span>{how}</span>
      </div>
      <div className="flex items-center gap-2 mt-4 flex-wrap">
        <input
          ref={input}
          type="file"
          accept=".csv,.json,text/csv,application/json"
          onChange={(e) => pick(e.target.files?.[0])}
          className="text-xs text-muted file:mr-3 file:px-3 file:py-1.5 file:rounded-lg file:border file:border-border file:bg-bg file:text-txt file:text-xs"
        />
        <button
          className={SECONDARY_BUTTON}
          disabled={!file || run.isPending}
          onClick={() => run.mutate(true)}
        >
          Preview
        </button>
        <button
          className={PRIMARY_BUTTON}
          disabled={!file || run.isPending}
          onClick={() => run.mutate(false)}
        >
          {run.isPending ? <Loader2 size={12} className="animate-spin" /> : <FileUp size={12} />}
          Import
        </button>
      </div>
      {file && (
        <p className="text-xs text-warn mt-2">
          {file.name} holds your passwords unencrypted. Delete it after importing.
        </p>
      )}
      {report && <ReportView report={report} />}
    </section>
  )
}

// ── Vaultwarden accounts ──────────────────────────────────────────────────────

const INTERVALS = [
  { value: '15', label: 'Every 15 minutes' },
  { value: '60', label: 'Every hour' },
  { value: '360', label: 'Every 6 hours' },
  { value: '1440', label: 'Every day' },
]

function AddSource({ onClose }: { onClose: () => void }) {
  const [f, setF] = useState({
    name: 'Vaultwarden',
    server_url: '',
    email: '',
    master_password: '',
    client_id: '',
    client_secret: '',
    folder: 'logins',
    interval: '60',
  })
  const [report, setReport] = useState<PasswordReport | null>(null)
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setF((x) => ({ ...x, [k]: e.target.value }))
  const { toast } = useToast()
  const qc = useQueryClient()

  const add = useMutation({
    mutationFn: () =>
      createPasswordSource({
        name: f.name,
        server_url: f.server_url,
        email: f.email,
        master_password: f.master_password,
        client_id: f.client_id || undefined,
        client_secret: f.client_secret || undefined,
        folder: f.folder,
        interval_minutes: Number(f.interval),
      }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ['password-sources'] })
      setF((x) => ({ ...x, master_password: '', client_secret: '' }))
      if ('error' in r.report) {
        toast(`Added, but the first sync failed: ${r.report.error}`, 'error')
        onClose()
      } else {
        toast('Vaultwarden account added and synced', 'success')
        setReport(r.report)
      }
    },
    onError: (e: Error) => toast(errorText(e), 'error'),
  })

  const field = (k: keyof typeof f, label: string, props: React.InputHTMLAttributes<HTMLInputElement> = {}) => (
    <div>
      <label className="block text-xs text-muted mb-1.5">{label}</label>
      <input value={f[k]} onChange={set(k)} className={INPUT} {...props} />
    </div>
  )

  return (
    <div className="bg-bg border border-border rounded-xl p-5 mb-4">
      <div className="flex items-center justify-between mb-4">
        <h4 className="text-sm font-semibold text-txt">Add a Vaultwarden account</h4>
        <button onClick={onClose} className="text-muted hover:text-txt" aria-label="Close">
          <X size={16} />
        </button>
      </div>
      {report ? (
        <>
          <p className="text-xs text-muted">First sync done.</p>
          <ReportView report={report} />
          <button className={`${SECONDARY_BUTTON} mt-4`} onClick={onClose}>
            Done
          </button>
        </>
      ) : (
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            add.mutate()
          }}
        >
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {field('name', 'Name')}
            {field('server_url', 'Server URL', { placeholder: 'https://vault.example.com', required: true })}
            {field('email', 'Account email', { type: 'email', required: true, autoComplete: 'off' })}
            {field('master_password', 'Master password', { type: 'password', required: true, autoComplete: 'new-password' })}
          </div>
          <div>
            <p className="text-xs text-muted mb-2">
              API key (recommended; needed when two-step login is on). In the web vault: Account
              settings → Security → Keys → View API key.
            </p>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {field('client_id', 'client_id', { placeholder: 'user.xxxxxxxx-…', className: `${INPUT} font-mono` })}
              {field('client_secret', 'client_secret', { type: 'password', autoComplete: 'new-password', className: `${INPUT} font-mono` })}
            </div>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {field('folder', 'Into folder', { className: `${INPUT} font-mono` })}
            <div>
              <label className="block text-xs text-muted mb-1.5">Sync</label>
              <Select value={f.interval} onChange={(v) => setF((x) => ({ ...x, interval: v }))} options={INTERVALS} />
            </div>
          </div>
          <p className="text-xs text-muted">
            The master password is needed to decrypt the vault. It is stored sealed with this
            server's key and never shown again. Logins come one way, from Vaultwarden to here; a
            login deleted in Vaultwarden is removed here too, unless it was changed here since.
          </p>
          <div className="flex gap-2">
            <button type="submit" className={PRIMARY_BUTTON} disabled={add.isPending}>
              {add.isPending ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />}
              {add.isPending ? 'Signing in and syncing…' : 'Add and sync'}
            </button>
            <button type="button" className={SECONDARY_BUTTON} onClick={onClose}>
              Cancel
            </button>
          </div>
        </form>
      )}
    </div>
  )
}

function when(t: string | null) {
  return t ? new Date(t).toLocaleString() : 'never'
}

function SourceRow({ s }: { s: PasswordSource }) {
  const { toast } = useToast()
  const qc = useQueryClient()
  const [report, setReport] = useState<PasswordReport | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: ['password-sources'] })

  const sync = useMutation({
    mutationFn: () => syncPasswordSource(s.id),
    onSuccess: (r) => {
      setReport(r)
      refresh()
      qc.invalidateQueries({ queryKey: ['secrets-list'] })
    },
    onError: (e: Error) => {
      refresh()
      toast(errorText(e), 'error')
    },
  })
  const toggle = useMutation({
    mutationFn: () => updatePasswordSource(s.id, { enabled: !s.enabled }),
    onSuccess: refresh,
    onError: (e: Error) => toast(errorText(e), 'error'),
  })
  const remove = useMutation({
    mutationFn: () => deletePasswordSource(s.id),
    onSuccess: () => {
      refresh()
      toast(`${s.name} removed; its logins stay`, 'success')
    },
    onError: (e: Error) => toast(errorText(e), 'error'),
  })

  return (
    <div className="border-t border-border first:border-t-0 px-5 py-4">
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="text-sm font-medium text-txt">{s.name}</span>
            {!s.enabled ? (
              <Badge variant="muted">paused</Badge>
            ) : s.last_error ? (
              <Badge variant="danger">failing</Badge>
            ) : (
              <Badge variant="success">syncing</Badge>
            )}
            {s.client_id && <Badge variant="muted">API key</Badge>}
          </div>
          <p className="text-xs text-muted mt-1">
            {s.email} on <span className="font-mono">{s.server_url}</span> → folder{' '}
            <Link className="font-mono hover:text-accent" to={`/secrets/secret/${s.folder}/`}>
              {s.folder}
            </Link>{' '}
            · every {s.interval_minutes >= 60 ? `${s.interval_minutes / 60} h` : `${s.interval_minutes} min`}
          </p>
          <p className="text-xs text-muted mt-1">
            Last sync {when(s.last_success_at)}
            {s.last_report && (
              <>
                {': '}
                <Counts r={s.last_report} />
              </>
            )}
          </p>
          {s.last_error && <p className="text-xs text-danger mt-1">Last attempt failed: {s.last_error}</p>}
        </div>
        <div className="flex gap-2">
          <button className={SECONDARY_BUTTON} disabled={sync.isPending} onClick={() => sync.mutate()}>
            {sync.isPending ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />}
            Sync now
          </button>
          <button className={SECONDARY_BUTTON} disabled={toggle.isPending} onClick={() => toggle.mutate()}>
            {s.enabled ? <Pause size={12} /> : <Play size={12} />}
            {s.enabled ? 'Pause' : 'Resume'}
          </button>
          <button
            className={DANGER_BUTTON}
            disabled={remove.isPending}
            onClick={() => {
              if (confirm(`Stop syncing ${s.name}? Logins already here stay.`)) remove.mutate()
            }}
          >
            <Trash2 size={12} />
          </button>
        </div>
      </div>
      {report && <ReportView report={report} />}
    </div>
  )
}

function SourcesCard() {
  const [adding, setAdding] = useState(false)
  const { data, isLoading, error } = useQuery({
    queryKey: ['password-sources'],
    queryFn: listPasswordSources,
    retry: false,
    refetchInterval: 60_000,
  })

  return (
    <section className="bg-surface border border-border rounded-xl">
      <div className="flex items-center justify-between px-5 py-4 border-b border-border">
        <div>
          <div className="flex items-center gap-2">
            <RefreshCw size={15} className="text-accent" />
            <h3 className="text-sm font-semibold text-txt">Vaultwarden sync</h3>
          </div>
          <p className="text-xs text-muted mt-1">
            Vaultwarden (and Bitwarden) accounts are read through their API on a schedule.
          </p>
        </div>
        {!adding && (
          <button className={PRIMARY_BUTTON} onClick={() => setAdding(true)}>
            <Plus size={13} />
            Add account
          </button>
        )}
      </div>
      <div className={adding ? 'p-5 pb-0' : ''}>{adding && <AddSource onClose={() => setAdding(false)} />}</div>
      {isLoading ? (
        <div className="p-5">
          <Loading label="Loading accounts…" />
        </div>
      ) : error ? (
        <div className="p-5">
          <Problem {...loadProblem(error as Error)} />
        </div>
      ) : data && data.length > 0 ? (
        data.map((s) => <SourceRow key={s.id} s={s} />)
      ) : (
        !adding && <p className="text-xs text-muted px-5 py-6">No Vaultwarden accounts yet.</p>
      )}
    </section>
  )
}

export default function Passwords() {
  return (
    <div>
      <div className="flex items-center gap-2 px-6 py-4 border-b border-border">
        <KeyRound size={15} className="text-accent" />
        <h2 className="text-sm font-semibold text-txt">Passwords</h2>
        <span className="text-xs text-muted">
          Bring in website logins from Google, Apple and Vaultwarden
        </span>
      </div>
      <div className="px-6 py-4 space-y-4 max-w-5xl">
        <SourcesCard />
        <ImportCard />
      </div>
    </div>
  )
}
