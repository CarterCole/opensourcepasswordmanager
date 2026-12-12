import { useEffect, useState } from 'react'
import { keepPreviousData, useInfiniteQuery } from '@tanstack/react-query'
import { ScrollText, Search, Loader2, RefreshCw } from 'lucide-react'
import { listAuditEvents, type AuditEvent } from '../api/client'
import { errorText } from '../api/errors'
import { EmptyState } from '../components/EmptyState'
import { LoadProblem } from '../components/LoadProblem'
import { Badge } from '../components/Badge'

type Variant = 'success' | 'danger' | 'warn' | 'accent' | 'muted' | 'default'

// First match wins, so the destructive actions come before their broader families.
const ACTION_COLORS: [RegExp, Variant][] = [
  [/failed|denied|delete|destroy|purge|revoke|remove|deactivate|disable/, 'danger'],
  [/^auth\./, 'warn'],
  [/read|list|describe/, 'success'],
  [/write|create|assign|register|enable|restore/, 'accent'],
]

function actionBadgeVariant(action: string): Variant {
  return ACTION_COLORS.find(([pattern]) => pattern.test(action))?.[1] ?? 'default'
}

/** The start of the local day `date` (YYYY-MM-DD), `offset` days later, as RFC 3339. */
function dayStart(date: string, offset = 0): string | undefined {
  if (!date) return undefined
  const d = new Date(`${date}T00:00:00`)
  d.setDate(d.getDate() + offset)
  return d.toISOString()
}

/** `value`, once it has stopped changing for a moment. */
function useDebounced(value: string, ms = 300): string {
  const [settled, setSettled] = useState(value)
  useEffect(() => {
    const timer = setTimeout(() => setSettled(value), ms)
    return () => clearTimeout(timer)
  }, [value, ms])
  return settled
}

function details(event: AuditEvent): string {
  return Object.entries(event.metadata)
    .filter(([key, value]) => key !== 'mount' && value !== null)
    .map(([key, value]) => `${key}: ${typeof value === 'object' ? JSON.stringify(value) : value}`)
    .join(', ')
}

const DATE_INPUT =
  'bg-bg border border-border rounded-lg px-2 py-1.5 text-xs text-txt focus:outline-none focus:border-accent'

export default function AuditLog() {
  const [search, setSearch] = useState('')
  const [startDate, setStartDate] = useState('')
  const [endDate, setEndDate] = useState('')
  const q = useDebounced(search.trim())

  // Filtering happens on the server, so it covers the whole log, not just what is loaded.
  const log = useInfiniteQuery({
    queryKey: ['audit', q, startDate, endDate],
    queryFn: ({ pageParam }) =>
      listAuditEvents({
        before: pageParam,
        q,
        from: dayStart(startDate),
        to: dayStart(endDate, 1), // the end date is included
      }),
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (page) => page.next_before ?? undefined,
    placeholderData: keepPreviousData,
    retry: false,
    staleTime: 0,
  })

  const events = log.data?.pages.flatMap((page) => page.events) ?? []
  const filtered = Boolean(search || startDate || endDate)

  return (
    <div>
      <div className="flex items-center justify-between px-6 py-4 border-b border-border">
        <h2 className="text-sm font-semibold text-txt">Audit Log</h2>
        <div className="flex items-center gap-3">
          {log.data && (
            <Badge variant="muted">
              {events.length}
              {log.hasNextPage ? '+' : ''} {events.length === 1 && !log.hasNextPage ? 'event' : 'events'}
            </Badge>
          )}
          <button
            onClick={() => log.refetch()}
            disabled={log.isFetching}
            className="text-muted hover:text-txt disabled:opacity-50 transition-colors"
            title="Refresh"
            aria-label="Refresh"
          >
            <RefreshCw size={14} className={log.isFetching ? 'animate-spin' : ''} />
          </button>
        </div>
      </div>

      {/* Filter bar */}
      <div className="flex items-center gap-3 px-6 py-3 border-b border-border bg-surface">
        <div className="relative flex-1 max-w-xs">
          <Search size={13} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted pointer-events-none" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by action, actor, resource…"
            aria-label="Filter"
            className="w-full bg-bg border border-border rounded-lg pl-8 pr-3 py-1.5 text-xs text-txt placeholder:text-muted focus:outline-none focus:border-accent"
          />
        </div>
        <div className="flex items-center gap-2 text-xs text-muted">
          <span>From</span>
          <input
            type="date"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
            aria-label="From date"
            className={DATE_INPUT}
          />
          <span>to</span>
          <input
            type="date"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
            aria-label="To date"
            className={DATE_INPUT}
          />
        </div>
        {filtered && (
          <button
            onClick={() => { setSearch(''); setStartDate(''); setEndDate('') }}
            className="text-xs text-muted hover:text-txt"
          >
            Clear
          </button>
        )}
      </div>

      {/* Content */}
      {log.isLoading ? (
        <div className="flex items-center gap-2 text-muted text-sm p-8">
          <Loader2 size={16} className="animate-spin" />
          Loading audit events…
        </div>
      ) : log.error && !log.data ? (
        <div className="px-6 py-8">
          <LoadProblem error={log.error} subject="the audit log" />
        </div>
      ) : events.length === 0 ? (
        <EmptyState
          icon={ScrollText}
          title={filtered ? 'No matching events' : 'No audit events yet'}
          description={
            filtered
              ? 'Nothing in the log matches these filters.'
              : 'Secret access, refusals and failures, sign-ins and administration appear here as they happen.'
          }
        />
      ) : (
        <>
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Resource</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
                  <tr key={event.id}>
                    <td className="text-xs font-mono text-muted whitespace-nowrap">
                      {new Date(event.timestamp).toLocaleString()}
                    </td>
                    <td className="text-xs font-mono">
                      {event.actor ?? '—'}
                      {event.actor_type && event.actor_type !== event.actor && (
                        <span className="ml-2 text-muted">{event.actor_type.replace('_', ' ')}</span>
                      )}
                    </td>
                    <td>
                      <Badge variant={actionBadgeVariant(event.action)}>{event.action}</Badge>
                    </td>
                    <td
                      className="text-xs font-mono text-muted max-w-xs truncate"
                      title={event.resource ?? undefined}
                    >
                      {event.resource ?? event.resource_type ?? '—'}
                    </td>
                    <td className="text-xs text-muted max-w-xs truncate" title={details(event)}>
                      {details(event) || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-center gap-3 py-4">
            {log.error && <span className="text-xs text-danger">{errorText(log.error)}</span>}
            {log.hasNextPage && (
              <button
                onClick={() => log.fetchNextPage()}
                disabled={log.isFetching}
                className="flex items-center gap-1.5 px-3 py-1.5 text-xs text-txt border border-border rounded-lg hover:bg-surface disabled:opacity-50 transition-colors"
              >
                {log.isFetchingNextPage && <Loader2 size={12} className="animate-spin" />}
                Load older events
              </button>
            )}
          </div>
        </>
      )}
    </div>
  )
}
