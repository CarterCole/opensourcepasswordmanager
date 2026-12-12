import { AlertCircle } from 'lucide-react'
import { ApiError } from '../api/client'
import { errorText } from '../api/errors'

/** Why an admin page of the native API cannot be shown, in terms of what to do about it. */
function describe(err: Error, subject: string): { title: string; body: string } {
  const status = err instanceof ApiError ? err.status : 0
  if (status === 401) {
    return {
      title: `This sign-in cannot access ${subject}`,
      body: 'Log out, then sign in with an owner or admin account or API key. The dev root token and namespace tokens are not accepted here, and an expired session has to sign in again.',
    }
  }
  if (status === 403) {
    return {
      title: 'Admin role required',
      body: `Only owners and admins can access ${subject}.`,
    }
  }
  if (status === 404) {
    return {
      title: `This server does not offer ${subject}`,
      body: 'This needs the PostgreSQL backend. In SQLite mode, authenticate with SECRETD_DEV_ROOT_TOKEN.',
    }
  }
  return { title: `Could not load ${subject}`, body: errorText(err) }
}

export function LoadProblem({ error, subject }: { error: Error; subject: string }) {
  const { title, body } = describe(error, subject)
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
