import { ApiError } from './client'

export function errorText(err: Error): string {
  return err instanceof ApiError ? err.detail : err.message
}
