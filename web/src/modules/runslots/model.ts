/** The Active runs view's data (internal/runslots View) and its small helpers. */

export interface Run {
  id: string
  principal: string
  state: string
  created_at: string
  command: string
}

export interface Principal {
  principal: string
  pending: number
  approved: number
  running: number
  runs: Run[]
}

export interface Node {
  node: string
  source: string
  reported_at: string
  stale: boolean
  max_active: number
  approval_ttl_seconds: number
  active: number
  principals: Principal[]
}

export interface PurgeRequest {
  node: string
  run_ids?: string[]
  stale?: boolean
  older_than_seconds?: number
  all_pending?: boolean
  principal?: string
}

export interface Purge {
  id: string
  node: string
  order: PurgeRequest
  requested_by: string
  requested_at: string
  status: "pending" | "delivered" | "done" | "failed"
  delivered_at?: string
  done_at?: string
  result?: { id: string; purged: string[]; skipped?: Record<string, string>; error?: string }
}

export interface View {
  nodes: Node[]
  purges: Purge[]
}

/** How long ago iso was, from now (ms): "45s", "12m", "3h", "2d". */
export function age(iso: string, now: number): string {
  const s = Math.max(0, Math.round((now - Date.parse(iso)) / 1000))
  if (Number.isNaN(s)) return "?"
  if (s < 60) return `${s}s`
  if (s < 3600) return `${Math.floor(s / 60)}m`
  if (s < 86400) return `${Math.floor(s / 3600)}h`
  return `${Math.floor(s / 86400)}d`
}

/** A purge order in words. */
export function describeOrder(o: PurgeRequest): string {
  if (o.run_ids?.length) return o.run_ids.length === 1 ? `run ${o.run_ids[0]}` : `${o.run_ids.length} runs`
  if (o.all_pending) return `all pending of ${o.principal}`
  if (o.stale) return `stale (>${Math.round((o.older_than_seconds || 600) / 60)}m) of ${o.principal}`
  return "?"
}
