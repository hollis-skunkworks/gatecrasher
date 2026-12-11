/**
 * Active runs: Conduit's run slots on every gateway node, by principal, as each gateway last
 * reported them (its timer reports every minute), with purges. A purge is an order the gateway
 * picks up on its next report; it then records each run as purged:<who> and reports back, and
 * the order's line below shows what it did. A running run is never purged (conduit cancel).
 */
import { type ModuleWeb, type ViewProps } from "@hollis-labs/surface-page/sdk"
import { useCallback, useEffect, useState } from "react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Empty, EmptyDescription, EmptyHeader } from "@/components/ui/empty"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { age, describeOrder, type Purge, type PurgeRequest, type View } from "./model"

const REFRESH_MS = 15_000

function stateTone(state: string): "warning" | "info" | "success" {
  if (state === "pending") return "warning"
  if (state === "approved") return "info"
  return "success"
}

function ActiveRuns({ api }: ViewProps) {
  const [view, setView] = useState<View | null>(null)
  const [error, setError] = useState("")
  const [busy, setBusy] = useState("")
  const [now, setNow] = useState(() => Date.now())

  const load = useCallback(() => {
    api
      .get<View>("view")
      .then((v) => {
        setView(v)
        setError("")
        setNow(Date.now())
      })
      .catch((e: Error) => setError(e.message))
  }, [api])
  useEffect(() => {
    load()
    const t = setInterval(load, REFRESH_MS)
    return () => clearInterval(t)
  }, [load])

  const purge = (key: string, req: PurgeRequest, confirmText?: string) => {
    if (confirmText && !window.confirm(confirmText)) return
    setBusy(key)
    api
      .post<Purge>("purge", req)
      .then(load)
      .catch((e: Error) => setError(e.message))
      .finally(() => setBusy(""))
  }

  // Runs with an order on the way: shown as such until the gateway reports back.
  const ordered = new Set<string>()
  for (const p of view?.purges ?? []) {
    if (p.status === "pending" || p.status === "delivered") for (const id of p.order.run_ids ?? []) ordered.add(`${p.node}/${id}`)
  }

  return (
    <div className="flex h-full min-h-0 flex-col">
      <header className="flex items-center gap-2 border-b px-3 py-2">
        <p className="flex-1 text-muted-foreground text-xs">
          Runs holding Conduit run slots (pending, approved, running), per gateway. A purge applies on the gateway's
          next report, within about a minute.
        </p>
        <Button variant="outline" size="sm" onClick={load}>
          Refresh
        </Button>
      </header>
      {error && <p className="px-3 py-1 text-destructive text-xs">{error}</p>}
      <div className="min-h-0 flex-1 overflow-auto p-3">
        {view && view.nodes.length === 0 && (
          <Empty>
            <EmptyHeader>
              <EmptyDescription>No gateway has reported its run slots yet.</EmptyDescription>
            </EmptyHeader>
          </Empty>
        )}
        {view?.nodes.map((n) => (
          <section key={n.node} className="mb-6">
            <h2 className="mb-1 flex flex-wrap items-center gap-2 font-medium text-sm">
              {n.node}
              <Badge variant="outline">{n.active} active</Badge>
              <span className="font-normal text-muted-foreground text-xs">
                limit {n.max_active || "?"} per principal · reported {age(n.reported_at, now)} ago
              </span>
              {n.stale && <Badge tone="attention">report is old</Badge>}
            </h2>
            {n.principals.length === 0 && <p className="text-muted-foreground text-xs">No active runs.</p>}
            {n.principals.map((p) => (
              <div key={p.principal} className="mb-3 rounded-md border">
                <div className="flex flex-wrap items-center gap-2 border-b bg-muted/40 px-2 py-1.5">
                  <span className="font-mono text-xs">{p.principal || "(no principal)"}</span>
                  <span className="text-muted-foreground text-xs">
                    {p.runs.length}
                    {n.max_active ? `/${n.max_active}` : ""} slots · {p.pending} pending · {p.approved} approved ·{" "}
                    {p.running} running
                  </span>
                  <span className="flex-1" />
                  <Button
                    variant="outline"
                    size="xs"
                    disabled={!!busy || p.pending + p.approved === 0}
                    onClick={() =>
                      purge(
                        `${n.node}/${p.principal}/stale`,
                        { node: n.node, principal: p.principal, stale: true, older_than_seconds: 600 },
                        `Purge ${p.principal}'s pending and approved runs older than 10 minutes on ${n.node}?`,
                      )
                    }
                  >
                    Purge stale (&gt;10m)
                  </Button>
                  <Button
                    variant="destructive"
                    size="xs"
                    disabled={!!busy || p.pending === 0}
                    onClick={() =>
                      purge(
                        `${n.node}/${p.principal}/pending`,
                        { node: n.node, principal: p.principal, all_pending: true },
                        `Purge all ${p.pending} pending run(s) of ${p.principal} on ${n.node}?`,
                      )
                    }
                  >
                    Purge all pending
                  </Button>
                </div>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Run</TableHead>
                      <TableHead>State</TableHead>
                      <TableHead>Age</TableHead>
                      <TableHead>Command (redacted)</TableHead>
                      <TableHead />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {p.runs.map((r) => (
                      <TableRow key={r.id}>
                        <TableCell className="font-mono">{r.id}</TableCell>
                        <TableCell>
                          <Badge tone={stateTone(r.state)}>{r.state}</Badge>
                        </TableCell>
                        <TableCell>{age(r.created_at, now)}</TableCell>
                        <TableCell className="max-w-[28rem] truncate font-mono" title={r.command}>
                          {r.command}
                        </TableCell>
                        <TableCell className="text-right">
                          {r.state === "running" ? (
                            <span className="text-muted-foreground">conduit cancel</span>
                          ) : ordered.has(`${n.node}/${r.id}`) ? (
                            <span className="text-muted-foreground">purge ordered</span>
                          ) : (
                            <Button
                              variant="ghost"
                              size="xs"
                              disabled={!!busy}
                              onClick={() => purge(`${n.node}/${r.id}`, { node: n.node, run_ids: [r.id] })}
                            >
                              Purge
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            ))}
          </section>
        ))}
        {view && view.purges.length > 0 && (
          <section>
            <h2 className="mb-1 font-medium text-sm">Purges</h2>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>When</TableHead>
                  <TableHead>Node</TableHead>
                  <TableHead>What</TableHead>
                  <TableHead>By</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {view.purges.map((p) => (
                  <TableRow key={p.id}>
                    <TableCell title={p.requested_at}>{age(p.requested_at, now)} ago</TableCell>
                    <TableCell>{p.node}</TableCell>
                    <TableCell>{describeOrder(p.order)}</TableCell>
                    <TableCell className="font-mono">{p.requested_by}</TableCell>
                    <TableCell>
                      {p.status}
                      {p.result &&
                        ` · ${p.result.purged.length} purged${
                          p.result.skipped ? `, ${Object.keys(p.result.skipped).length} skipped` : ""
                        }${p.result.error ? ` · ${p.result.error}` : ""}`}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </section>
        )}
      </div>
    </div>
  )
}

export default { views: { "runslots/main": ActiveRuns } } satisfies ModuleWeb
