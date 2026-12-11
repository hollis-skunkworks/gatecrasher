# Changelog

## Unreleased

- Active runs (CW-20261211-0002): a window in the owner's interface that shows the runs holding
  Conduit's run slots on every gateway node, by principal (id, state, age, redacted command), with
  purges for one run, a principal's stale runs or all its pending runs. Gateways report with their
  existing producer key to `POST /api/gate/v1/runslots/report` and pick up the orders in the answer,
  so a hook-only machine needs no daemon. Each order records who asked and what the gateway did; the
  gateway marks each run `purged:gatecrasher:<user>`. Migration 00006 (`runslot_*` tables).
- Policy live mode (docs/policy.md). A rule decides for real only when all of these hold: it is
  `mode: live`; the owner's preferences turn `live` on and don't `kill` it; the owner approved a
  `policy-graduation` request for exactly its content (owner-only routes `policy/graduations`,
  with revoke); and the request is within the graduation's tier and rate ceilings. Decisions are
  signed as `policy:<rule>@<version>` with a `policy` explanation, and producers opt in per rule
  with `Expect.Policy`. Nothing is graduated by default.
- Backup evidence from the backup tools' own records: the nightly backup job's nightly SHA256SUMS and
  sources.sh (strong), and fleet-install's deploy backups (weak).
- Add the policy engine in shadow mode (docs/policy.md): rules (`policy.yaml`) and the owner's
  preferences (`preferences.yaml`) as data; each request is evaluated against them, the request
  context, Registry tool facts and backup evidence Gatecrasher checks itself, and the evaluation
  is stored and compared with the actual decision. Nothing is decided by policy yet. New optional
  `context` (request-context/v1) on the submit, in the digest when present. Cards carry `policy`.
  Owner-only routes: `/api/gate/v1/policy/{evaluations,report,replay}`. Seed rules and
  preferences in `internal/policy/seed/`.
- Surface v0.28.8: stacked pop-ups share the height, so a review batch under another pop-up keeps its actions in view.
- Surface v0.28.7: the review card scrolls with its actions pinned; the card modal closes with Esc, its X or a backdrop click (without answering); the Requests window no longer polls chat or align, which Gatecrasher does not serve.
- Fix: `identity recover` and `identity setup-link` (Substrate offline sign-in links) now start the identity module; they were unreachable.
- Add the owner's interface (`gatecrasher.ui`), Gatecrasher's first GUI: Surface's core
  (v0.28.5) with its approvals module, embedded on the same listener behind an owner gate
  (the owner key or `ui.owner_user`'s session, through Gatecrasher's identity). Review
  batches render with per-item decisions; the Requests window filters by tier, source and
  kind. Substrate moved to the Surface release's pin. The build embeds the page.
- Add review batches: kind `review` with `items` (id, digest, title, summary, facts,
  flags, editable fields). The request digest covers each item's id, digest and fields
  (`items` omitted when empty, so existing digests are unchanged). Decide takes per-item
  outcomes and edits; the signed decision carries `response.items` with each item's
  digest, and `Expect.Items` makes `Check` verify them. Approver agents can deny a review
  but never approve one. The request body limit is 256 KiB.
- Nobody decides a request they submitted (403 `not_decider`), whatever else they may
  decide.
- Fix: the owner can read and decide approvals. The owner is matched by
  `owner.principal` id on a verified caller (`user:<id>` session or `key:<id>` owner
  key); the operator-kind requirement, which a live identity never stamps, is gone.
  Startup warns when `owner.principal` has neither prefix. Tested through the real
  identity module.
- Gatecrasher is now the human-in-the-loop and approval service: it owns the inbox,
  the decisions and their routing. README, AGENTS and project.yaml reflect this.
- Add the version 1 approval contract: `api/openapi/gate-v1.yaml` (submit, get, await,
  withdraw, JWKS; signed EdDSA decisions; request_secret intake shapes) and
  `pkg/approvalapi` (types, RFC 8785 request digest, decision sign/verify/check).
- Serve the approval inbox: submit, get, await (capped at 60s), withdraw, decide and
  JWKS routes over an immutable request store with append-only decisions, shadow
  decisions and event log. Ground requests are approved on arrival; elevated ones by
  configured approver agents within per-class ceilings (with a shadow mode) or the
  owner; critical ones by the owner only. Decisions are signed with a persisted
  Ed25519 key. A sweeper expires due requests. The JWKS route needs the read scope.
- Serve approvals without the Tachyon binding; create the decision key only when
  approvals are configured; refuse to start with nothing configured.
- Add the surface fan-out: a server-sent event stream (`/api/gate/v1/events`, filtered
  to what the caller may read, resumable with Last-Event-ID) and signed webhooks to
  configured subscribers (HMAC-SHA256, at least once, with stored cursors).
- Add cards (`/api/gate/v1/approvals/{id}/card`; approve, choose, answer,
  request_secret) and the choice and question kinds, whose responses are signed into
  the decision.
- Add `secret_request`: the card posts the value write-only to the producer's intake on
  an allowed origin, and the producer reports it provided
  (`/secret-provided`). Gatecrasher stores only the reference.
- Add `auth.trust: warden`: accept Warden-issued EdDSA JWTs (aud gatecrasher) on the
  approval routes, as `warden:`-prefixed principals that are never the owner.
- Add docs/integration-guide.md for surfaces.

- Add an experimental Substrate host with enforced own identity and scoped HTTP API.
- Persist immutable routing snapshots, CAS updates, append-only observations,
  logical run reservations and one-use claims in file SQLite.
- Integrate the Tachyon native gate profile with separate producer and callback
  credentials, complete binding validation and fresh current-role assessments.
- Compose the SDK fingerprint recipe with host policy, environment, admission and
  execution reporting. Provide a bounded HTTP-only recipe CLI.
- Preserve native numeric/string identity and original prepared callbacks through
  fenced physical delivery, bounded by the earliest verified expiry.
- Retain consumed work across cancellation, uncertainty, credential rotation and
  restart. Clean up exact expired bindings without revoking replacements; report
  cleanup failures as unknown outcomes.
- Add real-auth HTTP, SDK, SQLite, concurrency, crash/reopen, physical-send and
  strict transport failure coverage, plus scoped build and release workflows.
