# Policy: resolving each approval at the lowest safe level

Torque CW-20261201-0036. Status: v1 design, shadow mode only. Owner: Chrispian.

Gatecrasher decides as much as it safely can on the owner's behalf, and escalates only what
needs him. Each request resolves at the lowest level a rule allows:

1. **self**: the request is approved by policy, so the requesting agent proceeds within the
   rule's narrow, provable scope;
2. **agents**: approver agents holding `approve.<class>` decide, within the class ceiling;
3. **owner**: the human decides.

Every outcome is signed, names its decider, says why, and can be queried later.

## What does not change

- Tiers, approver classes, ceilings, shadow mode for classes, and signing keys stay as they are.
- Critical stays owner-only. The only exception is a rule the owner has graduated by name.
- **The submitter still never decides its own request.** "Self" does not mean the requester
  decides. It means Gatecrasher decides, as `policy:<rule>`, because the owner wrote or approved
  a rule that covers this exact case. The requester never signs anything.
- The engine fails closed: if no rule matches, a precondition can't be checked, or Registry
  data is missing or stale, the request escalates to the level it has today.
- Warden policy is untouched.

## Inputs

| Input | From | Trust |
|---|---|---|
| Request: kind, tier, principal, requested grant, purpose | the producer's submit | as today: the digest binds it |
| **Request context** (`context`, below): run, agent, cwd, command segments, paths and resources touched, their provenance, evidence references | the producer (Conduit) | bound into the request digest; facts the producer is trusted to know (it ran the command and keeps the run history) |
| Tool facts: `classification/2` effects, flag rules, review state (reviewed or proposed), provenance | the Registry, through a read key (`tool_classify`), cached for a short time | proposed classifications count as weaker evidence than reviewed ones |
| Preconditions with evidence, e.g. "a verified backup newer than 24 h" | checked by Gatecrasher itself against the backup record, never taken from a claim in the request | |
| Policy rules (`policy.yaml`) and owner preferences (`preferences.yaml`) | operator files, versioned by digest | owner-authored or owner-approved |

## Request context (`gatecrasher.request-context/v1`)

This is a new optional `context` object on the submit, agreed with Conduit (CW-20261201-0037).
When present it is part of the request digest, so a decision binds to exactly the context it was
evaluated on. Paths are absolute and already resolved: no `~`, no `..`. No argument values or
secrets go in it; command text stays redacted, as in `purpose` today.

```json
{
  "version": "request-context/v1",
  "run_id": "run_...", "session_id": "...",
  "agent": {"id": "agt_...", "seat": "...", "harness": "claude-code", "role": "builder"},
  "cwd": "/abs/path",
  "workspace": {"root": "/abs", "repo": "owner/name", "branch": "feat/x", "worktree": "/abs/wt", "worktree_owner_run": "run_..."},
  "segments": [
    {"tool_id": "tool:cli/git/push", "effects": ["network", "write"], "flags": ["--force"],
     "paths": [{"path": "/abs/file", "op": "delete", "area": "tmp|scratch|worktree|workspace|other",
                "created_by": {"agent": "agt_...", "run_id": "run_...", "at": "RFC3339"}}],
     "resources": [{"kind": "database|branch|worktree|service|file", "id": "...", "op": "delete|write|push|...",
                    "created_by": {"agent": "...", "run_id": "...", "at": "..."}}]}
  ],
  "evidence": [{"kind": "backup", "for": "<resource id>", "ref": "/srv/data/backups/pre-change/..."}]
}
```

- `area` is Conduit's classification of the path against the agent's own roots: its tmp
  directory, scratch, and worktrees. `created_by` is filled only when Conduit's run history shows
  that this agent created the path or resource. Absent means unknown, and unknown never
  satisfies an ownership condition.
- `segments` are the per-segment parse of a compound command line. A rule must hold for
  **every** segment.
- A path known only at run time (`$VAR`, a glob) is sent as `path: ""` with `area: other`, and
  the segment says `paths_complete: false`. Such a segment never satisfies a path rule.
- `matched_rules` lists the Registry rule ids the producer matched on the call: flag rules and
  argument-pattern rules (`when.argument: "argv"` + `when.pattern`), which need argument values
  Gatecrasher never sees. `null` means the producer did not say; `[]` means none matched. An
  argument rule the producer did not report on counts as matched, so the request fails closed.
  Gatecrasher also matches flag rules itself: a combined short flag such as `-rf` contains `-r`
  and `-f`. Each matched rule raises the segment's effect by its `set.effect`.
- Until Conduit sets the submit's `context` field, it sends the same object in
  `requested.constraints.context`, which the digest already covers. The engine reads either one.
- `evidence` entries are pointers. Gatecrasher checks them itself (see Preconditions).

## Rules (`policy.yaml`)

```yaml
version: 1
rules:
  - id: own-tmp-delete
    description: An agent deletes files it created under its own tmp, scratch or worktree.
    resolve: self               # self | agents:approve.<class> | owner
    mode: shadow                # shadow | live (live only by owner graduation, per rule)
    max_tier: critical          # the highest request tier this rule may resolve
    match:
      kinds: [conduit_run]
      every_segment:
        effects_subset: [read, write, destructive]
        paths: {areas: [tmp, scratch, worktree], ops: [read, write, delete], created_by: requester}
        no_flag_rules: [force-push]
    constraints: {sandbox: write-scoped}
    expires_after: 10m
```

Match terms (all must hold):

- `kinds`, `tiers`, `sources`;
- the requester's `agents`, `harnesses` or `roles`;
- `tool_ids`, or Registry `effects_subset` / `effects_none` for every segment;
- `flag_rules_none`: none of the Registry rules matched;
- `paths` (areas, ops, `created_by: requester`) and `resources` (kinds, ops, created by the requester);
- `preconditions` (below);
- `rate` (at most N self-resolutions per agent per hour).

The first rule that matches, in file order, gives the resolution. A rule never resolves above
its `max_tier`.

## Owner preferences (`preferences.yaml`)

A small file the owner edits. It overrides the rules: `never` sends a match to the owner whatever
the rules say, and `allow` lets a rule resolve where a default would refuse.

```yaml
never:
  - {description: "pushes to main", tool_ids: ["tool:cli/git/push"], branches: [main, master]}
allow:
  - {description: "deletes under /tmp owned by the requester", rule: own-tmp-delete}
```

## Preconditions

A precondition is checked by Gatecrasher, never accepted as a claim. v1 has one kind:

- `backup_verified: {for: <resource>, max_age: 24h, roots: [/srv/data/backups/pre-change]}`.
  The evidence `ref` must resolve, with no symlink escape, under a configured root. It must be
  a regular non-empty file, newer than `max_age`, and named for the resource.
  - When the backup tooling writes a sidecar manifest (`<file>.manifest.json`: sha256, source,
    integrity result), the sha256 and an `integrity: ok` result are also required.
  - Gatecrasher never opens a live database.
  - Without a manifest, the evaluation records `evidence: weak`, and the rule can't graduate on it.

## Decisions

The engine evaluates on submit, and again when context or policy changes. The result is a
**policy evaluation**: `{rule, rule_version, policy_digest, resolve, reason, constraints,
evidence[], registry[], mode, misses}`.

- `misses` names, for each rule that did not match, the first check it failed. That is why the
  request was not resolved lower: for example, unknown provenance (`created by unknown`) or a
  tier above the rule's `max_tier`.
- **Shadow** (every rule in v1): the evaluation is stored and an event `policy_evaluated`
  joins the stream. Nothing is decided. When the actual decision arrives, it is compared with the
  evaluation (`agree` / `disagree` / `escalated`) and recorded.
- **Live** (after per-rule owner graduation): `self` decides immediately as the decider
  `{sub: "policy:<rule>@<version>", kind: "policy"}`, acting for the owner. `agents` puts the
  request in the class's queue as today. `owner` changes nothing. A producer accepts a `policy`
  decider only for rules it trusts, using a new `Expect.Policy` option. Critical still needs a
  rule graduated for critical.
- The signed decision carries the rule id, its version and the policy digest, so the decision
  explains itself and can be replayed.

## Live mode: graduation, ceilings, kill switches

A rule decides for real only when **all** of these hold. Otherwise the evaluation records why not
(`live_block`) and the request waits for the owner as before:

1. The rule says `mode: live` in `policy.yaml` and resolves `self`.
2. The owner's preferences have `live: true` (off by default) and do not list the rule under
   `kill`.
3. **The owner graduated it.** `POST /api/gate/v1/policy/graduations {"rule", "max_tier",
   "per_hour", "days"}` (owner only) makes Gatecrasher submit a `policy-graduation` request into
   the owner's own queue.
   - It is tier critical, so only the owner decides it. No producer may submit that kind.
   - Its digest binds the rule's **content digest** (the rule without its mode) and the
     ceilings.
   - When the owner approves it, the rule is live for `days` (at most 90; the owner may shorten
     it when approving).
4. The graduation is active: approved by the owner as a human, not expired, not revoked
   (`POST /policy/graduations/{id}/revoke`), and the rule's content is unchanged. A changed rule
   leaves the graduation `stale`.
5. The request is within the ceilings: its tier is at or below the graduation's `max_tier` and
   the rule's, and the rule has made fewer than `per_hour` live decisions for this agent in the
   last hour.
6. The request is a grant, never a choice, question, secret or review.

A live decision is signed with decider `{sub: "policy:<rule>@<version>", kind: "policy"}` and a
`policy` block: rule, version, rule digest, policy digest, the graduation's approval id and the
reason. Producers accept it only for rules they name: `Expect.Policy`. Without that, `Check`
refuses it, so a critical request still needs the owner. Gatecrasher never graduates a rule on its
own. `GET /policy/graduations` lists each graduation and its state: pending, active, expired,
revoked, denied, stale or closed.

## Backup evidence

For `backup_verified`, Gatecrasher looks up the backups of the database or file being deleted
itself, in the records the backup tools already keep (`backup_sources` in preferences.yaml).
Evidence pointers in a request are only a fallback.

| Source | Record | Verified | Strength |
|---|---|---|---|
| `nightly` (the nightly backup job) | the day's `SHA256SUMS`; `sources.sh` maps each name to its live path; only copies that passed `PRAGMA quick_check` are kept | re-hash equals the recorded SHA-256, under the backup root, recent | strong |
| `fleet-install` | `<app>/.fleet-install/state.json` lists the `sqlite_backup` preflight copies (src → dest), integrity-checked at deploy | present, under the releases root, recent; no recorded hash | weak |
| request `evidence` pointer | a file under `backup_roots`, with an optional `<file>.manifest.json` (sha256, integrity ok) | as described in Preconditions | strong with a manifest, weak without |

The strongest verified record counts. Hashes are cached by path, size and modification time.

## Audit and data

- `GET /api/gate/v1/policy/evaluations` lists evaluations with their outcome and the actual
  decider, filtered by rule, agreement or time. Scope: read, owner or class viewers.
- `GET /api/gate/v1/policy/report` gives agreement per rule: count, agree, disagree, escalated,
  and evidence strength. Rules with high agreement and no disagreement are the graduation
  candidates.
- Each decided Conduit run becomes a label for the Registry ledger, under the same feedback idea
  as the classifier's human labels.
- GUI, kept minimal (the owner has a separate design session for UI and flows): the card shows
  "policy would: self via own-tmp-delete" in shadow and the decider once decided. "Make this a
  rule" writes a draft rule from a decided approval into a proposal file for the owner to approve.

## Seed rules (shadow)

1. `own-tmp-delete`: delete or write only paths under the requester's own tmp, scratch or
   worktree that it created.
2. `own-git`: git operations on the requester's own branches and worktrees. No push to protected
   branches, no force-push flag rule, and `never` for main/master in preferences.
3. `backup-then-delete`: delete a database or file when `backup_verified` holds for that
   resource. Resolves to `agents:approve.ops` if such a class exists, otherwise to owner. It
   shadows at `self` so the comparison shows what it would have done.
4. `workspace-read-build-test`: reads, builds and tests inside the workspace. Effects
   `read`/`exec` with paths only in the workspace, plus Go and npm caches. No `network` effect
   beyond configured package registries.

Everything else keeps today's behaviour.

## Rollout

1. Shadow on the live Gatecrasher. Conduit sends `context` (CW-20261201-0037).
2. Re-run the close-out trial and compare each approval's evaluation with the owner's decision.
3. The owner graduates rules one at a time (`mode: live` in `policy.yaml`, recorded in Tesseract).
