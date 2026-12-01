-- Policy engine (docs/policy.md): what the engine would decide for each request, and the actual
-- outcome it is compared with. Append-only, except the comparison columns, set once when the
-- approval closes.
-- +goose Up
CREATE TABLE policy_evaluations (
 seq INTEGER PRIMARY KEY AUTOINCREMENT,
 approval_id TEXT NOT NULL REFERENCES approvals(approval_id),
 rule TEXT NOT NULL DEFAULT '',
 rule_version INTEGER NOT NULL DEFAULT 0,
 policy_digest TEXT NOT NULL,
 preferences_digest TEXT NOT NULL,
 resolve TEXT NOT NULL,
 mode TEXT NOT NULL,
 agent TEXT NOT NULL DEFAULT '',
 evidence TEXT NOT NULL,
 context_source TEXT NOT NULL,
 detail_json TEXT NOT NULL,
 evaluated_at TEXT NOT NULL,
 actual_status TEXT NOT NULL DEFAULT '',
 actual_decider TEXT NOT NULL DEFAULT '',
 agreement TEXT NOT NULL DEFAULT '',
 compared_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX policy_evaluations_approval ON policy_evaluations(approval_id);
CREATE INDEX policy_evaluations_rule ON policy_evaluations(rule, agent, evaluated_at);
-- +goose Down
DROP TABLE policy_evaluations;
