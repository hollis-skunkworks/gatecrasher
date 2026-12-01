-- Revoked policy graduations (docs/policy.md): a revoked graduation never makes its rule live
-- again. Append-only.
-- +goose Up
CREATE TABLE policy_revocations (
 approval_id TEXT PRIMARY KEY REFERENCES approvals(approval_id),
 revoked_by TEXT NOT NULL,
 revoked_at TEXT NOT NULL
);
-- +goose Down
DROP TABLE policy_revocations;
