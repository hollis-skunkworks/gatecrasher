-- Run slots (CW-20261211-0002): what each Conduit gateway last reported as holding its run
-- slots, and the purges the owner ordered for it. A node is bound to the producer key that
-- first reported it. runslot_runs is replaced by every report; runslot_purges is the record of
-- who ordered what, when, and what the gateway did.
-- +goose Up
CREATE TABLE runslot_nodes (
 node TEXT PRIMARY KEY,
 producer TEXT NOT NULL,
 source TEXT NOT NULL,
 reported_at TEXT NOT NULL,
 node_at TEXT NOT NULL,
 max_active INTEGER NOT NULL DEFAULT 0,
 approval_ttl_seconds INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE runslot_runs (
 node TEXT NOT NULL REFERENCES runslot_nodes(node),
 run_id TEXT NOT NULL,
 principal TEXT NOT NULL,
 state TEXT NOT NULL,
 created_at TEXT NOT NULL,
 command TEXT NOT NULL,
 PRIMARY KEY (node, run_id)
);
CREATE TABLE runslot_purges (
 purge_id TEXT PRIMARY KEY,
 node TEXT NOT NULL REFERENCES runslot_nodes(node),
 selector_json TEXT NOT NULL,
 requested_by TEXT NOT NULL,
 requested_at TEXT NOT NULL,
 status TEXT NOT NULL,
 delivered_at TEXT,
 done_at TEXT,
 result_json TEXT
);
CREATE INDEX runslot_purges_node_status ON runslot_purges(node, status);
-- +goose Down
DROP INDEX runslot_purges_node_status;
DROP TABLE runslot_purges;
DROP TABLE runslot_runs;
DROP TABLE runslot_nodes;
