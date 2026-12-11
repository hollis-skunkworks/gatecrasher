// Package runslots is Gatecrasher's view of Conduit's run slots (CW-20261211-0002): each
// gateway reports the runs holding its slots (pending, approved, running) with the producer
// key it already holds, and picks up the purges the owner ordered here on its next report.
// Nothing calls into a gateway: a hook-only machine with no daemon works the same way.
//
// The wire contract is api/openapi/gate-v1.yaml (runslots); Conduit's side is its
// internal/gatecrasher/runslots.go and docs/gateway.md, "Run slots".
package runslots

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hollis-labs/libs/core/store"
	libauth "github.com/hollis-labs/libs/security/auth"
)

// Limits on a report and an order.
const (
	MaxBody        = 1 << 20
	maxRuns        = 1000
	maxResults     = 100
	maxOrderRuns   = 100
	maxCommand     = 400
	maxPrincipal   = 200
	maxRunID       = 128
	recentPurges   = 50
	ordersPerReply = 20
	// StaleAfter is when a node's report is shown as old (its timer runs every minute).
	StaleAfter = 5 * time.Minute
)

// ts is the stored time format: fixed width, so stored times compare as strings.
const ts = "2006-01-02T15:04:05.000000000Z"

// Purge statuses.
const (
	StatusPending   = "pending"   // ordered, not yet picked up
	StatusDelivered = "delivered" // handed to the gateway, no result yet
	StatusDone      = "done"      // the gateway applied it
	StatusFailed    = "failed"    // the gateway refused it
)

var (
	nodeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)
	idEnc  = base32.StdEncoding.WithPadding(base32.NoPadding)
)

// Error is a refusal with its HTTP status and code.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func fail(status int, code, msg string) *Error { return &Error{status, code, msg} }

func invalid(msg string) *Error { return fail(http.StatusBadRequest, "invalid_request", msg) }

// Run is one run holding a slot.
type Run struct {
	ID        string    `json:"id"`
	Principal string    `json:"principal"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
	Command   string    `json:"command"`
}

// PurgeResult is what a gateway did with one order.
type PurgeResult struct {
	ID      string            `json:"id"`
	Purged  []string          `json:"purged"`
	Skipped map[string]string `json:"skipped,omitempty"`
	Error   string            `json:"error,omitempty"`
}

// Report is one gateway report (POST /api/gate/v1/runslots/report).
type Report struct {
	Node               string        `json:"node"`
	At                 time.Time     `json:"at"`
	MaxActive          int           `json:"max_active"`
	ApprovalTTLSeconds int64         `json:"approval_ttl_seconds"`
	Runs               []Run         `json:"runs"`
	Results            []PurgeResult `json:"results,omitempty"`
}

// Order is a purge as the gateway receives it.
type Order struct {
	ID               string   `json:"id"`
	RunIDs           []string `json:"run_ids,omitempty"`
	Stale            bool     `json:"stale,omitempty"`
	OlderThanSeconds int64    `json:"older_than_seconds,omitempty"`
	AllPending       bool     `json:"all_pending,omitempty"`
	Principal        string   `json:"principal,omitempty"`
	By               string   `json:"by"`
}

// Answer is the reply to a report: the orders waiting for the node.
type Answer struct {
	Purges []Order `json:"purges"`
}

// PurgeRequest is the owner's purge, from the interface.
type PurgeRequest struct {
	Node             string   `json:"node"`
	RunIDs           []string `json:"run_ids,omitempty"`
	Stale            bool     `json:"stale,omitempty"`
	OlderThanSeconds int64    `json:"older_than_seconds,omitempty"`
	AllPending       bool     `json:"all_pending,omitempty"`
	Principal        string   `json:"principal,omitempty"`
}

// Purge is an order with its record.
type Purge struct {
	ID          string       `json:"id"`
	Node        string       `json:"node"`
	Order       PurgeRequest `json:"order"`
	RequestedBy string       `json:"requested_by"`
	RequestedAt time.Time    `json:"requested_at"`
	Status      string       `json:"status"`
	DeliveredAt *time.Time   `json:"delivered_at,omitempty"`
	DoneAt      *time.Time   `json:"done_at,omitempty"`
	Result      *PurgeResult `json:"result,omitempty"`
}

// Principal is one principal's runs on a node.
type Principal struct {
	Principal string `json:"principal"`
	Pending   int    `json:"pending"`
	Approved  int    `json:"approved"`
	Running   int    `json:"running"`
	Runs      []Run  `json:"runs"`
}

// Node is one gateway as last reported.
type Node struct {
	Node               string      `json:"node"`
	Source             string      `json:"source"`
	ReportedAt         time.Time   `json:"reported_at"`
	Stale              bool        `json:"stale"`
	MaxActive          int         `json:"max_active"`
	ApprovalTTLSeconds int64       `json:"approval_ttl_seconds"`
	Active             int         `json:"active"`
	Principals         []Principal `json:"principals"`
}

// View is what the interface shows.
type View struct {
	Nodes  []Node  `json:"nodes"`
	Purges []Purge `json:"purges"`
}

// Service keeps the reports and orders.
type Service struct {
	st        *store.Store
	producers map[string]string
	now       func() time.Time
}

// New serves run slots on st for the configured producers (principal id -> source).
func New(st *store.Store, producers map[string]string, now func() time.Time) (*Service, error) {
	if st == nil {
		return nil, errors.New("runslots: no store")
	}
	if now == nil {
		now = time.Now
	}
	return &Service{st: st, producers: producers, now: func() time.Time { return now().UTC() }}, nil
}

// Report stores a producer's report for its node, records the results of the orders it
// applied, and returns (and marks delivered) the orders waiting for that node.
func (s *Service) Report(ctx context.Context, caller libauth.Principal, in Report) (Answer, error) {
	out := Answer{Purges: []Order{}}
	source, ok := s.producers[caller.ID]
	if !ok {
		return out, fail(http.StatusForbidden, "forbidden", "Not a configured producer")
	}
	if err := checkReport(&in); err != nil {
		return out, err
	}
	now := s.now()
	at := now.Format(ts)
	err := s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var producer string
		switch err := tx.QueryRowContext(ctx, `SELECT producer FROM runslot_nodes WHERE node=?`, in.Node).Scan(&producer); {
		case errors.Is(err, sql.ErrNoRows):
			if _, err = tx.ExecContext(ctx, `INSERT INTO runslot_nodes(node, producer, source, reported_at, node_at, max_active, approval_ttl_seconds) VALUES(?,?,?,?,?,?,?)`,
				in.Node, caller.ID, source, at, in.At.UTC().Format(ts), in.MaxActive, in.ApprovalTTLSeconds); err != nil {
				return err
			}
		case err != nil:
			return err
		case producer != caller.ID:
			return fail(http.StatusForbidden, "forbidden", "This node is reported by another producer")
		default:
			if _, err = tx.ExecContext(ctx, `UPDATE runslot_nodes SET source=?, reported_at=?, node_at=?, max_active=?, approval_ttl_seconds=? WHERE node=?`,
				source, at, in.At.UTC().Format(ts), in.MaxActive, in.ApprovalTTLSeconds, in.Node); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM runslot_runs WHERE node=?`, in.Node); err != nil {
			return err
		}
		for _, r := range in.Runs {
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO runslot_runs(node, run_id, principal, state, created_at, command) VALUES(?,?,?,?,?,?)`,
				in.Node, r.ID, r.Principal, r.State, r.CreatedAt.UTC().Format(ts), r.Command); err != nil {
				return err
			}
		}
		for _, r := range in.Results {
			status := StatusDone
			if r.Error != "" {
				status = StatusFailed
			}
			b, _ := json.Marshal(r)
			if _, err := tx.ExecContext(ctx, `UPDATE runslot_purges SET status=?, done_at=?, result_json=? WHERE purge_id=? AND node=? AND status IN ('pending','delivered')`,
				status, at, string(b), r.ID, in.Node); err != nil {
				return err
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT purge_id, selector_json, requested_by FROM runslot_purges WHERE node=? AND status='pending' ORDER BY requested_at LIMIT ?`, in.Node, ordersPerReply)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, sel, by string
			if err = rows.Scan(&id, &sel, &by); err != nil {
				_ = rows.Close()
				return err
			}
			var req PurgeRequest
			if err = json.Unmarshal([]byte(sel), &req); err != nil {
				_ = rows.Close()
				return err
			}
			out.Purges = append(out.Purges, Order{ID: id, RunIDs: req.RunIDs, Stale: req.Stale, OlderThanSeconds: req.OlderThanSeconds,
				AllPending: req.AllPending, Principal: req.Principal, By: by})
		}
		if err = rows.Close(); err != nil {
			return err
		}
		for _, o := range out.Purges {
			if _, err = tx.ExecContext(ctx, `UPDATE runslot_purges SET status='delivered', delivered_at=? WHERE purge_id=?`, at, o.ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Answer{Purges: []Order{}}, err
	}
	return out, nil
}

func checkReport(in *Report) error {
	if !nodeRe.MatchString(in.Node) {
		return invalid("node must match " + nodeRe.String())
	}
	if len(in.Runs) > maxRuns || len(in.Results) > maxResults {
		return invalid(fmt.Sprintf("at most %d runs and %d results per report", maxRuns, maxResults))
	}
	if in.MaxActive < 0 || in.ApprovalTTLSeconds < 0 {
		return invalid("max_active and approval_ttl_seconds cannot be negative")
	}
	for i := range in.Runs {
		r := &in.Runs[i]
		if r.ID == "" || len(r.ID) > maxRunID || !utf8.ValidString(r.ID) {
			return invalid("every run needs an id of at most 128 bytes")
		}
		switch r.State {
		case "pending", "approved", "running":
		default:
			return invalid("run state must be pending, approved or running")
		}
		r.Principal = clip(r.Principal, maxPrincipal)
		r.Command = clip(r.Command, maxCommand)
	}
	for _, r := range in.Results {
		if r.ID == "" || len(r.ID) > maxRunID {
			return invalid("every result needs its order id")
		}
	}
	return nil
}

// clip shortens s to n bytes on a rune boundary and drops control characters.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// RequestPurge records the owner's purge for a node; the node applies it on its next report.
// by names who asked (recorded here, and on each purged run as purged:<by>).
func (s *Service) RequestPurge(ctx context.Context, by string, in PurgeRequest) (Purge, error) {
	var out Purge
	if by == "" {
		return out, fail(http.StatusForbidden, "forbidden", "Who is asking is unknown")
	}
	if err := checkPurge(&in); err != nil {
		return out, err
	}
	sel, err := json.Marshal(in)
	if err != nil {
		return out, err
	}
	now := s.now()
	out = Purge{ID: newID(), Node: in.Node, Order: in, RequestedBy: by, RequestedAt: now, Status: StatusPending}
	err = s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var n int
		if qerr := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM runslot_nodes WHERE node=?`, in.Node).Scan(&n); qerr != nil {
			return qerr
		}
		if n == 0 {
			return fail(http.StatusNotFound, "not_found", "No gateway has reported this node")
		}
		_, xerr := tx.ExecContext(ctx, `INSERT INTO runslot_purges(purge_id, node, selector_json, requested_by, requested_at, status) VALUES(?,?,?,?,?,?)`,
			out.ID, in.Node, string(sel), by, now.Format(ts), StatusPending)
		return xerr
	})
	if err != nil {
		return Purge{}, err
	}
	return out, nil
}

func checkPurge(in *PurgeRequest) error {
	if !nodeRe.MatchString(in.Node) {
		return invalid("a node is required")
	}
	modes := 0
	if len(in.RunIDs) > 0 {
		modes++
	}
	if in.Stale {
		modes++
	}
	if in.AllPending {
		modes++
	}
	if modes != 1 {
		return invalid("choose one: run_ids, stale or all_pending")
	}
	if len(in.RunIDs) > maxOrderRuns {
		return invalid(fmt.Sprintf("at most %d runs per purge", maxOrderRuns))
	}
	for _, id := range in.RunIDs {
		if len(id) < 8 || len(id) > maxRunID {
			return invalid("run ids must be whole")
		}
	}
	if (in.Stale || in.AllPending) && (in.Principal == "" || len(in.Principal) > maxPrincipal) {
		return invalid("stale and all_pending purges name the principal")
	}
	if len(in.RunIDs) > 0 && in.Principal != "" {
		return invalid("a purge of run ids names no principal")
	}
	if in.OlderThanSeconds < 0 || (!in.Stale && in.OlderThanSeconds != 0) {
		return invalid("older_than_seconds goes with stale only")
	}
	return nil
}

// View lists every node's runs by principal, and the latest purges.
func (s *Service) View(ctx context.Context) (View, error) {
	v := View{Nodes: []Node{}, Purges: []Purge{}}
	now := s.now()
	rd := s.st.Reader()
	rows, err := rd.QueryContext(ctx, `SELECT node, source, reported_at, max_active, approval_ttl_seconds FROM runslot_nodes ORDER BY node`)
	if err != nil {
		return v, err
	}
	for rows.Next() {
		var n Node
		var at string
		if err = rows.Scan(&n.Node, &n.Source, &at, &n.MaxActive, &n.ApprovalTTLSeconds); err != nil {
			_ = rows.Close()
			return v, err
		}
		n.ReportedAt, _ = time.Parse(ts, at)
		n.Stale = now.Sub(n.ReportedAt) > StaleAfter
		n.Principals = []Principal{}
		v.Nodes = append(v.Nodes, n)
	}
	if err = rows.Close(); err != nil {
		return v, err
	}
	for i := range v.Nodes {
		if err = s.fill(ctx, &v.Nodes[i]); err != nil {
			return v, err
		}
	}
	prow, err := rd.QueryContext(ctx, `SELECT purge_id, node, selector_json, requested_by, requested_at, status, delivered_at, done_at, result_json FROM runslot_purges ORDER BY requested_at DESC LIMIT ?`, recentPurges)
	if err != nil {
		return v, err
	}
	defer func() { _ = prow.Close() }()
	for prow.Next() {
		var p Purge
		var sel, at string
		var delivered, done, result sql.NullString
		if err = prow.Scan(&p.ID, &p.Node, &sel, &p.RequestedBy, &at, &p.Status, &delivered, &done, &result); err != nil {
			return v, err
		}
		_ = json.Unmarshal([]byte(sel), &p.Order)
		p.RequestedAt, _ = time.Parse(ts, at)
		p.DeliveredAt, p.DoneAt = parseNull(delivered), parseNull(done)
		if result.Valid {
			var r PurgeResult
			if json.Unmarshal([]byte(result.String), &r) == nil {
				p.Result = &r
			}
		}
		v.Purges = append(v.Purges, p)
	}
	return v, prow.Err()
}

func (s *Service) fill(ctx context.Context, n *Node) error {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT run_id, principal, state, created_at, command FROM runslot_runs WHERE node=? ORDER BY principal, created_at`, n.Node)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	by := map[string]*Principal{}
	for rows.Next() {
		var r Run
		var at string
		if err = rows.Scan(&r.ID, &r.Principal, &r.State, &at, &r.Command); err != nil {
			return err
		}
		r.CreatedAt, _ = time.Parse(ts, at)
		p := by[r.Principal]
		if p == nil {
			p = &Principal{Principal: r.Principal, Runs: []Run{}}
			by[r.Principal] = p
		}
		switch r.State {
		case "pending":
			p.Pending++
		case "approved":
			p.Approved++
		case "running":
			p.Running++
		}
		p.Runs = append(p.Runs, r)
		n.Active++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for _, p := range by {
		n.Principals = append(n.Principals, *p)
	}
	// The principal with the most runs first: the one most likely at its limit.
	sort.Slice(n.Principals, func(i, j int) bool {
		a, b := n.Principals[i], n.Principals[j]
		if len(a.Runs) != len(b.Runs) {
			return len(a.Runs) > len(b.Runs)
		}
		return a.Principal < b.Principal
	})
	return nil
}

func parseNull(s sql.NullString) *time.Time {
	if !s.Valid {
		return nil
	}
	t, err := time.Parse(ts, s.String)
	if err != nil {
		return nil
	}
	return &t
}

func newID() string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	return "prg_" + strings.ToLower(idEnc.EncodeToString(b))
}
