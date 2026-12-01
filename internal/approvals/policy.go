package approvals

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/hollis-labs/libs/core/store"
	libauth "github.com/hollis-labs/libs/security/auth"

	"github.com/hollis-labs/gatecrasher/internal/policy"
	"github.com/hollis-labs/gatecrasher/pkg/approvalapi"
)

// The policy engine in shadow mode (docs/policy.md): each new request is evaluated, the
// evaluation is stored with a policy_evaluated event, and when the request closes its actual
// outcome is recorded beside it. The engine never decides here.

// Evaluator is the policy engine as the inbox uses it. The engine reloads its files itself.
type Evaluator interface {
	Evaluate(ctx context.Context, in policy.Input) policy.Evaluation
	Rule(id string) (policy.Rule, bool)
}

// policyQueue bounds concurrent evaluations (each may call the Registry).
const policyQueue = 4

// WithPolicy turns the shadow engine on.
func (s *Service) WithPolicy(e Evaluator) *Service {
	s.policy = e
	s.policySem = make(chan struct{}, policyQueue)
	return s
}

// RateCounter counts a rule's self resolutions for an agent since a time, from the stored
// evaluations (the engine's rate term).
func (s *Service) RateCounter() policy.RateCounter {
	return func(ctx context.Context, rule, agent string, since time.Time) (int, error) {
		var n int
		err := s.st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM policy_evaluations WHERE rule=? AND agent=? AND resolve=? AND evaluated_at >= ?`,
			rule, agent, policy.ResolveSelf, since.UTC().Format(ts)).Scan(&n)
		return n, err
	}
}

// evaluateAsync evaluates a new request in the background, bounded, so a submit never waits
// on the Registry.
func (s *Service) evaluateAsync(id string) {
	if s.policy == nil {
		return
	}
	go func() {
		s.policySem <- struct{}{}
		defer func() { <-s.policySem }()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := s.evaluate(ctx, id); err != nil {
			slog.Warn("policy: evaluation failed", "approval", id, "err", err)
		}
	}()
}

// evaluate evaluates one stored request and records the evaluation (and, when it is already
// closed, the comparison).
func (s *Service) evaluate(ctx context.Context, id string) error {
	r, err := s.load(ctx, s.st.Reader(), id)
	if err != nil {
		return err
	}
	req, err := r.request()
	if err != nil {
		return err
	}
	ev := s.policy.Evaluate(ctx, policy.Input{ApprovalID: id, Kind: req.Kind, Source: req.Source, Tier: req.Tier, Principal: req.Principal, Context: req.Context, Constraints: req.Requested.Constraints})
	detail, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	agent := req.Principal.Sub
	if req.Context != nil && req.Context.Agent.ID != "" {
		agent = req.Context.Agent.ID
	}
	now := s.now()
	err = s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		if _, xerr := tx.ExecContext(ctx, `INSERT INTO policy_evaluations(approval_id, rule, rule_version, policy_digest, preferences_digest, resolve, mode, agent, evidence, context_source, detail_json, evaluated_at)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, id, ev.Rule, ev.RuleVersion, ev.PolicyDigest, ev.PreferencesDigest, ev.Resolve, ev.Mode, agent, ev.Evidence, ev.ContextSource, string(detail), now.Format(ts)); xerr != nil {
			return xerr
		}
		if xerr := event(ctx, tx, id, "policy_evaluated", "policy", map[string]any{"rule": ev.Rule, "resolve": ev.Resolve, "mode": ev.Mode, "evidence": ev.Evidence}, now); xerr != nil {
			return xerr
		}
		// A live rule decides here, within its owner graduation; otherwise the record says why not.
		if ev.Mode == policy.ModeLive {
			block, lerr := s.decideLive(ctx, tx, id, ev, agent, now)
			if lerr != nil {
				return lerr
			}
			if block != "" {
				ev.LiveEligible, ev.LiveBlock = false, block
				d, _ := json.Marshal(ev)
				if _, uerr := tx.ExecContext(ctx, `UPDATE policy_evaluations SET detail_json=? WHERE seq=(SELECT MAX(seq) FROM policy_evaluations WHERE approval_id=?)`, string(d), id); uerr != nil {
					return uerr
				}
			}
		}
		cur, lerr := s.load(ctx, tx, id)
		if lerr != nil {
			return lerr
		}
		if approvalapi.Status(cur.Status).Terminal() {
			return s.compare(ctx, tx, id, approvalapi.Status(cur.Status), now)
		}
		return nil
	})
	if err == nil {
		s.broadcast()
	}
	return err
}

// compare records the actual outcome beside every evaluation of the request not yet compared.
//
//	agree       the engine would have resolved below the owner, and the request was approved
//	disagree    the engine would have resolved below the owner, and it was denied
//	escalated   the engine would have sent it to the owner (no rule): nothing to compare
//	undecided   it expired or was withdrawn
func (s *Service) compare(ctx context.Context, tx store.Tx, id string, status approvalapi.Status, now time.Time) error {
	if s.policy == nil {
		return nil
	}
	decider := ""
	var sub, kind sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT decider_sub, decider_kind FROM approval_decisions WHERE approval_id=?`, id).Scan(&sub, &kind); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if sub.Valid {
		// The decider as kind:sub, unless the sub already names its kind (human:chrispian).
		decider = sub.String
		if !strings.HasPrefix(sub.String, kind.String+":") {
			decider = kind.String + ":" + sub.String
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT seq, resolve FROM policy_evaluations WHERE approval_id=? AND compared_at=''`, id)
	if err != nil {
		return err
	}
	type pending struct {
		seq     int64
		resolve string
	}
	var ps []pending
	for rows.Next() {
		var p pending
		if err = rows.Scan(&p.seq, &p.resolve); err != nil {
			_ = rows.Close()
			return err
		}
		ps = append(ps, p)
	}
	if err = rows.Close(); err != nil {
		return err
	}
	for _, p := range ps {
		agreement := "undecided"
		switch {
		case kind.String == string(approvalapi.KindPolicy):
			agreement = "live"
		case p.resolve == policy.ResolveOwner:
			agreement = "escalated"
		case status == approvalapi.StatusApproved:
			agreement = "agree"
		case status == approvalapi.StatusDenied:
			agreement = "disagree"
		}
		if _, err = tx.ExecContext(ctx, `UPDATE policy_evaluations SET actual_status=?, actual_decider=?, agreement=?, compared_at=? WHERE seq=?`,
			string(status), decider, agreement, now.Format(ts), p.seq); err != nil {
			return err
		}
	}
	return nil
}

// PolicyEvaluation is one stored evaluation with its comparison.
type PolicyEvaluation struct {
	Seq           int64             `json:"seq"`
	ApprovalID    string            `json:"approval_id"`
	Source        string            `json:"source"`
	Kind          string            `json:"kind"`
	Tier          string            `json:"tier"`
	Agent         string            `json:"agent"`
	EvaluatedAt   string            `json:"evaluated_at"`
	ActualStatus  string            `json:"actual_status,omitempty"`
	ActualDecider string            `json:"actual_decider,omitempty"`
	Agreement     string            `json:"agreement,omitempty"`
	Evaluation    policy.Evaluation `json:"evaluation"`
}

// PolicyFilter narrows the evaluations listed.
type PolicyFilter struct {
	Rule, Agreement, Since string
	Limit                  int
}

var errOwnerOnly = fail(http.StatusForbidden, approvalapi.ErrCodeForbidden, "The policy record is the owner's")

// PolicyEvaluations lists evaluations, newest first (owner only).
func (s *Service) PolicyEvaluations(ctx context.Context, caller libauth.Principal, f PolicyFilter) ([]PolicyEvaluation, error) {
	if !s.isOwner(caller) {
		return nil, errOwnerOnly
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	q := `SELECT p.seq, p.approval_id, a.source, a.kind, a.tier, p.agent, p.evaluated_at, p.actual_status, p.actual_decider, p.agreement, p.detail_json
 FROM policy_evaluations p JOIN approvals a ON a.approval_id = p.approval_id WHERE 1=1`
	var args []any
	if f.Rule != "" {
		q += ` AND p.rule = ?`
		args = append(args, f.Rule)
	}
	if f.Agreement != "" {
		q += ` AND p.agreement = ?`
		args = append(args, f.Agreement)
	}
	if f.Since != "" {
		q += ` AND p.evaluated_at >= ?`
		args = append(args, f.Since)
	}
	q += ` ORDER BY p.seq DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := s.st.Reader().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []PolicyEvaluation{}
	for rows.Next() {
		var e PolicyEvaluation
		var detail string
		if err = rows.Scan(&e.Seq, &e.ApprovalID, &e.Source, &e.Kind, &e.Tier, &e.Agent, &e.EvaluatedAt, &e.ActualStatus, &e.ActualDecider, &e.Agreement, &detail); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(detail), &e.Evaluation)
		out = append(out, e)
	}
	return out, rows.Err()
}

// RuleReport is the agreement of one rule's evaluations with the actual outcomes.
type RuleReport struct {
	Rule      string         `json:"rule"`
	Resolve   string         `json:"resolve"`
	Total     int            `json:"total"`
	Agree     int            `json:"agree"`
	Disagree  int            `json:"disagree"`
	Escalated int            `json:"escalated"`
	Undecided int            `json:"undecided"`
	Pending   int            `json:"pending"`
	Evidence  map[string]int `json:"evidence"`
	// Candidate: enough agreement and no disagreement to propose graduating the rule.
	Candidate bool `json:"candidate"`
}

// graduationMinimum is how many agreeing, non-disagreeing outcomes a rule needs before the
// report proposes it for graduation (the owner still decides).
const graduationMinimum = 10

// PolicyReport is the agreement per rule ("" is no rule: escalated), owner only. Only the
// latest evaluation of each request counts.
func (s *Service) PolicyReport(ctx context.Context, caller libauth.Principal, since string) ([]RuleReport, error) {
	if !s.isOwner(caller) {
		return nil, errOwnerOnly
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT p.rule, p.resolve, p.agreement, p.evidence FROM policy_evaluations p
 WHERE p.seq = (SELECT MAX(q.seq) FROM policy_evaluations q WHERE q.approval_id = p.approval_id) AND p.evaluated_at >= ?`, since)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	by := map[string]*RuleReport{}
	var order []string
	for rows.Next() {
		var rule, resolve, agreement, evidence string
		if err = rows.Scan(&rule, &resolve, &agreement, &evidence); err != nil {
			return nil, err
		}
		r := by[rule]
		if r == nil {
			r = &RuleReport{Rule: rule, Resolve: resolve, Evidence: map[string]int{}}
			by[rule] = r
			order = append(order, rule)
		}
		r.Total++
		r.Evidence[evidence]++
		switch agreement {
		case "agree":
			r.Agree++
		case "disagree":
			r.Disagree++
		case "escalated":
			r.Escalated++
		case "undecided":
			r.Undecided++
		default:
			r.Pending++
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	out := make([]RuleReport, 0, len(order))
	for _, k := range order {
		r := by[k]
		r.Candidate = r.Rule != "" && r.Disagree == 0 && r.Agree >= graduationMinimum
		out = append(out, *r)
	}
	return out, nil
}

// PolicyReplay evaluates every request submitted since a time against the current policy and
// compares it with its outcome (owner only): the close-out trial re-run. It returns how many
// were evaluated.
func (s *Service) PolicyReplay(ctx context.Context, caller libauth.Principal, since string, source string) (int, error) {
	if !s.isOwner(caller) {
		return 0, errOwnerOnly
	}
	if s.policy == nil {
		return 0, errUnavailable
	}
	q := `SELECT approval_id FROM approvals WHERE created_at >= ?`
	args := []any{since}
	if source != "" {
		q += ` AND source = ?`
		args = append(args, source)
	}
	rows, err := s.st.Reader().QueryContext(ctx, q+` ORDER BY created_at`, args...)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			_ = rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err = rows.Close(); err != nil {
		return 0, err
	}
	for _, id := range ids {
		if err = s.evaluate(ctx, id); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// cardPolicy is the latest evaluation of a request for its card, or nil.
func (s *Service) cardPolicy(ctx context.Context, id string) *approvalapi.CardPolicy {
	if s.policy == nil {
		return nil
	}
	var detail string
	err := s.st.Reader().QueryRowContext(ctx, `SELECT detail_json FROM policy_evaluations WHERE approval_id=? ORDER BY seq DESC LIMIT 1`, id).Scan(&detail)
	if err != nil {
		return nil
	}
	var ev policy.Evaluation
	if json.Unmarshal([]byte(detail), &ev) != nil {
		return nil
	}
	return &approvalapi.CardPolicy{Rule: ev.Rule, Resolve: ev.Resolve, Mode: ev.Mode, Reason: ev.Reason, Evidence: ev.Evidence}
}
