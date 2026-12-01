package approvals

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/hollis-labs/libs/core/store"
	libauth "github.com/hollis-labs/libs/security/auth"

	"github.com/hollis-labs/gatecrasher/internal/policy"
	"github.com/hollis-labs/gatecrasher/pkg/approvalapi"
)

// Live policy decisions (docs/policy.md). A rule decides for real only when all of these hold:
//
//   - the rule is `mode: live` in policy.yaml and resolves self;
//   - the owner's preferences turn live decisions on (`live: true`) and do not kill the rule;
//   - the owner approved a policy-graduation request for exactly this rule content (its digest),
//     it has not expired and was not revoked;
//   - the request is within the graduation's ceilings (tier, rate) and the rule's own;
//   - the request is a grant (never a choice, question, secret or review).
//
// The decision is signed with decider {sub: "policy:<rule>@<version>", kind: policy} and a policy
// block naming the rule, its digest, the graduation and the reason. Gatecrasher submits a
// graduation request only when the owner asks; it never graduates anything itself.

const (
	graduationSource    = "gatecrasher"
	graduationSubmitter = "gatecrasher:policy"
	graduationAudience  = "gatecrasher"
	graduationScope     = "policy.live"
	maxGraduationDays   = 90
)

// GraduationRequest is what the owner asks for: one rule, its ceilings, how long.
type GraduationRequest struct {
	Rule    string `json:"rule"`
	MaxTier string `json:"max_tier"`
	PerHour int    `json:"per_hour"`
	Days    int    `json:"days"`
}

// Graduation is one policy-graduation request and where it stands.
type Graduation struct {
	ApprovalID string `json:"approval_id"`
	Rule       string `json:"rule"`
	RuleDigest string `json:"rule_digest"`
	MaxTier    string `json:"max_tier"`
	PerHour    int    `json:"per_hour"`
	// State: pending (in the owner's queue), active, expired, revoked, denied, stale (the rule
	// changed since; graduate again), closed (expired or withdrawn before a decision).
	State     string `json:"state"`
	DecidedAt string `json:"decided_at,omitempty"`
	Until     string `json:"until,omitempty"`
}

// RequestGraduation puts a policy-graduation request for one rule in the owner's queue (owner
// only). The owner then approves or denies it like any other request.
func (s *Service) RequestGraduation(ctx context.Context, caller libauth.Principal, g GraduationRequest) (approvalapi.SubmitResponse, error) {
	if !s.isOwner(caller) {
		return approvalapi.SubmitResponse{}, errOwnerOnly
	}
	if s.policy == nil {
		return approvalapi.SubmitResponse{}, errUnavailable
	}
	bad := func(msg string) error { return fail(http.StatusBadRequest, approvalapi.ErrCodeInvalid, msg) }
	r, ok := s.policy.Rule(g.Rule)
	switch {
	case !ok:
		return approvalapi.SubmitResponse{}, bad("no such rule in policy.yaml")
	case r.Resolve != policy.ResolveSelf:
		return approvalapi.SubmitResponse{}, bad("only self rules can graduate")
	case g.MaxTier == "":
		g.MaxTier = r.MaxTier
	}
	if tierRank(g.MaxTier) < 0 || tierRank(g.MaxTier) > tierRank(r.MaxTier) {
		return approvalapi.SubmitResponse{}, bad("max_tier must be ground, elevated or critical, and no higher than the rule's")
	}
	if g.PerHour < 1 || g.PerHour > 1000 {
		return approvalapi.SubmitResponse{}, bad("per_hour must be 1 to 1000")
	}
	if g.Days < 1 || g.Days > maxGraduationDays {
		return approvalapi.SubmitResponse{}, bad(fmt.Sprintf("days must be 1 to %d", maxGraduationDays))
	}
	now := s.now()
	req := approvalapi.SubmitRequest{
		IdempotencyKey: fmt.Sprintf("graduation/%s/%s/%d", g.Rule, r.Digest(), now.Unix()),
		Source:         graduationSource,
		Kind:           approvalapi.KindPolicyGraduation,
		Tier:           approvalapi.TierCritical,
		Principal:      approvalapi.Principal{Sub: graduationSubmitter, Kind: approvalapi.KindApp},
		Requested: approvalapi.Requested{Audience: graduationAudience, Scopes: []string{graduationScope}, TTLSeconds: int64(g.Days) * 86400,
			Constraints: map[string]any{"rule": g.Rule, "rule_version": r.Version, "rule_digest": r.Digest(), "max_tier": g.MaxTier, "per_hour": g.PerHour}},
		Purpose: fmt.Sprintf("Make policy rule %q decide for real, on your behalf, for %d days: %s It decides only requests at or below tier %s, at most %d per hour per agent, and only while the rule's content stays exactly as it is now. You can kill it at any time in preferences.yaml (kill or live: false) or revoke this graduation.",
			g.Rule, g.Days, r.Description, g.MaxTier, g.PerHour),
		Evidence:  approvalapi.Evidence{PolicyRule: g.Rule},
		ExpiresAt: now.Add(7 * 24 * time.Hour),
	}
	d, err := req.Digest()
	if err != nil {
		return approvalapi.SubmitResponse{}, err
	}
	req.RequestDigest = d
	out, _, err := s.submit(ctx, graduationSubmitter, graduationSource, req)
	return out, err
}

// Graduations lists every policy-graduation request and its state (owner only).
func (s *Service) Graduations(ctx context.Context, caller libauth.Principal) ([]Graduation, error) {
	if !s.isOwner(caller) {
		return nil, errOwnerOnly
	}
	return s.graduations(ctx, s.st.Reader())
}

func (s *Service) graduations(ctx context.Context, q store.Querier) ([]Graduation, error) {
	rows, err := q.QueryContext(ctx, `SELECT a.approval_id, a.status, a.snapshot_json, COALESCE(d.decided_at,''), COALESCE(d.decider_kind,''), COALESCE(d.narrowed_json,'{}'),
 EXISTS(SELECT 1 FROM policy_revocations r WHERE r.approval_id = a.approval_id)
 FROM approvals a LEFT JOIN approval_decisions d ON d.approval_id = a.approval_id WHERE a.kind = ? ORDER BY a.created_at DESC`, approvalapi.KindPolicyGraduation)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	now := s.now()
	out := []Graduation{}
	for rows.Next() {
		var id, status, snap, decidedAt, deciderKind, narrowedJSON string
		var revoked bool
		if err = rows.Scan(&id, &status, &snap, &decidedAt, &deciderKind, &narrowedJSON, &revoked); err != nil {
			return nil, err
		}
		var req approvalapi.SubmitRequest
		if json.Unmarshal([]byte(snap), &req) != nil {
			continue
		}
		c := req.Requested.Constraints
		g := Graduation{ApprovalID: id, DecidedAt: decidedAt}
		g.Rule, _ = c["rule"].(string)
		g.RuleDigest, _ = c["rule_digest"].(string)
		g.MaxTier, _ = c["max_tier"].(string)
		if n, ok := c["per_hour"].(float64); ok {
			g.PerHour = int(n)
		}
		ttl := req.Requested.TTLSeconds
		var n approvalapi.Narrowed
		if json.Unmarshal([]byte(narrowedJSON), &n) == nil && n.TTLSeconds > 0 {
			ttl = n.TTLSeconds
		}
		switch approvalapi.Status(status) {
		case approvalapi.StatusPending:
			g.State = "pending"
		case approvalapi.StatusDenied:
			g.State = "denied"
		case approvalapi.StatusApproved:
			at, perr := time.Parse(ts, decidedAt)
			until := at.Add(time.Duration(ttl) * time.Second)
			g.Until = until.Format(time.RFC3339)
			r, ok := s.policy.Rule(g.Rule)
			switch {
			case perr != nil || deciderKind != string(approvalapi.KindHuman):
				g.State = "closed"
			case revoked:
				g.State = "revoked"
			case !now.Before(until):
				g.State = "expired"
			case !ok || r.Digest() != g.RuleDigest:
				g.State = "stale"
			default:
				g.State = "active"
			}
		default:
			g.State = "closed"
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// RevokeGraduation ends an active graduation at once (owner only): the rule stops deciding.
func (s *Service) RevokeGraduation(ctx context.Context, caller libauth.Principal, id string) error {
	if !s.isOwner(caller) {
		return errOwnerOnly
	}
	return s.st.WriteTx(ctx, func(ctx context.Context, tx store.Tx) error {
		var kind string
		if err := tx.QueryRowContext(ctx, `SELECT kind FROM approvals WHERE approval_id=?`, id).Scan(&kind); err != nil || kind != approvalapi.KindPolicyGraduation {
			return fail(http.StatusNotFound, approvalapi.ErrCodeNotFound, "No such graduation")
		}
		now := s.now()
		if _, err := tx.ExecContext(ctx, `INSERT INTO policy_revocations(approval_id, revoked_by, revoked_at) VALUES(?,?,?) ON CONFLICT(approval_id) DO NOTHING`, id, caller.ID, now.Format(ts)); err != nil {
			return err
		}
		return event(ctx, tx, id, "policy_revoked", caller.ID, map[string]any{}, now)
	})
}

// decideLive decides a pending request as a live policy rule when every condition holds. It
// returns why it did not, for the record ("" when it decided).
func (s *Service) decideLive(ctx context.Context, tx store.Tx, id string, ev policy.Evaluation, agent string, now time.Time) (string, error) {
	if !ev.LiveEligible {
		return ev.LiveBlock, nil
	}
	r, err := s.load(ctx, tx, id)
	if err != nil {
		return "", err
	}
	req, err := r.request()
	if err != nil {
		return "", err
	}
	if r.Status != string(approvalapi.StatusPending) {
		return "already closed", nil
	}
	if !grantKind(req.Kind) || req.Kind == approvalapi.KindPolicyGraduation {
		return "policy decides only grant requests", nil
	}
	gs, err := s.graduations(ctx, tx)
	if err != nil {
		return "", err
	}
	var g *Graduation
	for i := range gs {
		if gs[i].Rule == ev.Rule && gs[i].State == "active" && gs[i].RuleDigest == ev.RuleDigest {
			g = &gs[i]
			break
		}
	}
	if g == nil {
		return "no active owner graduation for this rule's current content", nil
	}
	if tierRank(r.Tier) > tierRank(g.MaxTier) || tierRank(r.Tier) > tierRank(ev.MaxTier) {
		return "the request's tier is above the graduation's ceiling", nil
	}
	var n int
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM policy_evaluations WHERE rule=? AND agent=? AND agreement='live' AND compared_at >= ?`,
		ev.Rule, agent, now.Add(-time.Hour).Format(ts)).Scan(&n); err != nil {
		return "", err
	}
	if n >= g.PerHour {
		return fmt.Sprintf("the graduation's rate ceiling (%d per hour) is reached", g.PerHour), nil
	}
	who := approvalapi.Actor{Sub: fmt.Sprintf("policy:%s@%d", ev.Rule, ev.RuleVersion), Kind: approvalapi.KindPolicy}
	pol := &approvalapi.PolicyDecision{Rule: ev.Rule, Version: ev.RuleVersion, RuleDigest: ev.RuleDigest, PolicyDigest: ev.PolicyDigest, Graduation: g.ApprovalID, Reason: ev.Reason}
	if err = s.decideWith(ctx, tx, r, who, "policy:"+ev.Rule, approvalapi.OutcomeApproved, nil, nil, pol, ev.Reason, now); err != nil {
		return "", err
	}
	return "", event(ctx, tx, id, "policy_decided", "policy:"+ev.Rule, map[string]any{"rule": ev.Rule, "graduation": g.ApprovalID}, now)
}

func tierRank(t string) int {
	switch t {
	case "ground":
		return 0
	case "elevated":
		return 1
	case "critical":
		return 2
	}
	return -1
}
