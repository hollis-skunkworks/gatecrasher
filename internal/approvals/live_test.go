package approvals_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hollis-labs/gatecrasher/internal/approvals"
	"github.com/hollis-labs/gatecrasher/internal/policy"
	"github.com/hollis-labs/gatecrasher/pkg/approvalapi"
)

func ownTmp() *approvalapi.RequestContext {
	return &approvalapi.RequestContext{Version: approvalapi.ContextVersion, Agent: approvalapi.ContextAgent{ID: "agt_a"},
		Segments: []approvalapi.Segment{{ToolID: "tool:cli/rm", MatchedRules: []string{},
			Paths: []approvalapi.PathRef{{Path: "/tmp/agt_a/x", Op: "delete", Area: "tmp", CreatedBy: &approvalapi.CreatedBy{Agent: "agt_a"}}}}}}
}

func seedPolicyText(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../policy/seed/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// liveEngine is the seed engine with own-tmp-delete live and live decisions on.
func liveEngine(t *testing.T) *policy.Engine {
	t.Helper()
	e := seedEngine(t)
	raw := strings.Replace(seedPolicyText(t), "id: own-tmp-delete\n    description: The agent writes or deletes only files it created under its own tmp, scratch or worktree.\n    resolve: self\n    mode: shadow", "id: own-tmp-delete\n    description: The agent writes or deletes only files it created under its own tmp, scratch or worktree.\n    resolve: self\n    mode: live", 1)
	p, err := policy.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := p.Rule("own-tmp-delete"); r.Mode != policy.ModeLive {
		t.Fatal("the test did not make the rule live")
	}
	e.Policy = p
	e.Preferences.Live = true
	return e
}

func TestPolicyLive(t *testing.T) {
	ctx := context.Background()
	a := cfg(false)
	a.Owner.Sub = "human:chrispian"
	svc, c, _ := open(t, a)
	e := liveEngine(t)
	svc.WithPolicy(e)
	n := 0
	run := func() (approvalapi.SubmitRequest, approvalapi.Approval, approvals.PolicyEvaluation) {
		t.Helper()
		n++
		req := commandRun(t, c, fmt.Sprintf("live-%d", n), ownTmp())
		sub, _, err := svc.Submit(ctx, warden, req)
		if err != nil {
			t.Fatal(err)
		}
		ev := waitEval(t, svc, sub.ApprovalID)
		got, _ := svc.Get(ctx, owner, sub.ApprovalID)
		return req, got, ev
	}
	// Live in the file, but no graduation: nothing is decided, and the record says why.
	_, got, ev := run()
	if got.Status != approvalapi.StatusPending || !strings.Contains(ev.Evaluation.LiveBlock, "no active owner graduation") {
		t.Fatalf("ungraduated: %+v %+v", got, ev.Evaluation)
	}
	// A producer cannot submit a graduation, and only the owner asks for one.
	if _, _, err := svc.Submit(ctx, warden, digested(t, approvalapi.SubmitRequest{IdempotencyKey: "g", Source: "warden", Kind: approvalapi.KindPolicyGraduation, Tier: approvalapi.TierCritical,
		Principal: approvalapi.Principal{Sub: "x", Kind: approvalapi.KindApp}, Requested: approvalapi.Requested{Audience: "gatecrasher", Scopes: []string{"policy.live"}, TTLSeconds: 60}, Purpose: "p", ExpiresAt: c.now().Add(time.Hour)})); err == nil {
		t.Fatal("a producer submitted a graduation")
	}
	if _, err := svc.RequestGraduation(ctx, warden, approvals.GraduationRequest{Rule: "own-tmp-delete", PerHour: 2, Days: 7}); err == nil {
		t.Fatal("a producer asked for a graduation")
	}
	grad, err := svc.RequestGraduation(ctx, owner, approvals.GraduationRequest{Rule: "own-tmp-delete", MaxTier: "critical", PerHour: 2, Days: 7})
	if err != nil {
		t.Fatal(err)
	}
	// Pending in the owner's queue: still nothing decided.
	if _, got, _ = run(); got.Status != approvalapi.StatusPending {
		t.Fatalf("pending graduation decided: %+v", got)
	}
	// The owner approves the graduation (critical: the owner only).
	if _, err = svc.Decide(ctx, approver, grad.ApprovalID, approvalapi.DecideRequest{Outcome: approvalapi.OutcomeApproved}); err == nil {
		t.Fatal("an approver agent graduated a rule")
	}
	if _, err = svc.Decide(ctx, owner, grad.ApprovalID, approvalapi.DecideRequest{Outcome: approvalapi.OutcomeApproved}); err != nil {
		t.Fatal(err)
	}
	gs, _ := svc.Graduations(ctx, owner)
	if len(gs) != 1 || gs[0].State != "active" || gs[0].PerHour != 2 {
		t.Fatalf("graduations %+v", gs)
	}
	// Now the rule decides, as policy:<rule>, with its explanation signed in.
	req, got, ev := run()
	if got.Status != approvalapi.StatusApproved || ev.Agreement != "live" {
		t.Fatalf("live: %+v %+v", got, ev)
	}
	claims, err := approvalapi.VerifyDecision(got.Decision, svc.JWKS(), req.Source, c.now())
	if err != nil {
		t.Fatal(err)
	}
	if claims.Decider.Kind != approvalapi.KindPolicy || claims.Decider.Sub != "policy:own-tmp-delete@1" || claims.Policy == nil || claims.Policy.Graduation != grad.ApprovalID || claims.Policy.Reason == "" {
		t.Fatalf("claims %+v", claims)
	}
	exp := approvalapi.Expect{RequestID: req.IdempotencyKey, RequestDigest: req.RequestDigest, Tier: req.Tier, Requested: req.Requested, Owner: "human:chrispian"}
	if err = claims.Check(exp); err == nil {
		t.Fatal("a producer that does not accept policy decisions accepted one")
	}
	exp.Policy = []string{"own-tmp-delete"}
	if err = claims.Check(exp); err != nil {
		t.Fatal(err)
	}
	// The rate ceiling (2 per hour per agent).
	if _, got, _ = run(); got.Status != approvalapi.StatusApproved {
		t.Fatalf("second within the rate: %+v", got)
	}
	if _, got, ev = run(); got.Status != approvalapi.StatusPending || !strings.Contains(ev.Evaluation.LiveBlock, "rate") {
		t.Fatalf("over the rate: %+v %+v", got, ev.Evaluation)
	}
	// Kill switches: the owner's preferences.
	c.add(2 * time.Hour)
	e.Preferences.Kill = []string{"own-tmp-delete"}
	if _, got, ev = run(); got.Status != approvalapi.StatusPending || !strings.Contains(ev.Evaluation.LiveBlock, "kill") {
		t.Fatalf("killed: %+v %+v", got, ev.Evaluation)
	}
	e.Preferences.Kill = nil
	e.Preferences.Live = false
	if _, got, _ = run(); got.Status != approvalapi.StatusPending {
		t.Fatalf("live off: %+v", got)
	}
	e.Preferences.Live = true
	// A changed rule is a different rule: the graduation goes stale.
	saved := e.Policy
	p2, err := policy.Parse([]byte(strings.Replace(seedPolicyText(t), "under its own tmp, scratch or worktree.\n    resolve: self\n    mode: shadow", "under its own tmp, scratch or worktree (changed).\n    resolve: self\n    mode: live", 1)))
	if err != nil {
		t.Fatal(err)
	}
	e.Policy = p2
	if _, got, ev = run(); got.Status != approvalapi.StatusPending || ev.Evaluation.Rule != "own-tmp-delete" || !strings.Contains(ev.Evaluation.LiveBlock, "no active owner graduation") {
		t.Fatalf("stale graduation decided: %+v %+v", got, ev.Evaluation)
	}
	e.Policy = saved
	// Revoked: never again.
	if err = svc.RevokeGraduation(ctx, owner, grad.ApprovalID); err != nil {
		t.Fatal(err)
	}
	if _, got, _ = run(); got.Status != approvalapi.StatusPending {
		t.Fatalf("revoked graduation decided: %+v", got)
	}
	gs, _ = svc.Graduations(ctx, owner)
	if gs[0].State != "revoked" {
		t.Fatalf("state %+v", gs)
	}
}

func TestGraduationCeilingTier(t *testing.T) {
	ctx := context.Background()
	a := cfg(false)
	svc, c, _ := open(t, a)
	svc.WithPolicy(liveEngine(t))
	grad, err := svc.RequestGraduation(ctx, owner, approvals.GraduationRequest{Rule: "own-tmp-delete", MaxTier: "elevated", PerHour: 5, Days: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Decide(ctx, owner, grad.ApprovalID, approvalapi.DecideRequest{Outcome: approvalapi.OutcomeApproved}); err != nil {
		t.Fatal(err)
	}
	// The request is critical; the graduation stops at elevated.
	sub, _, err := svc.Submit(ctx, warden, commandRun(t, c, "tier", ownTmp()))
	if err != nil {
		t.Fatal(err)
	}
	ev := waitEval(t, svc, sub.ApprovalID)
	if got, _ := svc.Get(ctx, owner, sub.ApprovalID); got.Status != approvalapi.StatusPending || !strings.Contains(ev.Evaluation.LiveBlock, "tier") {
		t.Fatalf("%+v %+v", got, ev.Evaluation)
	}
	// Bad graduation requests.
	for _, g := range []approvals.GraduationRequest{
		{Rule: "nope", PerHour: 1, Days: 1},
		{Rule: "own-tmp-delete", PerHour: 0, Days: 1},
		{Rule: "own-tmp-delete", PerHour: 1, Days: 0},
		{Rule: "own-tmp-delete", PerHour: 1, Days: 91},
		{Rule: "workspace-read-build-test", MaxTier: "critical", PerHour: 1, Days: 1},
	} {
		if _, err := svc.RequestGraduation(ctx, owner, g); err == nil {
			t.Fatalf("accepted %+v", g)
		}
	}
}
