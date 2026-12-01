package approvals_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/hollis-labs/gatecrasher/internal/approvals"
	"github.com/hollis-labs/gatecrasher/internal/policy"
	"github.com/hollis-labs/gatecrasher/pkg/approvalapi"
)

func seedEngine(t *testing.T) *policy.Engine {
	t.Helper()
	pr, err := os.ReadFile("../policy/seed/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse(pr)
	if err != nil {
		t.Fatal(err)
	}
	fr, err := os.ReadFile("../policy/seed/preferences.yaml")
	if err != nil {
		t.Fatal(err)
	}
	f, err := policy.ParsePreferences(fr)
	if err != nil {
		t.Fatal(err)
	}
	return &policy.Engine{Policy: p, Preferences: f, Facts: policy.StaticFacts{
		"tool:cli/rm": {ID: "tool:cli/rm", Source: "reviewed", Effect: "destructive"},
	}}
}

func commandRun(t *testing.T, c *clock, key string, ctx *approvalapi.RequestContext) approvalapi.SubmitRequest {
	return digested(t, approvalapi.SubmitRequest{
		IdempotencyKey: key, Source: "warden", Kind: "command_run", Tier: approvalapi.TierCritical,
		Principal: approvalapi.Principal{Sub: "agt_a", Kind: approvalapi.KindAgent},
		Requested: approvalapi.Requested{Audience: "conduit", Scopes: []string{"conduit.run"}, TTLSeconds: 600},
		Purpose:   "rm /tmp/agt_a/x", ExpiresAt: c.now().Add(time.Hour), Context: ctx,
	})
}

func waitEval(t *testing.T, svc *approvals.Service, id string) approvals.PolicyEvaluation {
	t.Helper()
	for range 200 {
		evs, err := svc.PolicyEvaluations(context.Background(), owner, approvals.PolicyFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range evs {
			if e.ApprovalID == id {
				return e
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no evaluation of %s", id)
	return approvals.PolicyEvaluation{}
}

func TestPolicyShadow(t *testing.T) {
	ctx := context.Background()
	a := cfg(false)
	a.Owner.Sub = "human:chrispian"
	svc, c, _ := open(t, a)
	svc.WithPolicy(seedEngine(t))
	own := &approvalapi.RequestContext{Version: approvalapi.ContextVersion, Agent: approvalapi.ContextAgent{ID: "agt_a"}, Cwd: "/w",
		Segments: []approvalapi.Segment{{ToolID: "tool:cli/rm", Paths: []approvalapi.PathRef{{Path: "/tmp/agt_a/x", Op: "delete", Area: "tmp", CreatedBy: &approvalapi.CreatedBy{Agent: "agt_a"}}}}}}
	// A malformed context is refused at submit.
	bad := commandRun(t, c, "bad", &approvalapi.RequestContext{Version: approvalapi.ContextVersion, Agent: approvalapi.ContextAgent{ID: "agt_a"}, Cwd: "relative"})
	if _, _, err := svc.Submit(ctx, warden, bad); err == nil {
		t.Fatal("a relative cwd was accepted")
	}
	// The context is in the digest.
	r1 := commandRun(t, c, "r1", own)
	plain := r1
	plain.Context = nil
	if d, _ := plain.Digest(); d == r1.RequestDigest {
		t.Fatal("the context is not in the digest")
	}
	sub, _, err := svc.Submit(ctx, warden, r1)
	if err != nil {
		t.Fatal(err)
	}
	ev := waitEval(t, svc, sub.ApprovalID)
	if ev.Evaluation.Resolve != policy.ResolveSelf || ev.Evaluation.Rule != "own-tmp-delete" || ev.Evaluation.Mode != policy.ModeShadow || ev.Agreement != "" {
		t.Fatalf("evaluation %+v", ev)
	}
	// Shadow never decides: the request is still pending, and the card says what policy would do.
	if a, _ := svc.Get(ctx, owner, sub.ApprovalID); a.Status != approvalapi.StatusPending {
		t.Fatalf("shadow decided: %+v", a)
	}
	card, err := svc.Card(ctx, owner, sub.ApprovalID)
	if err != nil || card.Policy == nil || card.Policy.Resolve != policy.ResolveSelf || card.Policy.Mode != policy.ModeShadow {
		t.Fatalf("card policy: %v %+v", err, card.Policy)
	}
	// The owner approves: agreement.
	if _, err = svc.Decide(ctx, owner, sub.ApprovalID, approvalapi.DecideRequest{Outcome: approvalapi.OutcomeApproved}); err != nil {
		t.Fatal(err)
	}
	if ev = waitEval(t, svc, sub.ApprovalID); ev.Agreement != "agree" || ev.ActualStatus != "approved" || ev.ActualDecider != "human:chrispian" {
		t.Fatalf("compared %+v", ev)
	}
	// Somebody else's file: escalated; the owner denies it.
	other := commandRun(t, c, "r2", &approvalapi.RequestContext{Version: approvalapi.ContextVersion, Agent: approvalapi.ContextAgent{ID: "agt_a"},
		Segments: []approvalapi.Segment{{ToolID: "tool:cli/rm", Paths: []approvalapi.PathRef{{Path: "/srv/x", Op: "delete", Area: "other"}}}}})
	sub2, _, _ := svc.Submit(ctx, warden, other)
	waitEval(t, svc, sub2.ApprovalID)
	_, _ = svc.Decide(ctx, owner, sub2.ApprovalID, approvalapi.DecideRequest{Outcome: approvalapi.OutcomeDenied})
	if ev = waitEval(t, svc, sub2.ApprovalID); ev.Agreement != "escalated" || ev.Evaluation.Resolve != policy.ResolveOwner {
		t.Fatalf("escalated %+v", ev)
	}
	// Replay evaluates again; the report counts the latest evaluation of each request.
	n, err := svc.PolicyReplay(ctx, owner, "2000-01-01T00:00:00.000000000Z", "")
	if err != nil || n != 2 {
		t.Fatalf("replay %d %v", n, err)
	}
	rep, err := svc.PolicyReport(ctx, owner, "")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]approvals.RuleReport{}
	for _, r := range rep {
		got[r.Rule] = r
	}
	if got["own-tmp-delete"].Agree != 1 || got["own-tmp-delete"].Total != 1 || got[""].Escalated != 1 || got["own-tmp-delete"].Candidate {
		t.Fatalf("report %+v", rep)
	}
	// The record is the owner's.
	if _, err = svc.PolicyEvaluations(ctx, warden, approvals.PolicyFilter{}); err == nil {
		t.Fatal("a producer read the policy record")
	}
}
