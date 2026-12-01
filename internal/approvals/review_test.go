package approvals_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/hollis-labs/gatecrasher/pkg/approvalapi"
)

func reviewItems() []approvalapi.Item {
	return []approvalapi.Item{
		{ID: "tool:mcp/a/read", Digest: "sha256:aa", Title: "read", Summary: "reads", Facts: []approvalapi.Fact{{Label: "effect", Value: "read"}}, Flags: []string{"new_tool"},
			Fields: map[string]any{"effect": "read", "read_only": true}},
		{ID: "tool:mcp/a/write", Digest: "sha256:bb", Title: "write", Fields: map[string]any{"effect": "write", "approval_tier": "elevated"}},
		{ID: "tool:mcp/a/drop", Digest: "sha256:cc", Title: "drop"},
	}
}

func reviewReq(t *testing.T, c *clock, key string, tier approvalapi.Tier) approvalapi.SubmitRequest {
	r := approvalapi.SubmitRequest{
		IdempotencyKey: key, Source: "warden", Kind: approvalapi.KindReview, Tier: tier,
		Principal: approvalapi.Principal{Sub: "service:registry/tool-classifier", Kind: approvalapi.KindApp},
		Purpose:   "classify 3 tools", ExpiresAt: c.now().Add(time.Hour), Items: reviewItems(),
	}
	if tier == approvalapi.TierElevated {
		r.ApproverClass = class
	}
	return digested(t, r)
}

func TestReviewDigestCoversItems(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	a := reviewReq(t, c, "r", approvalapi.TierCritical)
	b := a
	b.Items = reviewItems()
	b.Items[1].Fields["effect"] = "network"
	db, _ := b.Digest()
	if db == a.RequestDigest {
		t.Fatal("a field change must change the digest")
	}
	b.Items = reviewItems()
	b.Items[0].Title, b.Items[0].Facts = "renamed", nil
	if db, _ = b.Digest(); db != a.RequestDigest {
		t.Fatal("display fields must not change the digest")
	}
	// Without items the digest is the one RequestDigest always gave.
	g := request(t, c, "g", approvalapi.TierCritical)
	old, _ := approvalapi.RequestDigest(g.Principal, g.Requested, g.Tier)
	if old != g.RequestDigest {
		t.Fatal("a request without items must keep its digest")
	}
}

func TestReviewValidation(t *testing.T) {
	ctx := context.Background()
	svc, c, _ := open(t, cfg(false))
	bad := func(name string, mut func(*approvalapi.SubmitRequest)) {
		t.Helper()
		r := reviewReq(t, c, name, approvalapi.TierCritical)
		mut(&r)
		r = digested(t, r)
		if _, _, err := svc.Submit(ctx, warden, r); err == nil {
			t.Fatalf("%s: accepted", name)
		} else if st, _ := code(t, err); st != http.StatusBadRequest {
			t.Fatalf("%s: status %d", name, st)
		}
	}
	bad("none", func(r *approvalapi.SubmitRequest) { r.Items = nil })
	bad("dup", func(r *approvalapi.SubmitRequest) { r.Items[1].ID = r.Items[0].ID })
	bad("badid", func(r *approvalapi.SubmitRequest) { r.Items[0].ID = "has space" })
	bad("nodigest", func(r *approvalapi.SubmitRequest) { r.Items[0].Digest = "" })
	bad("notitle", func(r *approvalapi.SubmitRequest) { r.Items[0].Title = " " })
	bad("field", func(r *approvalapi.SubmitRequest) { r.Items[0].Fields["x"] = map[string]any{"a": 1} })
	bad("flag", func(r *approvalapi.SubmitRequest) { r.Items[0].Flags = []string{"Bad Flag"} })
	bad("prompt", func(r *approvalapi.SubmitRequest) { r.Prompt = &approvalapi.Prompt{Question: "q"} })
	// Items are refused on other kinds.
	g := request(t, c, "g1", approvalapi.TierCritical)
	g.Items = reviewItems()
	g = digested(t, g)
	if _, _, err := svc.Submit(ctx, warden, g); err == nil {
		t.Fatal("items on a grant were accepted")
	}
}

func TestReviewPerItemDecision(t *testing.T) {
	ctx := context.Background()
	svc, c, _ := open(t, cfg(false))
	req := reviewReq(t, c, "r1", approvalapi.TierCritical)
	sub, created, err := svc.Submit(ctx, warden, req)
	if err != nil || !created {
		t.Fatal(err)
	}
	card, err := svc.Card(ctx, owner, sub.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}
	if card.Type != approvalapi.CardReview || len(card.Items) != 3 || card.Requested != nil || card.Items[0].Facts[0].Value != "read" || card.Items[0].Outcome != nil {
		t.Fatalf("card: %+v", card)
	}
	// Refusals: missing item, unknown edit key, edit on a denied item, outcome inconsistent.
	for name, in := range map[string]approvalapi.DecideRequest{
		"missing": {Outcome: approvalapi.OutcomeApproved, Items: []approvalapi.ItemDecision{{ID: "tool:mcp/a/read", Outcome: approvalapi.OutcomeApproved}}},
		"unknown": {Outcome: approvalapi.OutcomeApproved, Items: []approvalapi.ItemDecision{
			{ID: "tool:mcp/a/read", Outcome: approvalapi.OutcomeApproved, Edits: map[string]any{"nope": "x"}},
			{ID: "tool:mcp/a/write", Outcome: approvalapi.OutcomeDenied}, {ID: "tool:mcp/a/drop", Outcome: approvalapi.OutcomeDenied}}},
		"deniededit": {Outcome: approvalapi.OutcomeApproved, Items: []approvalapi.ItemDecision{
			{ID: "tool:mcp/a/read", Outcome: approvalapi.OutcomeApproved},
			{ID: "tool:mcp/a/write", Outcome: approvalapi.OutcomeDenied, Edits: map[string]any{"effect": "read"}}, {ID: "tool:mcp/a/drop", Outcome: approvalapi.OutcomeDenied}}},
		"inconsistent": {Outcome: approvalapi.OutcomeDenied, Items: []approvalapi.ItemDecision{
			{ID: "tool:mcp/a/read", Outcome: approvalapi.OutcomeApproved},
			{ID: "tool:mcp/a/write", Outcome: approvalapi.OutcomeDenied}, {ID: "tool:mcp/a/drop", Outcome: approvalapi.OutcomeDenied}}},
	} {
		if _, err := svc.Decide(ctx, owner, sub.ApprovalID, in); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// The submitter never decides its own request.
	if _, err := svc.Decide(ctx, warden, sub.ApprovalID, approvalapi.DecideRequest{Outcome: approvalapi.OutcomeDenied}); err == nil {
		t.Fatal("the submitter decided its own request")
	} else if _, cd := code(t, err); cd != approvalapi.ErrCodeNotDecider {
		t.Fatalf("code %s", cd)
	}
	out, err := svc.Decide(ctx, owner, sub.ApprovalID, approvalapi.DecideRequest{Outcome: approvalapi.OutcomeApproved, Items: []approvalapi.ItemDecision{
		{ID: "tool:mcp/a/drop", Outcome: approvalapi.OutcomeDenied, Note: "too broad"},
		{ID: "tool:mcp/a/read", Outcome: approvalapi.OutcomeApproved, Edits: map[string]any{"effect": "read"}}, // same as proposed: dropped
		{ID: "tool:mcp/a/write", Outcome: approvalapi.OutcomeApproved, Edits: map[string]any{"effect": "network"}},
	}})
	if err != nil || out.Status != approvalapi.StatusApproved {
		t.Fatalf("decide: %v %+v", err, out)
	}
	claims := verify(t, svc, out.Approval, req, c.now())
	if claims.Decider.Kind != approvalapi.KindHuman || claims.Response == nil || len(claims.Response.Items) != 3 {
		t.Fatalf("claims: %+v", claims)
	}
	got := claims.Response.Items
	if got[0].ID != "tool:mcp/a/read" || got[0].Digest != "sha256:aa" || got[0].Edits != nil ||
		got[1].Edits["effect"] != "network" || got[2].Outcome != approvalapi.OutcomeDenied || got[2].Note != "too broad" {
		t.Fatalf("items: %+v", got)
	}
	exp := approvalapi.Expect{RequestID: req.IdempotencyKey, RequestDigest: req.RequestDigest, Tier: req.Tier, Owner: "chrispian", Items: req.Items}
	if err := claims.Check(exp); err != nil {
		t.Fatal(err)
	}
	// A decision whose items do not match what was requested fails Check.
	exp.Items = reviewItems()
	exp.Items[0].Digest = "sha256:other"
	if err := claims.Check(exp); err == nil {
		t.Fatal("a stale item digest passed Check")
	}
	exp.Items = nil
	if err := claims.Check(exp); err == nil {
		t.Fatal("items in a decision for a request without items passed Check")
	}
	card, _ = svc.Card(ctx, owner, sub.ApprovalID)
	if card.Items[1].Outcome == nil || card.Items[1].Outcome.Edits["effect"] != "network" || len(card.Actions) != 0 {
		t.Fatalf("decided card: %+v", card.Items)
	}
}

func TestReviewWithoutItemsDecidesAll(t *testing.T) {
	ctx := context.Background()
	svc, c, _ := open(t, cfg(false))
	req := reviewReq(t, c, "r2", approvalapi.TierCritical)
	sub, _, _ := svc.Submit(ctx, warden, req)
	out, err := svc.Decide(ctx, owner, sub.ApprovalID, approvalapi.DecideRequest{Outcome: approvalapi.OutcomeDenied})
	if err != nil {
		t.Fatal(err)
	}
	claims := verify(t, svc, out.Approval, req, c.now())
	for _, it := range claims.Response.Items {
		if it.Outcome != approvalapi.OutcomeDenied {
			t.Fatalf("%+v", it)
		}
	}
}

func TestReviewApproverAgentMayOnlyDeny(t *testing.T) {
	ctx := context.Background()
	svc, c, _ := open(t, cfg(false))
	req := reviewReq(t, c, "r3", approvalapi.TierElevated)
	sub, _, err := svc.Submit(ctx, warden, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Decide(ctx, approver, sub.ApprovalID, approvalapi.DecideRequest{Outcome: approvalapi.OutcomeApproved}); err == nil {
		t.Fatal("an approver agent approved a review")
	} else if _, cd := code(t, err); cd != approvalapi.ErrCodeCeiling {
		t.Fatalf("code %s", cd)
	}
	out, err := svc.Decide(ctx, approver, sub.ApprovalID, approvalapi.DecideRequest{Outcome: approvalapi.OutcomeDenied})
	if err != nil || out.Status != approvalapi.StatusDenied {
		t.Fatalf("%v %+v", err, out)
	}
}

func TestReviewShadowRecordsItems(t *testing.T) {
	ctx := context.Background()
	svc, c, _ := open(t, cfg(true))
	req := reviewReq(t, c, "r4", approvalapi.TierElevated)
	sub, _, _ := svc.Submit(ctx, warden, req)
	out, err := svc.Decide(ctx, approver, sub.ApprovalID, approvalapi.DecideRequest{Outcome: approvalapi.OutcomeDenied})
	if err != nil || !out.Shadow || out.Status != approvalapi.StatusPending {
		t.Fatalf("%v %+v", err, out)
	}
	evs, _ := svc.Events(ctx, sub.ApprovalID)
	last := evs[len(evs)-1]
	var d struct {
		Items []approvalapi.ItemDecision `json:"items"`
	}
	if last.Type != "shadow_decided" || json.Unmarshal(last.Detail, &d) != nil || len(d.Items) != 3 {
		t.Fatalf("%+v", last)
	}
}
