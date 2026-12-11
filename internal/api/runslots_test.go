package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	libauth "github.com/hollis-labs/libs/security/auth"

	"github.com/hollis-labs/gatecrasher/internal/api"
	"github.com/hollis-labs/gatecrasher/internal/runslots"
	"github.com/hollis-labs/gatecrasher/pkg/approvalapi"
)

type fakeSlots struct{ got []runslots.Report }

func (f *fakeSlots) Report(_ context.Context, p libauth.Principal, r runslots.Report) (runslots.Answer, error) {
	if p.ID != "key:warden" {
		return runslots.Answer{}, &runslots.Error{Status: http.StatusForbidden, Code: "forbidden", Message: "Not a configured producer"}
	}
	f.got = append(f.got, r)
	return runslots.Answer{Purges: []runslots.Order{{ID: "prg_x", AllPending: true, Principal: "a", By: "gatecrasher:user:usr_owner"}}}, nil
}

func TestRunSlotReportRoute(t *testing.T) {
	found := false
	for _, r := range api.Routes() {
		if r.Pattern == api.PathRunSlotsReport {
			found = r.Method == http.MethodPost && r.Scope == approvalapi.ScopeSubmit
		}
	}
	if !found {
		t.Fatal("the report route is not in the scope table with gatecrasher.approval.submit")
	}
	g := "gatecrasher"
	v := tokens{
		"warden": {Verified: true, ID: "key:warden", Kind: libauth.KindService, Audience: g, Scopes: []string{approvalapi.ScopeSubmit}},
		"reader": {Verified: true, ID: "key:reader", Kind: libauth.KindService, Audience: g, Scopes: []string{approvalapi.ScopeRead}},
		"other":  {Verified: true, ID: "key:other", Kind: libauth.KindService, Audience: g, Scopes: []string{approvalapi.ScopeSubmit}},
	}
	f := &fakeSlots{}
	srv := httptest.NewServer(api.New(nil, v).WithApprovals(nil).WithRunSlots(f).Mux())
	t.Cleanup(srv.Close)
	body := runslots.Report{Node: "test-laptop", Runs: []runslots.Run{{ID: "0000000001-aaaaaa", State: "pending"}}}
	// approvals not configured: 503 like the other approval routes
	if code := call(t, srv, http.MethodPost, api.PathRunSlotsReport, "warden", body, nil); code != http.StatusServiceUnavailable {
		t.Fatalf("without approvals: %d", code)
	}
	srv2 := httptest.NewServer(api.New(nil, v).WithApprovals(stubApprovals{}).WithRunSlots(f).Mux())
	t.Cleanup(srv2.Close)
	var ans runslots.Answer
	if code := call(t, srv2, http.MethodPost, api.PathRunSlotsReport, "warden", body, &ans); code != http.StatusOK || len(ans.Purges) != 1 || ans.Purges[0].ID != "prg_x" {
		t.Fatalf("report: %d %+v", code, ans)
	}
	if len(f.got) != 1 || f.got[0].Node != "test-laptop" {
		t.Fatalf("got %+v", f.got)
	}
	for tok, want := range map[string]int{"reader": http.StatusForbidden, "other": http.StatusForbidden, "nope": http.StatusUnauthorized} {
		if code := call(t, srv2, http.MethodPost, api.PathRunSlotsReport, tok, body, nil); code != want {
			t.Errorf("%s: %d, want %d", tok, code, want)
		}
	}
	if code := call(t, srv2, http.MethodPost, api.PathRunSlotsReport, "warden", map[string]any{"node": "x", "extra": 1}, nil); code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", code)
	}
}

// stubApprovals stands for a configured inbox; the report route calls none of its methods.
type stubApprovals struct{ api.Approvals }
