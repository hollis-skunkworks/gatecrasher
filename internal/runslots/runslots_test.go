package runslots_test

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hollis-labs/libs/core/store"
	"github.com/hollis-labs/libs/core/store/migrate"
	libauth "github.com/hollis-labs/libs/security/auth"

	"github.com/hollis-labs/gatecrasher/internal/runslots"
	"github.com/hollis-labs/gatecrasher/internal/storage"
)

var (
	laptop = libauth.Principal{Verified: true, ID: "key:laptop", Kind: libauth.KindService, Audience: "gatecrasher"}
	hub    = libauth.Principal{Verified: true, ID: "key:hub", Kind: libauth.KindService, Audience: "gatecrasher"}
	nobody = libauth.Principal{Verified: true, ID: "key:nobody", Kind: libauth.KindService, Audience: "gatecrasher"}
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func open(t *testing.T) (*runslots.Service, *clock) {
	t.Helper()
	dir := t.TempDir()
	sc := store.Config{Driver: store.DriverSQLite, SQLite: store.SQLiteConfig{Path: filepath.Join(dir, "gatecrasher.db"), Journal: "wal", Synchronous: "FULL", CreateParentDir: true}}
	st, err := store.Open(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	fs, root := storage.Migrations()
	if err = migrate.Ensure(context.Background(), sc, st, migrate.Source{FS: fs, Root: root}); err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	svc, err := runslots.New(st, map[string]string{laptop.ID: "conduit", hub.ID: "conduit"}, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return svc, c
}

func report(c *clock, node string, runs ...runslots.Run) runslots.Report {
	return runslots.Report{Node: node, At: c.now(), MaxActive: 50, ApprovalTTLSeconds: 900, Runs: runs}
}

func run(id, principal, state string, created time.Time) runslots.Run {
	return runslots.Run{ID: id, Principal: principal, State: state, CreatedAt: created, Command: "echo " + id}
}

func status(err error) int {
	var e *runslots.Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

func TestReportAndView(t *testing.T) {
	svc, c := open(t)
	ctx := context.Background()
	t0 := c.now()
	ans, err := svc.Report(ctx, laptop, report(c, "test-laptop",
		run("0000000001-aaaaaa", "agent-a", "pending", t0.Add(-time.Hour)),
		run("0000000002-bbbbbb", "agent-a", "approved", t0.Add(-time.Minute)),
		run("0000000003-cccccc", "agent-b", "running", t0),
		runslots.Run{ID: "0000000004-dddddd", Principal: "agent-b", State: "pending", CreatedAt: t0, Command: "line one\nline two\x1b[31m"},
	))
	if err != nil || len(ans.Purges) != 0 {
		t.Fatalf("%+v, %v", ans, err)
	}
	if _, err = svc.Report(ctx, hub, report(c, "test-hub")); err != nil {
		t.Fatal(err)
	}
	v, err := svc.View(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Nodes) != 2 || v.Nodes[0].Node != "test-hub" || v.Nodes[1].Node != "test-laptop" {
		t.Fatalf("nodes %+v", v.Nodes)
	}
	n := v.Nodes[1]
	if n.Active != 4 || n.MaxActive != 50 || n.Stale || len(n.Principals) != 2 || n.Source != "conduit" {
		t.Fatalf("node %+v", n)
	}
	a := n.Principals[0]
	if a.Principal != "agent-a" || a.Pending != 1 || a.Approved != 1 || a.Running != 0 || a.Runs[0].ID != "0000000001-aaaaaa" {
		t.Errorf("agent-a %+v", a)
	}
	b := n.Principals[1]
	if b.Running != 1 || b.Pending != 1 || b.Runs[1].Command != "line one line two [31m" {
		t.Errorf("agent-b %+v", b)
	}
	// The next report replaces the runs; an old report shows as stale.
	if _, err = svc.Report(ctx, laptop, report(c, "test-laptop")); err != nil {
		t.Fatal(err)
	}
	c.add(10 * time.Minute)
	v, _ = svc.View(ctx)
	if v.Nodes[1].Active != 0 || !v.Nodes[1].Stale {
		t.Errorf("after an empty report and 10 minutes: %+v", v.Nodes[1])
	}
}

func TestReportRefusals(t *testing.T) {
	svc, c := open(t)
	ctx := context.Background()
	if _, err := svc.Report(ctx, nobody, report(c, "test-laptop")); status(err) != http.StatusForbidden {
		t.Errorf("unknown producer: %v", err)
	}
	if _, err := svc.Report(ctx, laptop, report(c, "test-laptop")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Report(ctx, hub, report(c, "test-laptop")); status(err) != http.StatusForbidden {
		t.Errorf("another producer's node: %v", err)
	}
	for name, r := range map[string]runslots.Report{
		"bad node":  report(c, "Bad Node"),
		"no run id": report(c, "test-laptop", run("", "a", "pending", c.now())),
		"bad state": report(c, "test-laptop", run("0000000001-aaaaaa", "a", "done", c.now())),
	} {
		if _, err := svc.Report(ctx, laptop, r); status(err) != http.StatusBadRequest {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPurgeOrderRoundTrip(t *testing.T) {
	svc, c := open(t)
	ctx := context.Background()
	t0 := c.now()
	if _, err := svc.Report(ctx, laptop, report(c, "test-laptop", run("0000000001-aaaaaa", "agent-a", "pending", t0.Add(-time.Hour)))); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RequestPurge(ctx, "gatecrasher:user:usr_owner", runslots.PurgeRequest{Node: "test-unknown", RunIDs: []string{"0000000001-aaaaaa"}}); status(err) != http.StatusNotFound {
		t.Errorf("unknown node: %v", err)
	}
	if _, err := svc.RequestPurge(ctx, "", runslots.PurgeRequest{Node: "test-laptop", AllPending: true, Principal: "agent-a"}); status(err) != http.StatusForbidden {
		t.Errorf("no requester: %v", err)
	}
	one, err := svc.RequestPurge(ctx, "gatecrasher:user:usr_owner", runslots.PurgeRequest{Node: "test-laptop", RunIDs: []string{"0000000001-aaaaaa"}})
	if err != nil {
		t.Fatal(err)
	}
	stale, err := svc.RequestPurge(ctx, "gatecrasher:user:usr_owner", runslots.PurgeRequest{Node: "test-laptop", Stale: true, OlderThanSeconds: 600, Principal: "agent-a"})
	if err != nil {
		t.Fatal(err)
	}
	// Another producer never receives this node's orders.
	if _, err = svc.Report(ctx, hub, report(c, "test-laptop")); status(err) != http.StatusForbidden {
		t.Fatalf("hub took the laptop's orders: %v", err)
	}
	c.add(time.Second)
	ans, err := svc.Report(ctx, laptop, report(c, "test-laptop", run("0000000001-aaaaaa", "agent-a", "pending", t0.Add(-time.Hour))))
	if err != nil || len(ans.Purges) != 2 {
		t.Fatalf("orders %+v, %v", ans, err)
	}
	o := ans.Purges[0]
	if o.ID != one.ID || len(o.RunIDs) != 1 || o.By != "gatecrasher:user:usr_owner" {
		t.Errorf("order %+v", o)
	}
	if s := ans.Purges[1]; s.ID != stale.ID || !s.Stale || s.OlderThanSeconds != 600 || s.Principal != "agent-a" {
		t.Errorf("stale order %+v", s)
	}
	// Delivered once: the next report brings nothing new.
	if again, _ := svc.Report(ctx, laptop, report(c, "test-laptop")); len(again.Purges) != 0 {
		t.Fatalf("redelivered %+v", again)
	}
	v, _ := svc.View(ctx)
	if len(v.Purges) != 2 || v.Purges[0].Status != runslots.StatusDelivered || v.Purges[0].DeliveredAt == nil {
		t.Fatalf("purges %+v", v.Purges)
	}
	r := report(c, "test-laptop")
	r.Results = []runslots.PurgeResult{{ID: one.ID, Purged: []string{"0000000001-aaaaaa"}}, {ID: stale.ID, Purged: []string{}, Error: "nothing"}}
	if _, err = svc.Report(ctx, laptop, r); err != nil {
		t.Fatal(err)
	}
	v, _ = svc.View(ctx)
	got := map[string]runslots.Purge{}
	for _, p := range v.Purges {
		got[p.ID] = p
	}
	if p := got[one.ID]; p.Status != runslots.StatusDone || p.Result == nil || len(p.Result.Purged) != 1 || p.DoneAt == nil || p.RequestedBy != "gatecrasher:user:usr_owner" {
		t.Errorf("done %+v", p)
	}
	if p := got[stale.ID]; p.Status != runslots.StatusFailed {
		t.Errorf("failed %+v", p)
	}
}

func TestPurgeRequestValidation(t *testing.T) {
	svc, c := open(t)
	ctx := context.Background()
	if _, err := svc.Report(ctx, laptop, report(c, "test-laptop")); err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]runslots.PurgeRequest{
		"nothing":           {Node: "test-laptop"},
		"two modes":         {Node: "test-laptop", Stale: true, AllPending: true, Principal: "a"},
		"prefix":            {Node: "test-laptop", RunIDs: []string{"0000"}},
		"stale, no owner":   {Node: "test-laptop", Stale: true},
		"pending, no one":   {Node: "test-laptop", AllPending: true},
		"ids + principal":   {Node: "test-laptop", RunIDs: []string{"0000000001-aaaaaa"}, Principal: "a"},
		"age without stale": {Node: "test-laptop", AllPending: true, Principal: "a", OlderThanSeconds: 60},
	} {
		if _, err := svc.RequestPurge(ctx, "gatecrasher:user:usr_owner", in); status(err) != http.StatusBadRequest {
			t.Errorf("%s: %v", name, err)
		}
	}
}
