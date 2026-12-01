package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hollis-labs/gatecrasher/pkg/approvalapi"
)

func seed(t *testing.T, backupRoot string) *Engine {
	t.Helper()
	pr, err := os.ReadFile("seed/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(pr)
	if err != nil {
		t.Fatal(err)
	}
	fr, err := os.ReadFile("seed/preferences.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if backupRoot != "" {
		fr = []byte(strings.ReplaceAll(string(fr), "/srv/data/backups", backupRoot))
	}
	f, err := ParsePreferences(fr)
	if err != nil {
		t.Fatal(err)
	}
	facts := StaticFacts{
		"tool:cli/rm":       {ID: "tool:cli/rm", Source: "reviewed", Effect: "destructive", Rules: []FlagRule{{ID: "recursive-force", FlagsAny: []string{"-rf"}}}},
		"tool:cli/git/push": {ID: "tool:cli/git/push", Source: "reviewed", Effect: "network", Rules: []FlagRule{{ID: "force-push", FlagsAny: []string{"--force", "-f"}}}},
		"tool:cli/go/test":  {ID: "tool:cli/go/test", Source: "proposed", Effect: "exec"},
		"tool:cli/sqlite3":  {ID: "tool:cli/sqlite3", Source: "reviewed", Effect: "destructive"},
		"tool:cli/curl":     {ID: "tool:cli/curl", Source: "reviewed", Effect: "network"},
	}
	return &Engine{Policy: p, Preferences: f, Facts: facts, Now: func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) }}
}

func req(segs ...approvalapi.Segment) Input {
	return Input{Kind: "command_run", Source: "conduit", Tier: approvalapi.TierCritical, Principal: approvalapi.Principal{Sub: "agt_a", Kind: approvalapi.KindAgent},
		Context: &approvalapi.RequestContext{Version: approvalapi.ContextVersion, Agent: approvalapi.ContextAgent{ID: "agt_a"}, Cwd: "/w", Segments: segs}}
}

var mine = &approvalapi.CreatedBy{Agent: "agt_a", RunID: "run_1"}

func TestOwnTmpDelete(t *testing.T) {
	e := seed(t, "")
	ev := e.Evaluate(context.Background(), req(approvalapi.Segment{ToolID: "tool:cli/rm", Paths: []approvalapi.PathRef{{Path: "/tmp/agt_a/x", Op: "delete", Area: "tmp", CreatedBy: mine}}}))
	if ev.Resolve != ResolveSelf || ev.Rule != "own-tmp-delete" || ev.Mode != ModeShadow {
		t.Fatalf("%+v", ev)
	}
	// Somebody else's file, or unknown provenance: owner.
	for _, cb := range []*approvalapi.CreatedBy{nil, {Agent: "agt_b"}} {
		ev = e.Evaluate(context.Background(), req(approvalapi.Segment{ToolID: "tool:cli/rm", Paths: []approvalapi.PathRef{{Path: "/tmp/x", Op: "delete", Area: "tmp", CreatedBy: cb}}}))
		if ev.Resolve != ResolveOwner {
			t.Fatalf("not owned: %+v", ev)
		}
		var miss Miss
		for _, m := range ev.Misses {
			if m.Rule == "own-tmp-delete" {
				miss = m
			}
		}
		if miss.Check != "segment 1 (tool:cli/rm): path /tmp/x" || !strings.Contains(miss.Detail, "created by") {
			t.Fatalf("miss %+v", ev.Misses)
		}
	}
	// A matched flag rule (rm -rf): owner.
	ev = e.Evaluate(context.Background(), req(approvalapi.Segment{ToolID: "tool:cli/rm", Flags: []string{"-rf"}, Paths: []approvalapi.PathRef{{Path: "/tmp/agt_a/x", Op: "delete", Area: "tmp", CreatedBy: mine}}}))
	if ev.Resolve != ResolveOwner {
		t.Fatalf("flag rule: %+v", ev)
	}
	// Every segment must hold: one bad segment escalates the whole request.
	ev = e.Evaluate(context.Background(), req(
		approvalapi.Segment{ToolID: "tool:cli/rm", Paths: []approvalapi.PathRef{{Path: "/tmp/agt_a/x", Op: "delete", Area: "tmp", CreatedBy: mine}}},
		approvalapi.Segment{ToolID: "tool:cli/rm", Paths: []approvalapi.PathRef{{Path: "/etc/x", Op: "delete", Area: "other"}}}))
	if ev.Resolve != ResolveOwner {
		t.Fatalf("mixed segments: %+v", ev)
	}
}

func TestPreferencesNeverAndAllow(t *testing.T) {
	e := seed(t, "")
	in := req(approvalapi.Segment{ToolID: "tool:cli/git/push", Resources: []approvalapi.Resource{{Kind: "branch", ID: "main", Op: "push", CreatedBy: mine}}})
	in.Context.Workspace = &approvalapi.Workspace{Branch: "main"}
	if ev := e.Evaluate(context.Background(), in); ev.Resolve != ResolveOwner || !strings.Contains(ev.Reason, "never") {
		t.Fatalf("push to main: %+v", ev)
	}
	// Own feature branch: own-git.
	in = req(approvalapi.Segment{ToolID: "tool:cli/git/push", Resources: []approvalapi.Resource{{Kind: "branch", ID: "feat/x", Op: "push", CreatedBy: mine}}})
	if ev := e.Evaluate(context.Background(), in); ev.Resolve != ResolveSelf || ev.Rule != "own-git" {
		t.Fatalf("own branch: %+v", ev)
	}
	// Force push is never self.
	in.Context.Segments[0].Flags = []string{"--force"}
	if ev := e.Evaluate(context.Background(), in); ev.Resolve != ResolveOwner {
		t.Fatalf("force: %+v", ev)
	}
	// Without the owner's allow, a self rule does not apply.
	e.Preferences.Allow = nil
	in.Context.Segments[0].Flags = nil
	if ev := e.Evaluate(context.Background(), in); ev.Resolve != ResolveOwner {
		t.Fatalf("not allowed: %+v", ev)
	}
}

func TestBackupThenDelete(t *testing.T) {
	root := t.TempDir()
	e := seed(t, root)
	backup := filepath.Join(root, "registry-20261201-pre.db")
	if err := os.WriteFile(backup, []byte("SQLite format 3\x00 data"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.Now = func() time.Time { return now }
	del := func(ref string) Input {
		in := req(approvalapi.Segment{ToolID: "tool:cli/sqlite3", Resources: []approvalapi.Resource{{Kind: "database", ID: "/data/registry.db", Op: "delete"}}})
		if ref != "" {
			in.Context.Evidence = []approvalapi.EvidenceRef{{Kind: "backup", For: "/data/registry.db", Ref: ref}}
		}
		return in
	}
	ev := e.Evaluate(context.Background(), del(backup))
	if ev.Resolve != ResolveSelf || ev.Rule != "backup-then-delete" || ev.Evidence != "weak" {
		t.Fatalf("weak backup: %+v", ev)
	}
	// With a manifest that matches: strong.
	sum := sha256.Sum256([]byte("SQLite format 3\x00 data"))
	if err := os.WriteFile(backup+".manifest.json", []byte(`{"sha256":"`+hex.EncodeToString(sum[:])+`","integrity":"ok"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if ev = e.Evaluate(context.Background(), del(backup)); ev.Evidence != "strong" {
		t.Fatalf("strong: %+v", ev)
	}
	// No evidence, evidence outside the roots, a stale backup, a backup for something else: owner.
	outside := filepath.Join(t.TempDir(), "registry.db")
	_ = os.WriteFile(outside, []byte("x"), 0o600)
	other := filepath.Join(root, "messaging-20261201.db")
	_ = os.WriteFile(other, []byte("x"), 0o600)
	for name, ref := range map[string]string{"none": "", "outside": outside, "other": other} {
		if ev = e.Evaluate(context.Background(), del(ref)); ev.Resolve != ResolveOwner {
			t.Fatalf("%s: %+v", name, ev)
		}
	}
	e.Now = func() time.Time { return now.Add(48 * time.Hour) }
	if ev = e.Evaluate(context.Background(), del(backup)); ev.Resolve != ResolveOwner {
		t.Fatalf("stale: %+v", ev)
	}
}

func TestFailClosedWithoutRegistryAndFromConstraints(t *testing.T) {
	e := seed(t, "")
	// Conduit's current constraints: no paths or provenance, so nothing ownership-based applies;
	// a read-only build in the workspace still has no paths, so workspace-read-build-test (paths
	// optional) may apply on Registry effects alone.
	in := Input{Kind: "command_run", Source: "conduit", Tier: approvalapi.TierElevated, Principal: approvalapi.Principal{Sub: "agt_a"},
		Constraints: map[string]any{"run_id": "run_9", "cwd": "/w", "effect": "exec", "tools": []any{"tool:cli/go/test"}}}
	ev := e.Evaluate(context.Background(), in)
	if ev.ContextSource != "constraints" || ev.Resolve != ResolveSelf || ev.Rule != "workspace-read-build-test" || ev.Evidence != "weak" {
		t.Fatalf("build from constraints: %+v", ev)
	}
	// A tool the Registry does not know: fail closed.
	in.Constraints["tools"] = []any{"tool:cli/unknown"}
	if ev = e.Evaluate(context.Background(), in); ev.Resolve != ResolveOwner {
		t.Fatalf("unknown tool: %+v", ev)
	}
	// Network is never in workspace-read-build-test.
	in.Constraints["tools"] = []any{"tool:cli/curl"}
	in.Constraints["effect"] = "network"
	if ev = e.Evaluate(context.Background(), in); ev.Resolve != ResolveOwner {
		t.Fatalf("network: %+v", ev)
	}
}

func TestRateLimit(t *testing.T) {
	e := seed(t, "")
	e.Rate = func(context.Context, string, string, time.Time) (int, error) { return 60, nil }
	ev := e.Evaluate(context.Background(), req(approvalapi.Segment{ToolID: "tool:cli/rm", Paths: []approvalapi.PathRef{{Path: "/tmp/agt_a/x", Op: "delete", Area: "tmp", CreatedBy: mine}}}))
	if ev.Resolve != ResolveOwner {
		t.Fatalf("over the rate: %+v", ev)
	}
}

func TestParseRefusesBadRules(t *testing.T) {
	for _, bad := range []string{
		"version: 2\nrules: []\n",
		"version: 1\nrules: [{id: x, resolve: everyone, mode: shadow, max_tier: critical}]\n",
		"version: 1\nrules: [{id: x, resolve: self, mode: sometimes, max_tier: critical}]\n",
		"version: 1\nrules: [{id: X!, resolve: self, mode: shadow, max_tier: critical}]\n",
		"version: 1\nrules: [{id: x, resolve: self, mode: shadow, max_tier: critical, unknown: 1}]\n",
		"version: 1\nrules: [{id: x, resolve: self, mode: shadow, max_tier: critical}, {id: x, resolve: owner, mode: shadow, max_tier: ground}]\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestFlagRulesArgvAndIncompletePaths(t *testing.T) {
	e := seed(t, "")
	e.Facts = StaticFacts{
		"tool:cli/rm":     {ID: "tool:cli/rm", Source: "reviewed", Effect: "write", Rules: []FlagRule{{ID: "force", FlagsAny: []string{"-f"}, SetEffect: "destructive"}}},
		"tool:cli/gh/run": {ID: "tool:cli/gh/run", Source: "reviewed", Effect: "read", Rules: []FlagRule{{ID: "run-delete", Argv: true, SetEffect: "destructive"}}},
	}
	own := approvalapi.PathRef{Path: "/tmp/agt_a/x", Op: "delete", Area: "tmp", CreatedBy: mine}
	// A combined short flag (-rf) matches the -f rule, and its set effect is raised.
	ev := e.Evaluate(context.Background(), req(approvalapi.Segment{ToolID: "tool:cli/rm", Flags: []string{"-rf"}, Paths: []approvalapi.PathRef{own}}))
	if ev.Resolve != ResolveOwner {
		t.Fatalf("-rf: %+v", ev)
	}
	// An argument rule Conduit did not report on: fail closed; reported as not matched ([]): ok.
	seg := approvalapi.Segment{ToolID: "tool:cli/gh/run", Effects: []string{"read"}}
	elevated := func(seg approvalapi.Segment) Input { in := req(seg); in.Tier = approvalapi.TierElevated; return in }
	if ev = e.Evaluate(context.Background(), elevated(seg)); ev.Resolve != ResolveOwner {
		t.Fatalf("argv unreported: %+v", ev)
	}
	seg.MatchedRules = []string{}
	if ev = e.Evaluate(context.Background(), elevated(seg)); ev.Resolve != ResolveSelf || ev.Rule != "workspace-read-build-test" {
		t.Fatalf("argv reported none: %+v", ev)
	}
	seg.MatchedRules = []string{"run-delete"}
	if ev = e.Evaluate(context.Background(), elevated(seg)); ev.Resolve != ResolveOwner {
		t.Fatalf("argv reported matched: %+v", ev)
	}
	// Paths only known at run time never satisfy an ownership rule.
	f := false
	if ev = e.Evaluate(context.Background(), req(approvalapi.Segment{ToolID: "tool:cli/rm", PathsComplete: &f,
		Paths: []approvalapi.PathRef{own, {Path: "", Op: "delete", Area: "other"}}})); ev.Resolve != ResolveOwner {
		t.Fatalf("incomplete: %+v", ev)
	}
}

func TestContextFromConstraints(t *testing.T) {
	e := seed(t, "")
	in := Input{Kind: "command_run", Tier: approvalapi.TierCritical, Principal: approvalapi.Principal{Sub: "conduit"},
		Constraints: map[string]any{"run_id": "run_1", "context": map[string]any{
			"version": "request-context/v1", "agent": map[string]any{"id": "agt_a"},
			"segments": []any{map[string]any{"tool_id": "tool:cli/rm", "matched_rules": []any{},
				"paths": []any{map[string]any{"path": "/tmp/agt_a/x", "op": "delete", "area": "tmp", "created_by": map[string]any{"agent": "agt_a"}}}}},
		}}}
	ev := e.Evaluate(context.Background(), in)
	if ev.ContextSource != "constraints.context" || ev.Resolve != ResolveSelf || ev.Rule != "own-tmp-delete" {
		t.Fatalf("%+v", ev)
	}
}
