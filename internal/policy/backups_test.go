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

// nightly writes a sources file and one day of the nightly backup job records for live (as name).
func nightly(t *testing.T, live, name string, content []byte, sum string) NightlySource {
	t.Helper()
	root := t.TempDir()
	day := filepath.Join(root, "daily", "2026-12-01")
	if err := os.MkdirAll(day, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(day, name+".db.gz"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	if sum == "" {
		h := sha256.Sum256(content)
		sum = hex.EncodeToString(h[:])
	}
	_ = os.WriteFile(filepath.Join(day, "SHA256SUMS"), []byte(sum+"  "+name+".db.gz\n"+strings.Repeat("0", 64)+"  other.db.gz\n"), 0o600)
	dir := filepath.Dir(live)
	src := filepath.Join(root, "sources.sh")
	_ = os.WriteFile(src, []byte("FAB="+dir+"\ndeclare -A DBS=(\n  ["+name+"]=$FAB/"+filepath.Base(live)+"\n  [x]=$HOME/elsewhere.db\n)\n"), 0o600)
	return NightlySource{Dir: filepath.Join(root, "daily"), SourcesFile: src}
}

func TestNightlySource(t *testing.T) {
	now := time.Now()
	n := nightly(t, "/data/app/registry.db", "registry", []byte("gz bytes"), "")
	recs := n.Find("/data/app/registry.db")
	if len(recs) != 1 || recs[0].Source != "nightly" || recs[0].SHA256 == "" {
		t.Fatalf("records %+v", recs)
	}
	c := checkRecord(recs[0], n.Root(), 24*time.Hour, now)
	if !c.OK || c.Strength != "strong" || c.SHA256 == "" {
		t.Fatalf("check %+v", c)
	}
	if len(n.Find("/data/app/other.db")) != 0 {
		t.Fatal("found a backup of a file the sources do not list")
	}
	// Too old.
	if c = checkRecord(recs[0], n.Root(), time.Nanosecond, now.Add(time.Hour)); c.OK {
		t.Fatalf("stale %+v", c)
	}
	// A hash that does not match the record.
	bad := nightly(t, "/data/app/registry.db", "registry", []byte("gz bytes"), strings.Repeat("a", 64))
	if c = checkRecord(bad.Find("/data/app/registry.db")[0], bad.Root(), 24*time.Hour, now); c.OK {
		t.Fatalf("mismatch %+v", c)
	}
	// A record pointing outside its source's root (a symlink escape).
	outside := filepath.Join(t.TempDir(), "x.db.gz")
	_ = os.WriteFile(outside, []byte("x"), 0o600)
	if c = checkRecord(BackupRecord{Source: "nightly", Path: outside, At: now, SHA256: "x"}, n.Root(), time.Hour, now); c.OK {
		t.Fatalf("outside %+v", c)
	}
}

func TestFleetSource(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "registry", ".fleet-install", "backups", "20261201", "registry.pre-v1.db")
	_ = os.MkdirAll(filepath.Dir(dest), 0o700)
	_ = os.WriteFile(dest, []byte("SQLite format 3"), 0o600)
	state := `{"current":{"backups":[{"kind":"sqlite_backup","src":"/data/registry.db","dest":"` + dest + `"}]},"history":[]}`
	_ = os.WriteFile(filepath.Join(root, "registry", ".fleet-install", "state.json"), []byte(state), 0o600)
	f := FleetSource{Dir: root}
	recs := f.Find("/data/registry.db")
	if len(recs) != 1 {
		t.Fatalf("records %+v", recs)
	}
	if c := checkRecord(recs[0], f.Root(), time.Hour, time.Now()); !c.OK || c.Strength != "weak" {
		t.Fatalf("check %+v", c)
	}
}

func TestBackupThenDeleteFromSources(t *testing.T) {
	e := seed(t, "")
	n := nightly(t, "/data/registry.db", "registry", []byte("gz"), "")
	e.Preferences.BackupSources.Nightly = &struct {
		Dir         string `yaml:"dir"`
		SourcesFile string `yaml:"sources_file"`
	}{Dir: n.Dir, SourcesFile: n.SourcesFile}
	e.Now = time.Now
	in := req(approvalapi.Segment{ToolID: "tool:cli/sqlite3", MatchedRules: []string{}, Resources: []approvalapi.Resource{{Kind: "database", ID: "/data/registry.db", Op: "delete"}}})
	ev := e.Evaluate(context.Background(), in)
	if ev.Resolve != ResolveSelf || ev.Rule != "backup-then-delete" || ev.Evidence != "strong" || len(ev.Backups) != 1 || ev.Backups[0].Source != "nightly" {
		t.Fatalf("%+v", ev)
	}
	// A database the backup tools never backed up: owner.
	in.Context.Segments[0].Resources[0].ID = "/data/unbacked.db"
	if ev = e.Evaluate(context.Background(), in); ev.Resolve != ResolveOwner {
		t.Fatalf("unbacked: %+v", ev)
	}
}
