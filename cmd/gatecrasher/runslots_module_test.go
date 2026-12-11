package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/hollis-labs/libs/core/store"
	"github.com/hollis-labs/libs/core/store/migrate"
	libauth "github.com/hollis-labs/libs/security/auth"
	surfacemodule "github.com/hollis-labs/surface/module"

	"github.com/hollis-labs/gatecrasher/internal/runslots"
	"github.com/hollis-labs/gatecrasher/internal/storage"
)

func TestRunSlotsModuleRecordsWhoPurged(t *testing.T) {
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
	svc, err := runslots.New(st, map[string]string{"key:laptop": "conduit"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	producer := libauth.Principal{Verified: true, ID: "key:laptop"}
	if _, err = svc.Report(context.Background(), producer, runslots.Report{Node: "test-laptop", At: time.Now(),
		Runs: []runslots.Run{{ID: "0000000001-aaaaaa", Principal: "agent-a", State: "pending", CreatedAt: time.Now()}}}); err != nil {
		t.Fatal(err)
	}
	m := &runSlotsModule{}

	// Not configured: the view says so.
	w := httptest.NewRecorder()
	m.view(w, httptest.NewRequest(http.MethodGet, "/view", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured view: %d", w.Code)
	}
	m.use(svc)

	w = httptest.NewRecorder()
	m.view(w, httptest.NewRequest(http.MethodGet, "/view", nil))
	var v runslots.View
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil || len(v.Nodes) != 1 || v.Nodes[0].Active != 1 {
		t.Fatalf("view %d %s", w.Code, w.Body)
	}

	body, _ := json.Marshal(runslots.PurgeRequest{Node: "test-laptop", RunIDs: []string{"0000000001-aaaaaa"}})
	// No user in the context: refused.
	w = httptest.NewRecorder()
	m.purge(w, httptest.NewRequest(http.MethodPost, "/purge", bytes.NewReader(body)))
	if w.Code != http.StatusForbidden {
		t.Fatalf("purge without a user: %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodPost, "/purge", bytes.NewReader(body))
	r = r.WithContext(surfacemodule.WithUser(r.Context(), surfacemodule.User{ID: "usr_owner", Kind: "user"}))
	w = httptest.NewRecorder()
	m.purge(w, r)
	var p runslots.Purge
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &p) != nil || p.RequestedBy != "gatecrasher:user:usr_owner" || p.Status != runslots.StatusPending {
		t.Fatalf("purge %d %s", w.Code, w.Body)
	}
	if got := purgeBy(surfacemodule.User{ID: "key:k_owner"}); got != "gatecrasher:key:k_owner" {
		t.Errorf("owner key purge by %q", got)
	}

	ans, err := svc.Report(context.Background(), producer, runslots.Report{Node: "test-laptop", At: time.Now()})
	if err != nil || len(ans.Purges) != 1 || ans.Purges[0].By != "gatecrasher:user:usr_owner" {
		t.Fatalf("order %+v, %v", ans, err)
	}
}
