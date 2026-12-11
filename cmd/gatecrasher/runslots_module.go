package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"

	surfacemodule "github.com/hollis-labs/surface/module"

	"github.com/hollis-labs/gatecrasher/internal/runslots"
)

// The Active runs view (CW-20261211-0002): Conduit's run slots per gateway node and principal,
// with purges. A Surface module of Gatecrasher's own, served in-process behind ownerGate: its
// routes (/api/m/runslots/...) reach only the owner, and a purge records the signed-in user.

func init() { surfacemodule.Register(runSlotsUI) }

var runSlotsUI = &runSlotsModule{}

type runSlotsModule struct {
	surfacemodule.Base
	mu  sync.Mutex
	svc *runslots.Service
}

// use sets the store the view reads (nil: approvals are not configured).
func (m *runSlotsModule) use(s *runslots.Service) {
	m.mu.Lock()
	m.svc = s
	m.mu.Unlock()
}

func (m *runSlotsModule) service() *runslots.Service {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.svc
}

func (m *runSlotsModule) Manifest() surfacemodule.Manifest {
	return surfacemodule.Manifest{
		ID: "runslots", Title: "Active runs", Version: "0.1.0",
		About: "Conduit's run slots on every gateway node: the pending, approved and running runs of each principal, as each gateway last reported them, with purges the gateway applies on its next report.",
		Views: []surfacemodule.View{{
			ID: "runslots", Title: "Active runs", Icon: "activity", Width: 980, Height: 680, Menu: true,
			Render: surfacemodule.Component("runslots/main"),
		}},
	}
}

func (m *runSlotsModule) Start(_ context.Context, h surfacemodule.Host) error {
	h.Handle("GET /view", http.HandlerFunc(m.view))
	h.Handle("POST /purge", http.HandlerFunc(m.purge))
	return nil
}

func (m *runSlotsModule) view(w http.ResponseWriter, r *http.Request) {
	svc := m.service()
	if svc == nil {
		uiErr(w, http.StatusServiceUnavailable, "approvals are not configured")
		return
	}
	v, err := svc.View(r.Context())
	if err != nil {
		uiErr(w, http.StatusInternalServerError, "the run slots could not be read")
		return
	}
	uiJSON(w, http.StatusOK, v)
}

func (m *runSlotsModule) purge(w http.ResponseWriter, r *http.Request) {
	svc := m.service()
	if svc == nil {
		uiErr(w, http.StatusServiceUnavailable, "approvals are not configured")
		return
	}
	u, ok := surfacemodule.UserOf(r.Context())
	if !ok || u.ID == "" {
		uiErr(w, http.StatusForbidden, "sign in first")
		return
	}
	var in runslots.PurgeRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil {
		uiErr(w, http.StatusBadRequest, "invalid purge")
		return
	}
	p, err := svc.RequestPurge(r.Context(), purgeBy(u), in)
	if err != nil {
		var e *runslots.Error
		if errors.As(err, &e) {
			uiErr(w, e.Status, e.Message)
			return
		}
		uiErr(w, http.StatusInternalServerError, "the purge could not be recorded")
		return
	}
	uiJSON(w, http.StatusCreated, p)
}

// purgeBy is who a purge is recorded as: the gateway writes purged:<by> on each run.
func purgeBy(u surfacemodule.User) string {
	if u.Kind == "user" {
		return "gatecrasher:user:" + u.ID
	}
	return "gatecrasher:" + u.ID
}

func uiJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func uiErr(w http.ResponseWriter, status int, msg string) {
	uiJSON(w, status, map[string]string{"error": msg, "message": msg})
}
