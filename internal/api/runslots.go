package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	libauth "github.com/hollis-labs/libs/security/auth"

	"github.com/hollis-labs/gatecrasher/internal/runslots"
	"github.com/hollis-labs/gatecrasher/pkg/approvalapi"
)

// PathRunSlotsReport is where a Conduit gateway reports the runs holding its run slots and
// picks up the owner's purge orders (internal/runslots). It takes the producer's key.
const PathRunSlotsReport = "/api/gate/v1/runslots/report"

// RunSlots is the run-slot store the report route serves.
type RunSlots interface {
	Report(context.Context, libauth.Principal, runslots.Report) (runslots.Answer, error)
}

// WithRunSlots serves the run-slot report; without it the route answers 503.
func (h *Handler) WithRunSlots(r RunSlots) *Handler {
	h.runslots = r
	return h
}

func runSlotRoutes() []Route {
	return []Route{{http.MethodPost, PathRunSlotsReport, approvalapi.ScopeSubmit}}
}

func (h *Handler) mountRunSlots(m *http.ServeMux) {
	m.HandleFunc("POST "+PathRunSlotsReport, h.guarded(approvalapi.ScopeSubmit, h.runSlotReport))
}

func (h *Handler) runSlotReport(w http.ResponseWriter, r *http.Request, p libauth.Principal) {
	if h.runslots == nil {
		writeErr(w, http.StatusServiceUnavailable, approvalapi.ErrCodeUnavailable, "Run slots are not configured")
		return
	}
	if r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
		writeErr(w, http.StatusBadRequest, approvalapi.ErrCodeInvalid, "A JSON body is required")
		return
	}
	var in runslots.Report
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, runslots.MaxBody))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
		writeErr(w, http.StatusBadRequest, approvalapi.ErrCodeInvalid, "Invalid body")
		return
	}
	out, err := h.runslots.Report(r.Context(), p, in)
	if err != nil {
		var e *runslots.Error
		if errors.As(err, &e) {
			writeErr(w, e.Status, e.Code, e.Message)
			return
		}
		writeApprovalErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
