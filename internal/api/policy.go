package api

import (
	"net/http"
	"strconv"
	"time"

	libauth "github.com/hollis-labs/libs/security/auth"

	"github.com/hollis-labs/gatecrasher/internal/approvals"
)

// pathPolicy is the policy engine record (docs/policy.md): evaluations, the per-rule report and
// the replay. The owner only.
const pathPolicy = "/api/gate/v1/policy"

func (h *Handler) policyEvaluations(w http.ResponseWriter, r *http.Request, p libauth.Principal) {
	q := r.URL.Query()
	f := approvals.PolicyFilter{Rule: q.Get("rule"), Agreement: q.Get("agreement"), Since: q.Get("since")}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeErr(w, http.StatusBadRequest, "invalid", "limit must be a positive number")
			return
		}
		f.Limit = n
	}
	out, err := h.approvals.PolicyEvaluations(r.Context(), p, f)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"evaluations": out})
}

func (h *Handler) policyReport(w http.ResponseWriter, r *http.Request, p libauth.Principal) {
	since := r.URL.Query().Get("since")
	out, err := h.approvals.PolicyReport(r.Context(), p, since)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": out})
}

// policyReplay evaluates every request since a time again (the close-out trial re-run).
func (h *Handler) policyReplay(w http.ResponseWriter, r *http.Request, p libauth.Principal) {
	var in struct {
		Since  time.Time `json:"since"`
		Source string    `json:"source"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	n, err := h.approvals.PolicyReplay(r.Context(), p, in.Since.UTC().Format("2006-01-02T15:04:05.000000000Z"), in.Source)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"evaluated": n})
}
