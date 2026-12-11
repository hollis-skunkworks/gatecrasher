package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	libauth "github.com/hollis-labs/libs/security/auth"
	"github.com/hollis-labs/surface/core"
	surfacemodule "github.com/hollis-labs/surface/module"
	_ "github.com/hollis-labs/surface/modules/approvals" // the approvals module (surfaceModules)

	"github.com/hollis-labs/gatecrasher/cmd/gatecrasher/webui"
	"github.com/hollis-labs/gatecrasher/internal/settings"
)

// The owner's interface (gatecrasher.ui): Surface's core, with its approvals module and
// Gatecrasher's own runslots module (runslots_module.go), embedded
// in Gatecrasher's own server. Gatecrasher stays a Substrate app with its own identity, Host
// check and routes; Surface serves the page and its /api routes behind ownerGate.
//
// The approvals module follows Gatecrasher's event stream and decides with the owner's key
// (ui.owner_key_file), over loopback to this same server, exactly as any other surface does:
// a decision made in the page is the owner's, signed as before. web/src/generated/
// gatecrasher.ts lists the page's modules; keep it in step with surfaceModules.

// surfaceModules are the Surface modules the interface starts, in order.
var surfaceModules = []string{"approvals", "runslots"}

// substratePaths are what Gatecrasher's own handler serves when the interface is on: its
// routes, health, and the identity module's sign-in routes (the page signs in through them).
var substratePaths = []string{"/api/gate/", "/healthz", "/api/setup", "/api/login", "/api/logout", "/api/password", "/api/token", "/api/pair", "/api/passkey/", "/api/invite/", "/api/recover", "/api/recover/", "/api/identity/"}

// ui is the running interface.
type ui struct {
	core *core.App
}

// startUI assembles and starts the interface. Its data (the Surface core's database and the
// module's store) lives in <dataDir>/surface, apart from Gatecrasher's database.
func startUI(ctx context.Context, cfg settings.Settings, dataDir, listen string) (*ui, error) {
	assets, err := webui.Assets()
	if err != nil {
		return nil, err
	}
	if assets == nil {
		slog.Warn("gatecrasher: the interface page was not built into this binary; serving its API only")
	}
	// The approvals module reads these when its own settings are empty: this server, as the
	// owner. The owner can still point it elsewhere in the interface's settings.
	if err = os.Setenv("SURFACE_APPROVALS_URL", "http://"+listen); err != nil {
		return nil, err
	}
	if err = os.Setenv("SURFACE_APPROVALS_KEY_FILE", cfg.UI.OwnerKeyFile); err != nil {
		return nil, err
	}
	// Surface's own Host check answers only IPs and localhost unless told the public names.
	if len(cfg.AllowedHosts) > 0 {
		cur := os.Getenv("SURFACE_ALLOWED_HOSTS")
		for _, h := range cfg.AllowedHosts {
			if !slices.Contains(strings.Split(cur, ","), h) {
				if cur != "" {
					cur += ","
				}
				cur += h
			}
		}
		if err = os.Setenv("SURFACE_ALLOWED_HOSTS", cur); err != nil {
			return nil, err
		}
	}
	dir := filepath.Join(dataDir, "surface")
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	a, err := core.New(ctx, core.Options{Name: "gatecrasher", Title: "Gatecrasher", DataDir: dir, Log: slog.Default(), Modules: surfaceModules, Assets: assets})
	if err != nil {
		return nil, err
	}
	if err = a.Start(ctx); err != nil {
		_ = a.Stop(context.Background())
		return nil, err
	}
	return &ui{core: a}, nil
}

func (u *ui) Stop(ctx context.Context) error { return u.core.Stop(ctx) }

// handler routes Gatecrasher's own paths to its handler and the rest to the interface,
// behind the owner gate.
func (u *ui) handler(own http.Handler, verify libauth.Verifier, owners []string) http.Handler {
	mux := http.NewServeMux()
	for _, p := range substratePaths {
		mux.Handle(p, own)
	}
	mux.Handle("/", &ownerGate{verify: verify, owners: owners, next: u.core.Handler()})
	return mux
}

// ownerGate lets a request reach the interface's API only from the owner: a verified caller
// (the session cookie, which the identity middleware turned into the bearer, or the owner
// key) whose id is one of owners. The page and its assets are served to anyone: it shows the
// sign-in. The interface has no MCP endpoint.
type ownerGate struct {
	verify libauth.Verifier
	owners []string
	next   http.Handler
}

func (g *ownerGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == "/mcp" || strings.HasPrefix(path, "/mcp/") {
		http.NotFound(w, r)
		return
	}
	if !strings.HasPrefix(path, "/api/") {
		g.next.ServeHTTP(w, r)
		return
	}
	token, state := libauth.ParseBearer(r.Header.Values("Authorization"))
	if state != "" || token == "" {
		gateFail(w, http.StatusUnauthorized, "unauthorized", "sign in first")
		return
	}
	p, err := g.verify.Verify(r.Context(), token)
	if err != nil || !p.Verified {
		gateFail(w, http.StatusUnauthorized, "unauthorized", "the session ended or the credential is not valid: sign in again")
		return
	}
	if !slices.Contains(g.owners, p.ID) {
		gateFail(w, http.StatusForbidden, "forbidden", "only the owner uses Gatecrasher's interface")
		return
	}
	u := surfacemodule.User{ID: p.ID, Kind: p.Kind, DisplayName: p.Display, Scopes: p.Scopes}
	if id, ok := strings.CutPrefix(p.ID, "user:"); ok {
		u.ID, u.Kind = id, "user"
	}
	g.next.ServeHTTP(w, r.WithContext(surfacemodule.WithUser(r.Context(), u)))
}

func gateFail(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": msg, "error": msg})
}

var errNoListen = errors.New("gatecrasher: the interface needs httphost.addr")
