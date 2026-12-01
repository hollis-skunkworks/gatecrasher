package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	libauth "github.com/hollis-labs/libs/security/auth"
	surfacemodule "github.com/hollis-labs/surface/module"

	"github.com/hollis-labs/gatecrasher/internal/settings"
)

type fakeVerifier map[string]libauth.Principal

func (f fakeVerifier) Verify(_ context.Context, token string) (libauth.Principal, error) {
	p, ok := f[token]
	if !ok {
		return libauth.Principal{}, errors.New("unknown")
	}
	return p, nil
}

func TestOwnerGate(t *testing.T) {
	var seen surfacemodule.User
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = surfacemodule.UserOf(r.Context())
		w.WriteHeader(http.StatusTeapot)
	})
	v := fakeVerifier{
		"owner-key": {Verified: true, ID: "key:k_owner"},
		"session":   {Verified: true, ID: "user:usr_owner", Kind: "user"},
		"producer":  {Verified: true, ID: "key:k_producer"},
		"other":     {Verified: true, ID: "user:usr_other", Kind: "user", Scopes: []string{"*"}},
	}
	g := &ownerGate{verify: v, owners: []string{"key:k_owner", "user:usr_owner"}, next: next}
	for _, tc := range []struct {
		path, token string
		want        int
	}{
		{"/", "", http.StatusTeapot},            // the page: it shows the sign-in
		{"/assets/x.js", "", http.StatusTeapot}, // its assets
		{"/api/cards", "", http.StatusUnauthorized},
		{"/api/cards", "nope", http.StatusUnauthorized},
		{"/api/cards", "producer", http.StatusForbidden},
		{"/api/cards", "other", http.StatusForbidden}, // a wildcard user who is not the owner
		{"/api/cards", "owner-key", http.StatusTeapot},
		{"/api/cards", "session", http.StatusTeapot},
		{"/mcp", "session", http.StatusNotFound},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s with %q: %d, want %d", tc.path, tc.token, w.Code, tc.want)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/api/cards", nil)
	r.Header.Set("Authorization", "Bearer session")
	g.ServeHTTP(httptest.NewRecorder(), r)
	if seen.ID != "usr_owner" || seen.Kind != "user" {
		t.Fatalf("user %+v", seen)
	}
}

func TestUISettings(t *testing.T) {
	base := map[string]any{"approvals": map[string]any{"owner": map[string]any{"principal": "key:k_owner", "sub": "human:owner"}}}
	with := func(ui map[string]any) map[string]any {
		m := map[string]any{"approvals": base["approvals"], "ui": ui}
		return m
	}
	if _, err := settings.Parse(with(map[string]any{"enabled": true})); err == nil {
		t.Fatal("ui without an owner key file was accepted")
	}
	if _, err := settings.Parse(with(map[string]any{"enabled": true, "owner_key_file": "k", "owner_user": "key:x"})); err == nil {
		t.Fatal("a non-user owner_user was accepted")
	}
	if _, err := settings.Parse(map[string]any{"ui": map[string]any{"enabled": true, "owner_key_file": "k"}}); err == nil {
		t.Fatal("ui without approvals.owner was accepted")
	}
	s, err := settings.Parse(with(map[string]any{"enabled": true, "owner_key_file": "k", "owner_user": "user:usr_owner"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.UIOwners(); len(got) != 2 || got[0] != "key:k_owner" || got[1] != "user:usr_owner" {
		t.Fatalf("owners %v", got)
	}
}
