package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// ToolFacts is what the Registry says about one tool.
type ToolFacts struct {
	ID string `json:"id"`
	// Source is which classification the facts come from: reviewed (effective), proposed, or
	// defaults (nothing decided: the pessimistic defaults).
	Source       string     `json:"source"`
	Effect       string     `json:"effect,omitempty"`
	ApprovalTier string     `json:"approval_tier,omitempty"`
	ReadOnly     bool       `json:"read_only"`
	Rules        []FlagRule `json:"rules,omitempty"`
}

// FlagRule is one Registry flag rule of a tool.
type FlagRule struct {
	ID       string   `json:"id"`
	FlagsAny []string `json:"flags_any,omitempty"`
	Sub      string   `json:"subcommand,omitempty"`
	// Argv: the rule matches on argument values (when.argument "argv" + pattern), which only the
	// producer can evaluate.
	Argv bool `json:"argv,omitempty"`
	// SetEffect raises the call's effect when the rule matches.
	SetEffect string `json:"set_effect,omitempty"`
}

// Facts looks tools up. ErrUnknownTool: the Registry has no such tool.
type Facts interface {
	Tool(ctx context.Context, id string) (ToolFacts, error)
}

// ErrUnknownTool is a tool the Registry does not know.
var ErrUnknownTool = errors.New("policy: the Registry does not know this tool")

// RegistryFacts reads tool_classify from the Registry with a read key, and caches answers.
type RegistryFacts struct {
	BaseURL   string
	TokenFile string
	TTL       time.Duration
	Client    *http.Client

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	f   ToolFacts
	err error
	at  time.Time
}

// Tool answers from the cache when it is fresh.
func (r *RegistryFacts) Tool(ctx context.Context, id string) (ToolFacts, error) {
	ttl := r.TTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[string]cached{}
	}
	if c, ok := r.cache[id]; ok && time.Since(c.at) < ttl {
		r.mu.Unlock()
		return c.f, c.err
	}
	r.mu.Unlock()
	f, err := r.fetch(ctx, id)
	if err == nil || errors.Is(err, ErrUnknownTool) {
		r.mu.Lock()
		r.cache[id] = cached{f: f, err: err, at: time.Now()}
		r.mu.Unlock()
	}
	return f, err
}

func (r *RegistryFacts) fetch(ctx context.Context, id string) (ToolFacts, error) {
	tok, err := os.ReadFile(r.TokenFile)
	if err != nil {
		return ToolFacts{}, errors.New("policy: the Registry read key cannot be read")
	}
	args, _ := json.Marshal(map[string]string{"id": id})
	u := strings.TrimRight(r.BaseURL, "/") + "/v1/tools/classification?args=" + url.QueryEscape(string(args))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return ToolFacts{}, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	c := r.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	res, err := c.Do(req)
	if err != nil {
		return ToolFacts{}, fmt.Errorf("policy: the Registry cannot be reached: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode == http.StatusNotFound {
		return ToolFacts{ID: id}, ErrUnknownTool
	}
	if res.StatusCode != http.StatusOK {
		return ToolFacts{}, fmt.Errorf("policy: the Registry answered %s", res.Status)
	}
	return parseClassify(id, body)
}

type classification struct {
	Effect       string `json:"effect"`
	ApprovalTier string `json:"approval_tier"`
	ReadOnly     bool   `json:"read_only"`
	Rules        []struct {
		ID   string `json:"id"`
		When struct {
			Subcommand string   `json:"subcommand"`
			FlagsAny   []string `json:"flags_any"`
			Argument   string   `json:"argument"`
			Pattern    string   `json:"pattern"`
		} `json:"when"`
		Set struct {
			Effect string `json:"effect"`
		} `json:"set"`
	} `json:"rules"`
}

func parseClassify(id string, body []byte) (ToolFacts, error) {
	var out struct {
		Review *struct {
			State     string          `json:"state"`
			Effective *classification `json:"effective"`
			Proposed  *classification `json:"proposed"`
		} `json:"review"`
		Defaults *classification `json:"defaults"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return ToolFacts{}, fmt.Errorf("policy: the Registry's answer cannot be read: %w", err)
	}
	f := ToolFacts{ID: id, Source: "defaults"}
	c := out.Defaults
	if rv := out.Review; rv != nil {
		switch {
		case rv.State == "reviewed" && rv.Effective != nil:
			f.Source, c = "reviewed", rv.Effective
		case rv.Proposed != nil:
			f.Source, c = "proposed", rv.Proposed
		}
	}
	if c == nil {
		return f, nil
	}
	f.Effect, f.ApprovalTier, f.ReadOnly = c.Effect, c.ApprovalTier, c.ReadOnly
	for _, r := range c.Rules {
		f.Rules = append(f.Rules, FlagRule{ID: r.ID, FlagsAny: r.When.FlagsAny, Sub: r.When.Subcommand, Argv: r.When.Argument != "" && r.When.Pattern != "", SetEffect: r.Set.Effect})
	}
	return f, nil
}

// StaticFacts is a fixed set of facts (tests, and a fallback that knows nothing).
type StaticFacts map[string]ToolFacts

// Tool answers from the map.
func (s StaticFacts) Tool(_ context.Context, id string) (ToolFacts, error) {
	f, ok := s[id]
	if !ok {
		return ToolFacts{ID: id}, ErrUnknownTool
	}
	return f, nil
}

// BackupCheck is the result of checking one backup reference.
type BackupCheck struct {
	Ref      string `json:"ref"`
	For      string `json:"for,omitempty"`
	Source   string `json:"source,omitempty"` // nightly, fleet-install, or a request's evidence pointer
	OK       bool   `json:"ok"`
	Strength string `json:"strength"` // strong (hash verified against the tool's record), weak (file only), none
	At       string `json:"at,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Detail   string `json:"detail"`
}

// checkBackup verifies a backup reference itself: under an allowed root after resolving
// symlinks, a regular non-empty file, newer than maxAge, named for the resource, and, when a
// sidecar <file>.manifest.json exists, matching its sha256 with integrity "ok". It never opens a
// database.
func checkBackup(ref, resource string, roots []string, maxAge time.Duration, now time.Time) BackupCheck {
	out := BackupCheck{Ref: ref, Strength: "none"}
	resolved, err := filepath.EvalSymlinks(ref)
	if err != nil {
		out.Detail = "the backup does not exist"
		return out
	}
	under := false
	for _, root := range roots {
		r, rerr := filepath.EvalSymlinks(root)
		if rerr != nil {
			continue
		}
		if rel, rerr := filepath.Rel(r, resolved); rerr == nil && rel != "." && !strings.HasPrefix(rel, "..") {
			under = true
		}
	}
	if !under {
		out.Detail = "the backup is not under an allowed backup root"
		return out
	}
	st, err := os.Stat(resolved)
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		out.Detail = "the backup is not a non-empty regular file"
		return out
	}
	if now.Sub(st.ModTime()) > maxAge {
		out.Detail = fmt.Sprintf("the backup is older than %s", maxAge)
		return out
	}
	base := strings.ToLower(filepath.Base(resolved))
	name := strings.ToLower(strings.TrimSuffix(filepath.Base(resource), filepath.Ext(resource)))
	if name == "" || !strings.Contains(base, name) {
		out.Detail = "the backup is not named for " + resource
		return out
	}
	out.OK, out.Strength, out.Detail = true, "weak", "file present and recent; no manifest"
	raw, err := os.ReadFile(resolved + ".manifest.json") //nolint:gosec // under an allowed root
	if err != nil {
		return out
	}
	var m struct {
		SHA256    string `json:"sha256"`
		Integrity string `json:"integrity"`
	}
	if json.Unmarshal(raw, &m) != nil || m.SHA256 == "" {
		out.OK, out.Strength, out.Detail = false, "none", "the backup manifest cannot be read"
		return out
	}
	sum, err := fileSHA256(resolved)
	if err != nil || !strings.EqualFold(strings.TrimPrefix(m.SHA256, "sha256:"), sum) || m.Integrity != "ok" {
		out.OK, out.Strength, out.Detail = false, "none", "the backup does not match its manifest, or its integrity check did not pass"
		return out
	}
	out.Strength, out.Detail = "strong", "file, manifest sha256 and integrity check verified"
	return out
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // under an allowed root
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func anyIn(have, want []string) bool {
	for _, h := range have {
		if slices.Contains(want, h) {
			return true
		}
	}
	return false
}
