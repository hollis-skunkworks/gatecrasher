package policy

import (
	"context"
	"log/slog"
	"os"
	"sync"
	"time"
)

// Files is the engine over the rules and preferences files, re-read when either changes. A file
// that cannot be read or parsed keeps the last good version, and with none every request
// escalates to the owner (fail closed).
type Files struct {
	RulesPath       string
	PreferencesPath string
	Facts           Facts
	Rate            RateCounter

	mu     sync.Mutex
	engine *Engine
	stamp  [2]time.Time
}

// Rule is the current rule with this id.
func (f *Files) Rule(id string) (Rule, bool) { return f.current().Policy.Rule(id) }

// Evaluate evaluates with the current files.
func (f *Files) Evaluate(ctx context.Context, in Input) Evaluation {
	return f.current().Evaluate(ctx, in)
}

func modTime(path string) time.Time {
	st, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}

func (f *Files) current() *Engine {
	f.mu.Lock()
	defer f.mu.Unlock()
	stamp := [2]time.Time{modTime(f.RulesPath), modTime(f.PreferencesPath)}
	if f.engine != nil && stamp == f.stamp {
		return f.engine
	}
	p, err := Load(f.RulesPath)
	if err != nil {
		slog.Warn("policy: the rules file cannot be used; keeping the last good rules", "err", err)
		if f.engine != nil {
			return f.engine
		}
		p = &Policy{Version: 1, digest: "none"}
	}
	prefs, err := LoadPreferences(f.PreferencesPath)
	if err != nil {
		slog.Warn("policy: the preferences file cannot be used; keeping the last good preferences", "err", err)
		if f.engine != nil {
			return f.engine
		}
		prefs = &Preferences{digest: "none"}
	}
	f.engine = &Engine{Policy: p, Preferences: prefs, Facts: f.Facts, Rate: f.Rate}
	f.stamp = stamp
	slog.Info("policy: loaded", "rules", len(p.Rules), "policy_digest", p.Digest(), "preferences_digest", prefs.Digest())
	return f.engine
}
