package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hollis-labs/gatecrasher/pkg/approvalapi"
)

// Input is one request as the engine sees it.
type Input struct {
	ApprovalID string
	Kind       string
	Source     string
	Tier       approvalapi.Tier
	Principal  approvalapi.Principal
	// Context is the producer's request context; when absent the engine derives what it can
	// from Constraints (Conduit's run_id, cwd, effect, tools) and nothing about provenance.
	Context     *approvalapi.RequestContext
	Constraints map[string]any
}

// Check is one condition the engine evaluated, for the explanation.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Evaluation is what the engine would do with one request, and why.
type Evaluation struct {
	Rule        string `json:"rule,omitempty"`
	RuleVersion int    `json:"rule_version,omitempty"`
	RuleDigest  string `json:"rule_digest,omitempty"`
	MaxTier     string `json:"max_tier,omitempty"`
	// LiveEligible: the rule is live in the file, resolves self, and the owner's preferences let
	// it decide (live on, not killed). Whether it decides also needs an active owner graduation
	// for exactly this rule digest and the graduation's ceilings; the inbox checks those.
	LiveEligible      bool           `json:"live_eligible,omitempty"`
	LiveBlock         string         `json:"live_block,omitempty"`
	PolicyDigest      string         `json:"policy_digest"`
	PreferencesDigest string         `json:"preferences_digest"`
	Resolve           string         `json:"resolve"` // self, agents:approve.<class>, owner
	Mode              string         `json:"mode"`    // shadow (version 1)
	Reason            string         `json:"reason"`
	Constraints       map[string]any `json:"constraints,omitempty"`
	Evidence          string         `json:"evidence"` // strong, weak, none: the weakest evidence relied on
	ContextSource     string         `json:"context_source"`
	Checks            []Check        `json:"checks,omitempty"`
	Tools             []ToolFacts    `json:"tools,omitempty"`
	Backups           []BackupCheck  `json:"backups,omitempty"`
	// Misses say, for each rule that did not match, the first check it failed: why the
	// request was not resolved lower.
	Misses []Miss `json:"misses,omitempty"`
}

// Miss is a rule that did not match and the first check it failed.
type Miss struct {
	Rule   string `json:"rule"`
	Check  string `json:"check"`
	Detail string `json:"detail,omitempty"`
}

// Rule is the rule with this id.
func (e *Engine) Rule(id string) (Rule, bool) { return e.Policy.Rule(id) }

// RateCounter says how many times a rule resolved for an agent since a time.
type RateCounter func(ctx context.Context, rule, agent string, since time.Time) (int, error)

// Engine evaluates requests. It is read-only: it never decides.
type Engine struct {
	Policy      *Policy
	Preferences *Preferences
	Facts       Facts
	Rate        RateCounter
	Now         func() time.Time
}

var tierRank = map[string]int{"ground": 0, "elevated": 1, "critical": 2}

// Evaluate resolves a request at the lowest level a rule allows, failing closed: the owner's
// preferences come first (never), then the rules in order; no match escalates to the owner.
func (e *Engine) Evaluate(ctx context.Context, in Input) Evaluation {
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}
	ev := Evaluation{PolicyDigest: e.Policy.Digest(), PreferencesDigest: e.Preferences.Digest(), Resolve: ResolveOwner, Mode: ModeShadow, Evidence: "none"}
	rc, source := requestContext(in)
	ev.ContextSource = source
	tools := e.toolFacts(ctx, rc)
	for _, t := range tools {
		ev.Tools = append(ev.Tools, t.facts)
	}
	if p, ok := e.never(in, rc, tools); ok {
		ev.Reason = "owner preference: never (" + p + ")"
		return ev
	}
	for i := range e.Policy.Rules {
		r := &e.Policy.Rules[i]
		checks, backups, strength, ok := e.match(ctx, r, in, rc, tools, now())
		if !ok {
			for _, c := range checks {
				if !c.OK {
					ev.Misses = append(ev.Misses, Miss{Rule: r.ID, Check: c.Name, Detail: c.Detail})
					break
				}
			}
			continue
		}
		ev.Rule, ev.RuleVersion, ev.Resolve, ev.Checks, ev.Backups, ev.Evidence = r.ID, r.Version, r.Resolve, checks, backups, strength
		ev.RuleDigest, ev.MaxTier, ev.Mode = r.Digest(), r.MaxTier, r.Mode
		switch {
		case r.Mode != ModeLive:
		case r.Resolve != ResolveSelf:
			ev.LiveBlock = "only self rules decide live"
		case !e.Preferences.Live:
			ev.LiveBlock = "live decisions are off in the owner's preferences"
		case slices.Contains(e.Preferences.Kill, r.ID):
			ev.LiveBlock = "the owner's preferences kill this rule"
		default:
			ev.LiveEligible = true
		}
		ev.Constraints = r.Constraints
		ev.Reason = fmt.Sprintf("rule %s: %s", r.ID, r.Description)
		return ev
	}
	ev.Reason = "no rule matched: escalate to the owner (fail closed)"
	return ev
}

// tool is one segment's tool with its Registry facts, or why they are missing.
type tool struct {
	facts ToolFacts
	err   error
}

func (e *Engine) toolFacts(ctx context.Context, rc *approvalapi.RequestContext) []tool {
	var out []tool
	for _, s := range rc.Segments {
		f, err := e.Facts.Tool(ctx, s.ToolID)
		if f.ID == "" {
			f.ID = s.ToolID
		}
		out = append(out, tool{facts: f, err: err})
	}
	return out
}

// requestContext is the producer's context, or what can be derived from Conduit's constraints.
func requestContext(in Input) (*approvalapi.RequestContext, string) {
	if in.Context != nil {
		return in.Context, "context"
	}
	rc := &approvalapi.RequestContext{Version: approvalapi.ContextVersion, Agent: approvalapi.ContextAgent{ID: in.Principal.Sub}}
	c := in.Constraints
	if c == nil {
		return rc, "none"
	}
	// Conduit sends the request context here until the submit's context field is used.
	if raw, ok := c["context"]; ok {
		if b, err := json.Marshal(raw); err == nil {
			var cc approvalapi.RequestContext
			if json.Unmarshal(b, &cc) == nil && cc.Validate() == nil {
				return &cc, "constraints.context"
			}
		}
	}
	rc.RunID, _ = c["run_id"].(string)
	rc.Cwd, _ = c["cwd"].(string)
	effect, _ := c["effect"].(string)
	var tools []string
	switch t := c["tools"].(type) {
	case []any:
		for _, v := range t {
			if s, ok := v.(string); ok {
				tools = append(tools, s)
			}
		}
	case []string:
		tools = t
	}
	for _, t := range tools {
		seg := approvalapi.Segment{ToolID: t}
		if effect != "" {
			seg.Effects = []string{effect}
		}
		rc.Segments = append(rc.Segments, seg)
	}
	return rc, "constraints"
}

// never reports the first owner "never" preference the request matches.
func (e *Engine) never(in Input, rc *approvalapi.RequestContext, tools []tool) (string, bool) {
	for _, p := range e.Preferences.Never {
		if prefMatches(p, in, rc, tools) {
			return p.Description, true
		}
	}
	return "", false
}

func prefMatches(p Preference, in Input, rc *approvalapi.RequestContext, tools []tool) bool {
	if len(p.Kinds) > 0 && !slices.Contains(p.Kinds, in.Kind) {
		return false
	}
	matched := len(p.ToolIDs) == 0 && len(p.Effects) == 0 && len(p.Branches) == 0
	for i, s := range rc.Segments {
		toolOK := len(p.ToolIDs) == 0 || idMatches(s.ToolID, p.ToolIDs)
		effOK := len(p.Effects) == 0 || anyIn(segmentEffects(s, tools[i]), p.Effects)
		brOK := len(p.Branches) == 0 || branchIn(rc, s, p.Branches)
		if toolOK && effOK && brOK && (len(p.ToolIDs) > 0 || len(p.Effects) > 0 || len(p.Branches) > 0) {
			matched = true
		}
	}
	return matched && (len(p.Kinds) > 0 || len(p.ToolIDs) > 0 || len(p.Effects) > 0 || len(p.Branches) > 0)
}

func branchIn(rc *approvalapi.RequestContext, s approvalapi.Segment, branches []string) bool {
	if rc.Workspace != nil && slices.Contains(branches, rc.Workspace.Branch) {
		return true
	}
	for _, r := range s.Resources {
		if r.Kind == "branch" && slices.Contains(branches, r.ID) {
			return true
		}
	}
	return false
}

func (e *Engine) allowed(rule string) bool {
	return slices.ContainsFunc(e.Preferences.Allow, func(p Preference) bool { return p.Rule == rule })
}

// match evaluates one rule. It returns the checks, the backups checked, the weakest evidence
// relied on, and whether every check passed.
func (e *Engine) match(ctx context.Context, r *Rule, in Input, rc *approvalapi.RequestContext, tools []tool, now time.Time) ([]Check, []BackupCheck, string, bool) {
	var checks []Check
	ok := true
	add := func(name string, pass bool, detail string) {
		checks = append(checks, Check{Name: name, OK: pass, Detail: detail})
		ok = ok && pass
	}
	m := r.Match
	add("tier within max_tier", tierRank[string(in.Tier)] <= tierRank[r.MaxTier], fmt.Sprintf("%s ≤ %s", in.Tier, r.MaxTier))
	if r.RequiresAllow {
		add("owner preference allows the rule", e.allowed(r.ID), "")
	}
	if len(m.Kinds) > 0 {
		add("kind", slices.Contains(m.Kinds, in.Kind), in.Kind)
	}
	if len(m.Sources) > 0 {
		add("source", slices.Contains(m.Sources, in.Source), in.Source)
	}
	if len(m.Tiers) > 0 {
		add("tier", slices.Contains(m.Tiers, string(in.Tier)), string(in.Tier))
	}
	if len(m.Agents) > 0 {
		add("agent", slices.Contains(m.Agents, rc.Agent.ID), rc.Agent.ID)
	}
	if len(m.Harnesses) > 0 {
		add("harness", slices.Contains(m.Harnesses, rc.Agent.Harness), rc.Agent.Harness)
	}
	if len(m.Roles) > 0 {
		add("role", slices.Contains(m.Roles, rc.Agent.Role), rc.Agent.Role)
	}
	if !ok {
		return checks, nil, "none", false
	}
	segTerms := len(m.ToolIDs) > 0 || len(m.EffectsSubset) > 0 || len(m.EffectsNone) > 0 || m.FlagRulesNone || len(m.FlagsNone) > 0 || m.Paths != nil || m.Resources != nil || m.Reviewed
	if segTerms && len(rc.Segments) == 0 {
		add("segments", false, "the request names no command segments")
	}
	strength := "strong"
	for i, s := range rc.Segments {
		t := tools[i]
		where := fmt.Sprintf("segment %d (%s)", i+1, s.ToolID)
		if len(m.ToolIDs) > 0 {
			add(where+": tool", idMatches(s.ToolID, m.ToolIDs), "")
		}
		needFacts := len(m.EffectsSubset) > 0 || len(m.EffectsNone) > 0 || m.FlagRulesNone || m.Reviewed
		if needFacts && t.err != nil {
			add(where+": Registry facts", false, errText(t.err))
			continue
		}
		if m.Reviewed {
			add(where+": Registry classification reviewed", t.facts.Source == "reviewed", t.facts.Source)
		}
		if needFacts && t.facts.Source != "reviewed" {
			strength = weaker(strength, "weak")
		}
		effects := segmentEffects(s, t)
		if len(m.EffectsSubset) > 0 {
			add(where+": effects within "+strings.Join(m.EffectsSubset, ","), len(effects) > 0 && subset(effects, m.EffectsSubset), strings.Join(effects, ","))
		}
		if len(m.EffectsNone) > 0 {
			add(where+": no effect in "+strings.Join(m.EffectsNone, ","), !anyIn(effects, m.EffectsNone), strings.Join(effects, ","))
		}
		if m.FlagRulesNone {
			hit := flagRulesHit(s, t.facts)
			add(where+": no Registry flag rule matched", len(hit) == 0, strings.Join(hit, ","))
		}
		if len(m.FlagsNone) > 0 {
			add(where+": no flag in "+strings.Join(m.FlagsNone, ","), !flagsMatch(s.Flags, m.FlagsNone), strings.Join(s.Flags, ","))
		}
		if pm := m.Paths; pm != nil {
			if pm.Required && len(s.Paths) == 0 {
				add(where+": paths", false, "names no paths")
			}
			if s.Incomplete() {
				add(where+": paths complete", false, "some paths are only known at run time")
			}
			for _, p := range s.Paths {
				pass := (len(pm.Areas) == 0 || slices.Contains(pm.Areas, p.Area)) && (len(pm.Ops) == 0 || slices.Contains(pm.Ops, p.Op)) && (pm.CreatedBy != "requester" || ownedBy(p.CreatedBy, rc.Agent.ID))
				add(where+": path "+p.Path, pass, fmt.Sprintf("area %s, op %s, created by %s", p.Area, p.Op, creator(p.CreatedBy)))
			}
		}
		if rm := m.Resources; rm != nil {
			if rm.Required && len(s.Resources) == 0 {
				add(where+": resources", false, "names no resources")
			}
			for _, res := range s.Resources {
				pass := (len(rm.Kinds) == 0 || slices.Contains(rm.Kinds, res.Kind)) && (len(rm.Ops) == 0 || slices.Contains(rm.Ops, res.Op)) &&
					(rm.CreatedBy != "requester" || ownedBy(res.CreatedBy, rc.Agent.ID)) && (res.Kind != "branch" || !slices.Contains(rm.ProtectedBranch, res.ID))
				add(where+": "+res.Kind+" "+res.ID, pass, fmt.Sprintf("op %s, created by %s", res.Op, creator(res.CreatedBy)))
			}
		}
	}
	var backups []BackupCheck
	for _, pc := range m.Preconditions {
		if b := pc.BackupVerified; b != nil {
			maxAge, _ := time.ParseDuration(b.MaxAge)
			bs, s := e.checkBackups(rc, maxAge, now)
			backups = append(backups, bs...)
			add("precondition backup_verified", s != "none", fmt.Sprintf("%d deleted resource(s), weakest evidence %s", len(bs), s))
			strength = weaker(strength, s)
		}
	}
	if m.Rate != nil && m.Rate.PerHour > 0 && e.Rate != nil {
		n, err := e.Rate(ctx, r.ID, rc.Agent.ID, now.Add(-time.Hour))
		add("rate", err == nil && n < m.Rate.PerHour, fmt.Sprintf("%d in the last hour, limit %d", n, m.Rate.PerHour))
	}
	if !segTerms && len(m.Preconditions) == 0 {
		strength = "none"
	}
	return checks, backups, strength, ok
}

// checkBackups checks the backup evidence for every deleted database or file: each needs a
// verified backup. The result is the weakest strength ("none" when any fails or there is
// nothing deleted to cover).
func (e *Engine) checkBackups(rc *approvalapi.RequestContext, maxAge time.Duration, now time.Time) ([]BackupCheck, string) {
	var targets []string
	for _, s := range rc.Segments {
		for _, r := range s.Resources {
			if r.Op == "delete" && (r.Kind == "database" || r.Kind == "file") {
				targets = append(targets, r.ID)
			}
		}
		for _, p := range s.Paths {
			if p.Op == "delete" && p.Area != approvalapi.AreaTmp && p.Area != approvalapi.AreaScratch {
				targets = append(targets, p.Path)
			}
		}
	}
	if len(targets) == 0 {
		return nil, "none"
	}
	var out []BackupCheck
	strength := "strong"
	sources := e.Preferences.Sources()
	for _, t := range targets {
		found := false
		// The backup tools' own records first: the strongest verified one counts.
		var best *BackupCheck
		for _, src := range sources {
			for _, rec := range src.Find(t) {
				c := checkRecord(rec, src.Root(), maxAge, now)
				c.For = t
				if c.OK && (best == nil || strengthRank[c.Strength] > strengthRank[best.Strength]) {
					cc := c
					best = &cc
				}
			}
		}
		if best != nil {
			out = append(out, *best)
			strength = weaker(strength, best.Strength)
			continue
		}
		for _, ev := range rc.Evidence {
			if ev.Kind != "backup" || ev.For != t {
				continue
			}
			c := checkBackup(ev.Ref, t, e.Preferences.BackupRoots, maxAge, now)
			c.For, c.Source = t, "evidence"
			out = append(out, c)
			if c.OK {
				found = true
				strength = weaker(strength, c.Strength)
				break
			}
		}
		if !found {
			out = append(out, BackupCheck{Ref: "", Detail: "no verified backup for " + t, Strength: "none"})
			strength = "none"
		}
	}
	return out, strength
}

// segmentEffects is the producer's effects, the Registry's base effect, and the effect every
// matched rule raises it to.
func segmentEffects(s approvalapi.Segment, t tool) []string {
	effects := slices.Clone(s.Effects)
	addEff := func(e string) {
		if e != "" && !slices.Contains(effects, e) {
			effects = append(effects, e)
		}
	}
	if t.err == nil {
		addEff(t.facts.Effect)
		for _, r := range t.facts.Rules {
			if slices.Contains(flagRulesHit(s, t.facts), r.ID) {
				addEff(r.SetEffect)
			}
		}
	}
	return effects
}

// flagRulesHit is the tool's Registry rules the call matches: by its flags (a combined short
// flag such as -rf contains -r and -f), the rules the producer says it matched, and any
// argument-pattern rule the producer did not report on (Gatecrasher cannot evaluate it without
// the argument values, so it counts as matched: fail closed).
func flagRulesHit(s approvalapi.Segment, f ToolFacts) []string {
	var hit []string
	for _, r := range f.Rules {
		switch {
		case slices.Contains(s.MatchedRules, r.ID):
			hit = append(hit, r.ID)
		case len(r.FlagsAny) > 0 && flagsMatch(s.Flags, r.FlagsAny):
			hit = append(hit, r.ID)
		case r.Argv && s.MatchedRules == nil:
			hit = append(hit, r.ID+" (argument rule not reported)")
		}
	}
	return hit
}

// flagsMatch: a flag of the call equals one of want, or a combined short flag of the call
// (-rf) contains a wanted short flag (-f).
func flagsMatch(have, want []string) bool {
	for _, h := range have {
		for _, w := range want {
			if h == w {
				return true
			}
			if len(w) == 2 && w[0] == '-' && w[1] != '-' && len(h) > 2 && h[0] == '-' && h[1] != '-' && strings.ContainsRune(h[1:], rune(w[1])) {
				return true
			}
		}
	}
	return false
}

func idMatches(id string, patterns []string) bool {
	for _, p := range patterns {
		if strings.HasSuffix(p, "*") && strings.HasPrefix(id, strings.TrimSuffix(p, "*")) || p == id {
			return true
		}
	}
	return false
}

func subset(have, allowed []string) bool {
	for _, h := range have {
		if !slices.Contains(allowed, h) {
			return false
		}
	}
	return true
}

func ownedBy(c *approvalapi.CreatedBy, agent string) bool {
	return c != nil && agent != "" && c.Agent == agent
}

func creator(c *approvalapi.CreatedBy) string {
	if c == nil {
		return "unknown"
	}
	return c.Agent
}

var strengthRank = map[string]int{"none": 0, "weak": 1, "strong": 2}

func weaker(a, b string) string {
	if strengthRank[b] < strengthRank[a] {
		return b
	}
	return a
}

func errText(err error) string {
	if errors.Is(err, ErrUnknownTool) {
		return "the Registry does not know the tool"
	}
	return err.Error()
}
