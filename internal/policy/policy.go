// Package policy is Gatecrasher's policy engine (docs/policy.md): it evaluates each approval
// request against owner-approved rules and the owner's preferences, using the request context,
// Registry tool facts and evidence Gatecrasher checks itself, and says at which level the
// request would resolve: self (Gatecrasher decides as policy:<rule>), approver agents, or the
// owner. Version 1 runs in shadow mode only: it records what it would decide and never decides.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Resolution levels.
const (
	ResolveSelf  = "self"
	ResolveOwner = "owner"
	// ResolveAgentsPrefix starts an approver-class resolution: "agents:approve.<class>".
	ResolveAgentsPrefix = "agents:"
)

// Modes. Only shadow is honored in version 1; live is reserved for rules the owner graduates.
const (
	ModeShadow = "shadow"
	ModeLive   = "live"
)

// Policy is the rules file (policy.yaml).
type Policy struct {
	Version int    `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
	digest  string
}

// Digest is the SHA-256 of the file as read, recorded with every evaluation.
func (p *Policy) Digest() string { return p.digest }

// Rule is one owner-approved way a request may resolve below the owner.
type Rule struct {
	ID           string         `yaml:"id"`
	Version      int            `yaml:"version"`
	Description  string         `yaml:"description"`
	Resolve      string         `yaml:"resolve"`
	Mode         string         `yaml:"mode"`
	MaxTier      string         `yaml:"max_tier"`
	Match        Match          `yaml:"match"`
	Constraints  map[string]any `yaml:"constraints"`
	ExpiresAfter string         `yaml:"expires_after"`
	// RequiresAllow: the rule applies only when the owner's preferences allow it by id. Every
	// self rule requires it.
	RequiresAllow bool `yaml:"requires_allow"`
	digest        string
}

// Digest is the SHA-256 of the rule's content without its mode, so switching a rule between
// shadow and live does not change it, and any other change does: a graduation is for exactly
// this content.
func (r *Rule) Digest() string { return r.digest }

func ruleDigest(r Rule) string {
	r.Mode, r.digest = "", ""
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Match is what a request must satisfy for a rule to apply. Every term given must hold; the
// segment terms must hold for every segment.
type Match struct {
	Kinds     []string `yaml:"kinds"`
	Sources   []string `yaml:"sources"`
	Tiers     []string `yaml:"tiers"`
	Agents    []string `yaml:"agents"`
	Harnesses []string `yaml:"harnesses"`
	Roles     []string `yaml:"roles"`
	// Segment terms.
	ToolIDs       []string       `yaml:"tool_ids"` // exact, or a prefix ending in "*"
	EffectsSubset []string       `yaml:"effects_subset"`
	EffectsNone   []string       `yaml:"effects_none"`
	FlagRulesNone bool           `yaml:"flag_rules_none"`
	FlagsNone     []string       `yaml:"flags_none"`
	Paths         *PathMatch     `yaml:"paths"`
	Resources     *ResourceMatch `yaml:"resources"`
	// Reviewed: the Registry classification of every tool must be reviewed (not only proposed).
	Reviewed      bool           `yaml:"reviewed"`
	Preconditions []Precondition `yaml:"preconditions"`
	Rate          *Rate          `yaml:"rate"`
}

// PathMatch says that every path of every segment must satisfy it (and there must be at least one when
// Required).
type PathMatch struct {
	Areas     []string `yaml:"areas"`
	Ops       []string `yaml:"ops"`
	CreatedBy string   `yaml:"created_by"` // "requester": created by the requesting agent
	Required  bool     `yaml:"required"`
}

// ResourceMatch says that every resource of every segment must satisfy it.
type ResourceMatch struct {
	Kinds            []string `yaml:"kinds"`
	Ops              []string `yaml:"ops"`
	CreatedBy        string   `yaml:"created_by"`
	ProtectedBranch  []string `yaml:"protected_branches"` // never match these branch ids
	Required         bool     `yaml:"required"`
	AllowNoResources bool     `yaml:"allow_none"`
}

// Precondition is checked by Gatecrasher itself, never taken from a claim.
type Precondition struct {
	BackupVerified *BackupVerified `yaml:"backup_verified"`
}

// BackupVerified requires that each deleted database or file has a backup under an allowed root, newer than
// MaxAge.
type BackupVerified struct {
	MaxAge string `yaml:"max_age"`
}

// Rate bounds how often a rule resolves for one agent.
type Rate struct {
	PerHour int `yaml:"per_hour"`
}

var ruleID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Load reads and checks the rules file.
func Load(path string) (*Policy, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // an operator-configured file
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return Parse(raw)
}

// Parse reads and checks rules.
func Parse(raw []byte) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if p.Version != 1 {
		return nil, errors.New("policy: version must be 1")
	}
	seen := map[string]bool{}
	for i := range p.Rules {
		r := &p.Rules[i]
		switch {
		case !ruleID.MatchString(r.ID):
			return nil, fmt.Errorf("policy: rule %q: id must be [a-z0-9-]", r.ID)
		case seen[r.ID]:
			return nil, fmt.Errorf("policy: rule %q is repeated", r.ID)
		case r.Resolve != ResolveSelf && r.Resolve != ResolveOwner && !strings.HasPrefix(r.Resolve, ResolveAgentsPrefix+"approve."):
			return nil, fmt.Errorf("policy: rule %q: resolve must be self, owner or agents:approve.<class>", r.ID)
		case r.Mode != ModeShadow && r.Mode != ModeLive:
			return nil, fmt.Errorf("policy: rule %q: mode must be shadow or live", r.ID)
		case r.MaxTier != "ground" && r.MaxTier != "elevated" && r.MaxTier != "critical":
			return nil, fmt.Errorf("policy: rule %q: max_tier must be ground, elevated or critical", r.ID)
		}
		if r.Version == 0 {
			r.Version = 1
		}
		if r.Resolve == ResolveSelf {
			r.RequiresAllow = true
		}
		if r.ExpiresAfter != "" {
			if _, err := time.ParseDuration(r.ExpiresAfter); err != nil {
				return nil, fmt.Errorf("policy: rule %q: expires_after: %w", r.ID, err)
			}
		}
		for _, pc := range r.Match.Preconditions {
			if b := pc.BackupVerified; b != nil {
				if _, err := time.ParseDuration(b.MaxAge); err != nil {
					return nil, fmt.Errorf("policy: rule %q: backup_verified.max_age: %w", r.ID, err)
				}
			}
		}
		seen[r.ID] = true
		r.digest = ruleDigest(*r)
	}
	sum := sha256.Sum256(raw)
	p.digest = "sha256:" + hex.EncodeToString(sum[:])
	return &p, nil
}

// Sources are the configured backup sources.
func (p *Preferences) Sources() []BackupSource {
	var out []BackupSource
	expand := func(s string) string {
		if strings.HasPrefix(s, "~/") {
			if h, err := os.UserHomeDir(); err == nil {
				return h + s[1:]
			}
		}
		return s
	}
	if n := p.BackupSources.Nightly; n != nil && n.Dir != "" {
		out = append(out, NightlySource{Dir: expand(n.Dir), SourcesFile: expand(n.SourcesFile)})
	}
	if f := p.BackupSources.Fleet; f != nil && f.Dir != "" {
		out = append(out, FleetSource{Dir: expand(f.Dir)})
	}
	return out
}

// Rule is the rule with this id.
func (p *Policy) Rule(id string) (Rule, bool) {
	for _, r := range p.Rules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// Preferences is the owner's preferences file (preferences.yaml). Never sends a match to the
// owner whatever the rules say; Allow names the rules (self rules need it) the owner opts in to.
type Preferences struct {
	Never []Preference `yaml:"never"`
	Allow []Preference `yaml:"allow"`
	// BackupRoots are where backup evidence may live.
	BackupRoots []string `yaml:"backup_roots"`
	// Live is the global switch for live policy decisions (default off): with it off no rule
	// decides, whatever was graduated. Kill lists rules that may never decide live.
	Live bool     `yaml:"live"`
	Kill []string `yaml:"kill"`
	// BackupSources are the backup tools' own records Gatecrasher reads to find a resource's
	// backups by itself.
	BackupSources struct {
		Nightly *struct {
			Dir         string `yaml:"dir"`
			SourcesFile string `yaml:"sources_file"`
		} `yaml:"nightly"`
		Fleet *struct {
			Dir string `yaml:"dir"`
		} `yaml:"fleet"`
	} `yaml:"backup_sources"`
	digest string
}

// Digest is the SHA-256 of the file as read.
func (p *Preferences) Digest() string { return p.digest }

// Preference is one owner preference.
type Preference struct {
	Description string   `yaml:"description"`
	Rule        string   `yaml:"rule"`
	Kinds       []string `yaml:"kinds"`
	ToolIDs     []string `yaml:"tool_ids"`
	Branches    []string `yaml:"branches"`
	Effects     []string `yaml:"effects"`
}

// LoadPreferences reads the preferences file. A missing file is no preferences: nothing is
// allowed, so no self rule applies.
func LoadPreferences(path string) (*Preferences, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // an operator-configured file
	if errors.Is(err, os.ErrNotExist) {
		return &Preferences{digest: "none"}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("preferences: %w", err)
	}
	return ParsePreferences(raw)
}

// ParsePreferences reads preferences.
func ParsePreferences(raw []byte) (*Preferences, error) {
	var p Preferences
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	// An empty file is no preferences.
	if err := dec.Decode(&p); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("preferences: %w", err)
	}
	sum := sha256.Sum256(raw)
	p.digest = "sha256:" + hex.EncodeToString(sum[:])
	return &p, nil
}
