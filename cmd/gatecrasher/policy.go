package main

import (
	"path/filepath"

	"github.com/hollis-labs/gatecrasher/internal/approvals"
	"github.com/hollis-labs/gatecrasher/internal/policy"
	"github.com/hollis-labs/gatecrasher/internal/settings"
)

// policyFiles is the shadow policy engine (docs/policy.md) over the configured files, reading
// tool facts from the Registry when it is configured (without it, rules that need tool facts
// never match: fail closed).
func policyFiles(cfg settings.Policy, dataDir string, inbox *approvals.Service) *policy.Files {
	abs := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(dataDir, p)
	}
	var facts policy.Facts = policy.StaticFacts{}
	if cfg.RegistryURL != "" {
		facts = &policy.RegistryFacts{BaseURL: cfg.RegistryURL, TokenFile: abs(cfg.RegistryTokenFile)}
	}
	return &policy.Files{RulesPath: abs(cfg.RulesFile), PreferencesPath: abs(cfg.PreferencesFile), Facts: facts, Rate: inbox.RateCounter()}
}
