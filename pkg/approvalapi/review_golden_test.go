package approvalapi

import "testing"

// The review digest golden vector: producers (the Registry) compute the same value.
func TestReviewDigestGolden(t *testing.T) {
	p := Principal{Sub: "service:registry/tool-classifier", Kind: KindApp}
	items := []Item{
		{ID: "tool:mcp/a/read", Digest: "sha256:aa", Title: "read", Fields: map[string]any{"effect": "read", "read_only": true, "scopes": []any{"x", "y"}, "n": float64(2)}},
		{ID: "tool:mcp/a/drop", Digest: "sha256:cc", Title: "drop"},
	}
	got, err := RequestDigestItems(p, Requested{}, TierCritical, items)
	if err != nil {
		t.Fatal(err)
	}
	if golden := "sha256:5054eaeb2bb57a5e9c3d800fffd345e6dbb43ecc21609f13482e21863817a8e4"; got != golden {
		t.Fatalf("digest %s, want %s", got, golden)
	}
}
