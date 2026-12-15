package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestIdentityToolsAreLocalOnlyForTargetScope(t *testing.T) {
	g := New()
	rules := []db.AssetInterceptRule{{Kind: "fuzzy_domain", Pattern: ".gov.cn", Enabled: true}}
	g.SetAssetIntercept(func() (block, allow []db.AssetInterceptRule, err error) {
		return rules, nil, nil
	})
	for _, tool := range []string{"identity_ingest", "identity_query"} {
		input := json.RawMessage(`{"file":"bh.zip","domain":"www.example.gov.cn"}`)
		if !IsLocalOnlyTool(tool) || canReachTarget(tool, input) {
			t.Fatalf("%s must be classified as local-only", tool)
		}
		if blocked, reason, _ := g.Hooks().PreToolUse(context.Background(), tool, input); blocked {
			t.Fatalf("target scope gate blocked %s: %s", tool, reason)
		}
	}
}
