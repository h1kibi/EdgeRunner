package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCyberMapSearchIsLocalOnlyForTargetScope(t *testing.T) {
	g := New()
	rules := []db.AssetInterceptRule{{Kind: "fuzzy_domain", Pattern: ".gov.cn", Enabled: true}}
	g.SetAssetIntercept(func() (block, allow []db.AssetInterceptRule, err error) {
		return rules, nil, nil
	})
	input := json.RawMessage(`{"provider":"fofa","query":"domain=\"www.example.gov.cn\""}`)
	if !IsLocalOnlyTool("cybermap_search") || canReachTarget("cybermap_search", input) {
		t.Fatal("cybermap_search must be classified as local-only")
	}
	if blocked, reason, _ := g.Hooks().PreToolUse(context.Background(), "cybermap_search", input); blocked {
		t.Fatalf("target scope gate blocked cybermap_search: %s", reason)
	}
	g.SetEngagementPolicy(true, "只读任务")
	if blocked, reason, _ := g.Hooks().PreToolUse(context.Background(), "cybermap_search", input); blocked {
		t.Fatalf("read-only engagement gate blocked cybermap_search: %s", reason)
	}
}
