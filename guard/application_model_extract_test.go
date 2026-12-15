package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestApplicationModelFromTrafficIsLocalOnlyForTargetScope(t *testing.T) {
	g := New()
	rules := []db.AssetInterceptRule{{Kind: "fuzzy_domain", Pattern: ".gov.cn", Enabled: true}}
	g.SetAssetIntercept(func() (block, allow []db.AssetInterceptRule, err error) {
		return rules, nil, nil
	})
	input := json.RawMessage(`{"host":"www.example.gov.cn","save":true}`)
	if !IsLocalOnlyTool("application_model_from_traffic") || canReachTarget("application_model_from_traffic", input) {
		t.Fatal("application_model_from_traffic must be classified as local-only")
	}
	if blocked, reason, _ := g.Hooks().PreToolUse(context.Background(), "application_model_from_traffic", input); blocked {
		t.Fatalf("target scope gate blocked application_model_from_traffic: %s", reason)
	}
}
