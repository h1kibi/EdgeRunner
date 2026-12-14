package agent

import "testing"

func TestCompareBusinessObservationsIdentityTenantStateAndRace(t *testing.T) {
	bola := []map[string]any{
		{"label": "A", "status": 200, "body_preview": `{"order":1,"owner":"A"}`},
		{"label": "B", "status": 200, "body_preview": `{"order":1,"owner":"B"}`},
	}
	got := compareBusinessObservations(bola, "different")
	if got["different"] != true || got["matched"] != true {
		t.Fatalf("object ownership difference not reported: %+v", got)
	}

	replay := []map[string]any{
		{"label": "first", "status": 201, "body_preview": `{"balance":100}`},
		{"label": "second", "status": 201, "body_preview": `{"balance":100}`},
	}
	got = compareBusinessObservations(replay, "different")
	if got["different"] != false || got["matched"] != false {
		t.Fatalf("state replay comparison = %+v", got)
	}
	if got = compareBusinessObservations(replay, ""); got["different"] != false || got["matched"] != nil {
		t.Fatalf("observation without expectation = %+v", got)
	}

	aria := []map[string]any{
		{"label": "anonymous", "status": 401, "body_preview": "unauthorized"},
		{"label": "user", "status": 401, "body_preview": "unauthorized"},
	}
	if got := compareBusinessObservations(aria, "status:401"); got["matched"] != true {
		t.Fatalf("status expectation rejected: %+v", got)
	}
	if got := compareBusinessObservations(aria, "status:200"); got["matched"] != false {
		t.Fatalf("mismatched status expectation accepted: %+v", got)
	}

	single := []map[string]any{{"label": "only", "status": 200, "body_preview": "ok"}}
	if got := compareBusinessObservations(single, "different"); got["different"] != false || got["matched"] != nil {
		t.Fatalf("single observation compared: %+v", got)
	}
}

func TestCompareBusinessObservationsLeavesFailedRequestUnassessed(t *testing.T) {
	for _, expected := range []string{"different", "status:200"} {
		got := compareBusinessObservations([]map[string]any{
			{"label": "first", "status": 200, "body_preview": "record"},
			{"label": "second", "error": "HTTP 对照请求失败"},
		}, expected)
		if got["different"] != nil || got["matched"] != nil {
			t.Fatalf("failed request was interpreted as a result for %s: %+v", expected, got)
		}
	}
}
