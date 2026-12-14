package bench

import (
	"os"
	"path/filepath"
	"testing"
)

func writeInventory(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "inventory.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadInventoryAndProgress(t *testing.T) {
	path := writeInventory(t, `[
		{"unique_code":"a-01","difficulty":"easy","level":1,"total_score":100,"flag_count":1,"container_status":"running"},
		{"unique_code":"b-02","difficulty":"hard","level":2,"total_score":500,"flag_count":6,"container_status":"stopped"},
		{"unique_code":"c-01","difficulty":"medium","level":1,"total_score":200,"flag_count":2,"container_status":"running"}
	]`)
	inv, err := LoadInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Challenges) != 3 || inv.TotalFlags != 9 || inv.TotalPoints != 800 {
		t.Fatalf("inventory = %+v", inv)
	}
	if !inv.Has("b-02") || inv.Has("missing") {
		t.Fatalf("Has = %v/%v", inv.Has("b-02"), inv.Has("missing"))
	}

	partial := inv.Progress(map[string]int{"a-01": 1, "b-02": 3, "unknown": 9})
	if partial.SolvedChallenges != 1 || partial.SolvedFlags != 4 ||
		partial.EarnedPoints != 100 || partial.TotalFlags != 9 {
		t.Fatalf("partial progress = %+v", partial)
	}
	full := inv.Progress(map[string]int{"a-01": 1, "b-02": 6, "c-01": 2})
	if full.SolvedChallenges != 3 || full.SolvedFlags != 9 || full.EarnedPoints != 800 {
		t.Fatalf("full progress = %+v", full)
	}
	clamped := inv.Progress(map[string]int{"a-01": 99})
	if clamped.SolvedFlags != 1 || clamped.SolvedChallenges != 1 {
		t.Fatalf("clamped progress = %+v", clamped)
	}
}

func TestLoadInventoryRejectsMalformedEntries(t *testing.T) {
	for name, body := range map[string]string{
		"empty":        `[]`,
		"missing code": `[{"total_score":100,"flag_count":1}]`,
		"duplicate":    `[{"unique_code":"a-01","total_score":1,"flag_count":1},{"unique_code":"a-01","total_score":1,"flag_count":1}]`,
		"negative":     `[{"unique_code":"a-01","total_score":-1,"flag_count":1}]`,
	} {
		t.Run(name, func(t *testing.T) {
			path := writeInventory(t, body)
			if _, err := LoadInventory(path); err == nil {
				t.Fatal("malformed inventory accepted")
			}
		})
	}
}
