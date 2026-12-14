package guard

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestBusinessProbeConcurrentWithoutTestObjectsIsWrite(t *testing.T) {
	cases := []map[string]any{
		{"label": "A", "url": "https://app.example/a", "method": "GET"},
		{"label": "B", "url": "https://app.example/b", "method": "GET"},
	}
	action := func(payload map[string]any) string {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return programActionForTool("business_probe", raw, false)
	}

	if got := action(map[string]any{"concurrent": true, "cases": cases}); got != db.ProgramActionWrite {
		t.Fatalf("concurrent probe without test_objects = %q, want write", got)
	}
	if got := action(map[string]any{"concurrent": true, "test_objects": []string{" "}, "cases": cases}); got != db.ProgramActionWrite {
		t.Fatalf("concurrent probe with blank test_objects = %q, want write", got)
	}
	if got := action(map[string]any{"concurrent": true, "test_objects": []string{"order-1"}, "cases": cases}); got != db.ProgramActionRead {
		t.Fatalf("declared concurrent probe = %q, want read", got)
	}
	if got := action(map[string]any{"concurrent": false, "cases": cases}); got != db.ProgramActionRead {
		t.Fatalf("sequential probe = %q, want read", got)
	}
	writeCases := []map[string]any{{"label": "A", "url": "https://app.example/a", "method": "POST"}}
	if got := action(map[string]any{"concurrent": true, "test_objects": []string{"order-1"}, "cases": writeCases}); got != db.ProgramActionWrite {
		t.Fatalf("declared concurrent POST probe = %q, want write", got)
	}
}
