package eval

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPolicyRejectionCountsSeparatesStructuredFromLegacyRows(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no test database")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("policy rejection metrics", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	if _, err := d.Exec(`INSERT INTO activity(exploration_id, kind, is_error, summary, metadata)
VALUES ($1, 'tool_result', true, 'structured policy denial', '{"error_kind":"policy_denied"}'::jsonb),
       ($1, 'tool_result', true, '出站检查拒绝：allow_not_configured', '{}'::jsonb),
       ($1, 'tool_result', false, '出站检查拒绝：allow_not_configured', '{}'::jsonb)`,
		task.ExplorationID); err != nil {
		t.Fatal(err)
	}

	structured, legacy, err := policyRejectionCounts(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if structured != 1 || legacy != 1 {
		t.Fatalf("policy rejections = structured %d legacy %d, want 1/1", structured, legacy)
	}
}
