package db

import "testing"

func TestSchemaMarksHistoricalIntentDimensionUnknown(t *testing.T) {
	d := notifyTestDB(t)
	task, err := d.CreateTask("dimension migration", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, state) VALUES
 ($1,'intent','{}','open'), ($1,'intent','{"dimension":"other"}','open'), ($1,'intent','{"dimension":"authz"}','open')`,
		task.ExplorationID); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("reopen database: %v", err)
	}
	defer reopened.Close()
	rows, err := reopened.Query(`SELECT COALESCE(payload->>'dimension','') FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' ORDER BY id`, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var dimension string
		if err := rows.Scan(&dimension); err != nil {
			t.Fatal(err)
		}
		got = append(got, dimension)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{"unknown", "other", "authz"}
	if len(got) != len(want) {
		t.Fatalf("dimensions = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("dimensions = %v, want %v", got, want)
		}
	}
}
