package traffic

import (
	"strings"
	"testing"
)

func recordTaskExchange(t *testing.T, tr *Traffic, taskID int64, host, method, path string) string {
	t.Helper()
	tr.record(newFlow(host, method, path, nil, []byte("ok")))
	var id string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges ORDER BY rowid DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatalf("读取 exchange id: %v", err)
	}
	if taskID != 0 {
		if _, err := tr.DB().Exec(`UPDATE exchanges SET task_id=? WHERE id=?`, taskID, id); err != nil {
			t.Fatalf("设置 task_id: %v", err)
		}
	}
	return id
}

func TestTaskExchangesFiltersStrictlyByTaskAndHost(t *testing.T) {
	tr, _ := openTraffic(t)
	recordTaskExchange(t, tr, 11, "app.test", "GET", "/api/orders/1")
	recordTaskExchange(t, tr, 11, "app.test:8443", "GET", "/api/orders/1")
	recordTaskExchange(t, tr, 11, "other.test", "POST", "/x")
	recordTaskExchange(t, tr, 22, "app.test", "GET", "/api/orders/2")
	recordTaskExchange(t, tr, 0, "app.test", "GET", "/anon")

	rows, err := tr.TaskExchanges(11, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("task 11 rows=%d want 3: %+v", len(rows), rows)
	}
	for _, row := range rows {
		if row.TaskID != 11 {
			t.Fatalf("row from another task leaked: %+v", row)
		}
	}

	rows, err = tr.TaskExchanges(11, "app.test", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("host app.test rows=%d want 2", len(rows))
	}
	for _, row := range rows {
		if row.Host != "app.test" {
			t.Fatalf("host filter leaked %q", row.Host)
		}
	}

	rows, err = tr.TaskExchanges(11, "app.test:8443", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !strings.Contains(rows[0].URL, ":8443") {
		t.Fatalf("port filter rows=%+v", rows)
	}

	// A default port matches captures that omitted it from the URL, but not a
	// capture recorded on a different explicit port.
	rows, err = tr.TaskExchanges(11, "app.test:443", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || strings.Contains(rows[0].URL, ":8443") {
		t.Fatalf("default-port filter rows=%+v", rows)
	}

	rows, err = tr.TaskExchanges(11, "http://app.test/api/orders", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("URL filter rows=%d want 2", len(rows))
	}

	rows, err = tr.TaskExchanges(22, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].URL != "http://app.test/api/orders/2" {
		t.Fatalf("task 22 rows=%+v", rows)
	}

	rows, err = tr.TaskExchanges(999, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if rows == nil || len(rows) != 0 {
		t.Fatalf("no-match must return an empty slice, got %#v", rows)
	}
}

func TestTaskExchangesLimitOrderAndErrors(t *testing.T) {
	tr, _ := openTraffic(t)
	id1 := recordTaskExchange(t, tr, 7, "app.test", "GET", "/one")
	id2 := recordTaskExchange(t, tr, 7, "app.test", "GET", "/two")
	id3 := recordTaskExchange(t, tr, 7, "app.test", "GET", "/three")
	for id, ts := range map[string]int64{id1: 100, id2: 200, id3: 300} {
		if _, err := tr.DB().Exec(`UPDATE exchanges SET ts=? WHERE id=?`, ts, id); err != nil {
			t.Fatal(err)
		}
	}

	rows, err := tr.TaskExchanges(7, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].TS != 300 || rows[1].TS != 200 {
		t.Fatalf("limit/order rows=%+v", rows)
	}
	rows, err = tr.TaskExchanges(7, "", 1000)
	if err != nil || len(rows) != 3 {
		t.Fatalf("over-limit rows=%d err=%v", len(rows), err)
	}

	if _, err := tr.TaskExchanges(0, "", 10); err == nil {
		t.Fatal("task_id<=0 must be rejected")
	}
	if _, err := tr.TaskExchanges(7, "app.test:99999", 10); err == nil {
		t.Fatal("invalid host port must be rejected")
	}
}
