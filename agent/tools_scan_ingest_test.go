package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestIngestScanHttpxDedupesFactsAndCreatesAssets(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("scan ingest", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)
	root := ts.taskRoot()
	if root == "" {
		t.Fatal("task root unavailable")
	}
	file := filepath.Join(root, "httpx.jsonl")
	line := `{"url":"https://scan.example.test/login","status_code":200,"title":"Login","tech":["nginx"]}` + "\n" +
		`{"url":"https://scan.example.test/admin","status_code":403,"title":"Forbidden"}` + "\n"
	if err := os.WriteFile(file, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	call := func() map[string]any {
		raw, _ := json.Marshal(map[string]any{
			"format": "httpx_jsonl", "file": "httpx.jsonl", "source": "fixture-httpx",
			"scope": "https://scan.example.test/ 全站 httpx", "scanned_at": "2026-12-01T00:00:00Z",
		})
		res, err := ts.ingestScan().Call(context.Background(), raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("ingest_scan failed: %v %s", err, res.Flatten())
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := call()
	if first["parsed"].(float64) != 2 || first["imported_assets"].(float64) != 2 ||
		first["imported_facts"].(float64) != 2 || first["error_count"].(float64) != 0 {
		t.Fatalf("first ingest = %#v", first)
	}
	if first["scanned_at"] != "2026-12-01T00:00:00Z" || first["scanned_at_source"] != "artifact" {
		t.Fatalf("scan time provenance = %#v", first)
	}
	coverage, ok := first["coverage"].(map[string]any)
	if !ok || coverage["parsed"].(float64) != 2 || coverage["truncated"] != false {
		t.Fatalf("scan coverage = %#v", first["coverage"])
	}
	var findingCount int
	if err := d.QueryRow(`SELECT COUNT(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&findingCount); err != nil {
		t.Fatal(err)
	}
	if findingCount != 0 {
		t.Fatalf("scan ingest created %d findings", findingCount)
	}
	second := call()
	if second["imported_facts"].(float64) != 0 || second["deduped"].(float64) != 2 {
		t.Fatalf("second ingest = %#v", second)
	}
	assets, err := d.Assets().QueryByTask(task.ID, "", 20, 0)
	if err != nil || len(assets) == 0 {
		t.Fatalf("assets = %+v err=%v", assets, err)
	}
}

func TestIngestScanRejectsUnsafePathAndUnknownFormat(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("scan reject", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)
	for _, payload := range []map[string]any{
		{"format": "httpx_jsonl", "file": "../outside.jsonl", "scope": "fixture"},
		{"format": "unknown", "file": "x"},
		{"format": "httpx_jsonl", "file": "x"},
	} {
		raw, _ := json.Marshal(payload)
		res, err := ts.ingestScan().Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Fatalf("unsafe ingest accepted: %s", res.Flatten())
		}
	}
}

func TestIngestScanKatanaJSONLCreatesAssetsAndCandidateFacts(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("katana ingest", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)
	root := ts.taskRoot()
	lines := `{"url":"https://app.example.test/api/users","method":"GET","status_code":200,"request":{"endpoint":"https://app.example.test/api/users","method":"GET"},"response":{"status_code":200}}` + "\n" +
		`{"endpoint":"https://app.example.test/login","request":{"url":"https://app.example.test/login","method":"POST"},"response":{"status_code":302}}` + "\n" +
		`not-json` + "\n"
	if err := os.WriteFile(filepath.Join(root, "katana.jsonl"), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	call := func() map[string]any {
		raw, _ := json.Marshal(map[string]any{
			"format": "katana_jsonl", "file": "katana.jsonl",
			"source": "fixture-katana", "scope": "https://app.example.test/ katana -jsonl",
		})
		res, err := ts.ingestScan().Call(context.Background(), raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("ingest_scan failed: %v %s", err, res.Flatten())
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := call()
	if first["parsed"].(float64) != 2 || first["imported_assets"].(float64) != 2 ||
		first["imported_facts"].(float64) != 2 || first["error_count"].(float64) != 1 {
		t.Fatalf("katana ingest = %#v", first)
	}
	var findingCount int
	if err := d.QueryRow(`SELECT COUNT(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&findingCount); err != nil {
		t.Fatal(err)
	}
	if findingCount != 0 {
		t.Fatalf("katana ingest created %d findings", findingCount)
	}
	second := call()
	if second["imported_facts"].(float64) != 0 || second["deduped"].(float64) != 2 {
		t.Fatalf("second katana ingest = %#v", second)
	}
}

func TestReadScanArtifactConfinesPathAndSize(t *testing.T) {
	workspace := t.TempDir()
	root := filepath.Join(workspace, "task")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	const contents = "{}\n"
	if err := os.WriteFile(filepath.Join(root, "scan.jsonl"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := readScanArtifact(root, "artifact:scan.jsonl"); err != nil || string(data) != contents {
		t.Fatalf("read artifact = %q, %v", data, err)
	}
	out := filepath.Join(workspace, "outside.jsonl")
	if err := os.WriteFile(out, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"../outside.jsonl", out, "scan.jsonl:stream"} {
		if _, err := readScanArtifact(root, file); err == nil {
			t.Errorf("accepted non-artifact path %q", file)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "directory"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := readScanArtifact(root, "directory"); err == nil {
		t.Error("accepted a directory as a scan artifact")
	}
	large := filepath.Join(root, "large.jsonl")
	if err := os.WriteFile(large, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(large, scanMaxBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := readScanArtifact(root, "large.jsonl"); err == nil {
		t.Error("accepted an oversized scan artifact")
	}
	t.Run("out-of-root symlink", func(t *testing.T) {
		if err := os.Symlink(out, filepath.Join(root, "link.jsonl")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := readScanArtifact(root, "link.jsonl"); err == nil {
			t.Fatal("read through a symlink outside the task directory")
		}
	})
}
