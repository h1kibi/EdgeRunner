package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func scanWriteFile(t *testing.T, ts *ToolSet, name, content string) {
	t.Helper()
	root := ts.taskRoot()
	if root == "" {
		t.Fatal("task root unavailable")
	}
	if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func scanCall(t *testing.T, ts *ToolSet, payload map[string]any) (map[string]any, string) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ts.ingestScan().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("ingest_scan failed: %v %s", err, res.Flatten())
	}
	text := res.Flatten()
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("unmarshal result: %v\n%s", err, text)
	}
	return out, text
}

func scanNumber(t *testing.T, m map[string]any, key string) int {
	t.Helper()
	value, ok := m[key].(float64)
	if !ok {
		t.Fatalf("field %q missing or not a number: %#v", key, m)
	}
	return int(value)
}

func scanSummary(t *testing.T, out map[string]any) map[string]int {
	t.Helper()
	raw, ok := out["scope_summary"].(map[string]any)
	if !ok {
		t.Fatalf("scope_summary missing: %#v", out)
	}
	result := make(map[string]int, len(raw))
	for key := range raw {
		result[key] = scanNumber(t, raw, key)
	}
	return result
}

func scanAssertKeys(t *testing.T, item map[string]any, expected ...string) {
	t.Helper()
	if len(item) != len(expected) {
		t.Fatalf("sample keys = %#v, want %v", item, expected)
	}
	for _, key := range expected {
		if _, ok := item[key]; !ok {
			t.Fatalf("sample missing key %q: %#v", key, item)
		}
	}
}

func scanAddScope(t *testing.T, d *db.DB, taskID int64, kind, value string) {
	t.Helper()
	if _, err := d.Assets().AddAgentScope(taskID, kind, value, "测试范围", "manual"); err != nil {
		t.Fatalf("add scope %s=%s: %v", kind, value, err)
	}
}

func TestIngestScanScopeClassifiesTaskDomainScope(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("scan scope domain", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)
	scanAddScope(t, d, task.ID, "root_domain", "example.test")
	lines := `{"url":"https://app.example.test/login","status_code":200,"title":"Login"}` + "\n" +
		`{"url":"https://evil.test/","status_code":200,"title":"Evil"}` + "\n" +
		`{"url":"https://sub.evil.test/","status_code":200,"title":"SubEvil"}` + "\n" +
		`{"url":"https://api.example.test/","status_code":200,"title":"API"}` + "\n"
	scanWriteFile(t, ts, "httpx.jsonl", lines)
	payload := map[string]any{
		"format": "httpx_jsonl", "file": "httpx.jsonl",
		"source": "scope-domain", "scope": "https://example.test/ fixture",
	}
	out, _ := scanCall(t, ts, payload)
	if scanNumber(t, out, "parsed") != 4 || scanNumber(t, out, "imported_assets") != 2 ||
		scanNumber(t, out, "imported_facts") != 2 || scanNumber(t, out, "error_count") != 0 {
		t.Fatalf("ingest result = %#v", out)
	}
	summary := scanSummary(t, out)
	if summary["in_scope"] != 2 || summary["third_party"] != 2 || summary["out_of_scope"] != 0 ||
		summary["unclassified"] != 0 || summary["imported"] != 2 || summary["skipped"] != 2 {
		t.Fatalf("scope summary = %#v", summary)
	}
	skipped, ok := out["skipped_samples"].([]any)
	if !ok || len(skipped) != 2 {
		t.Fatalf("skipped_samples = %#v", out["skipped_samples"])
	}
	for _, raw := range skipped {
		item := raw.(map[string]any)
		scanAssertKeys(t, item, "target", "scope_status", "reason")
		if item["scope_status"] != scanScopeThirdParty || item["reason"] == "" {
			t.Fatalf("skipped sample = %#v", item)
		}
	}
	if note, _ := out["scope_note"].(string); note == "" {
		t.Fatalf("scope_note missing: %#v", out)
	}
	var evilAssets, factCount int
	if err := d.QueryRow(`SELECT COUNT(*) FROM assets WHERE $1 = ANY(task_ids)
AND (COALESCE(url,'') LIKE '%evil.test%' OR COALESCE(domain,'') LIKE '%evil.test%')`, task.ID).Scan(&evilAssets); err != nil {
		t.Fatal(err)
	}
	if evilAssets != 0 {
		t.Fatalf("third-party assets written: %d", evilAssets)
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload ? 'dedupe_key'`, task.ExplorationID).Scan(&factCount); err != nil {
		t.Fatal(err)
	}
	if factCount != 2 {
		t.Fatalf("fact count = %d, want 2", factCount)
	}
	var evilFacts int
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact'
AND COALESCE(payload->>'target','') LIKE '%evil.test%'`, task.ExplorationID).Scan(&evilFacts); err != nil {
		t.Fatal(err)
	}
	if evilFacts != 0 {
		t.Fatalf("third-party facts written: %d", evilFacts)
	}
	var scopeStatus, scopeBasis string
	if err := d.QueryRow(`SELECT COALESCE(payload->>'scope_status',''), COALESCE(payload->>'scope_basis','')
FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload->>'target' LIKE '%app.example.test%'`,
		task.ExplorationID).Scan(&scopeStatus, &scopeBasis); err != nil {
		t.Fatal(err)
	}
	if scopeStatus != scanScopeInScope || scopeBasis != scanScopeBasisTaskScope {
		t.Fatalf("fact scope fields = %q/%q", scopeStatus, scopeBasis)
	}

	second, _ := scanCall(t, ts, payload)
	if scanNumber(t, second, "imported_facts") != 0 || scanNumber(t, second, "deduped") != 2 {
		t.Fatalf("second ingest = %#v", second)
	}
	secondSummary := scanSummary(t, second)
	if secondSummary["imported"] != 2 || secondSummary["skipped"] != 2 || secondSummary["third_party"] != 2 {
		t.Fatalf("second scope summary = %#v", secondSummary)
	}
}

func TestIngestScanScopeClassifiesIPAndCIDRScope(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("scan scope ip cidr", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)
	scanAddScope(t, d, task.ID, "ip", "10.0.0.5")
	scanAddScope(t, d, task.ID, "cidr", "192.168.10.0/24")
	lines := `{"url":"http://10.0.0.5:8080/","status_code":200,"title":"Hit"}` + "\n" +
		`{"url":"http://10.0.0.6:8080/","status_code":200,"title":"Miss"}` + "\n" +
		`{"url":"http://192.168.10.5:80/","status_code":200,"title":"CIDRHit"}` + "\n" +
		`{"url":"http://192.168.11.5:80/","status_code":200,"title":"CIDRMiss"}` + "\n"
	scanWriteFile(t, ts, "httpx.jsonl", lines)
	out, _ := scanCall(t, ts, map[string]any{
		"format": "httpx_jsonl", "file": "httpx.jsonl",
		"source": "scope-ip", "scope": "ip/cidr fixture",
	})
	if scanNumber(t, out, "imported_assets") != 2 || scanNumber(t, out, "imported_facts") != 2 {
		t.Fatalf("ingest result = %#v", out)
	}
	summary := scanSummary(t, out)
	if summary["in_scope"] != 2 || summary["third_party"] != 2 || summary["skipped"] != 2 || summary["imported"] != 2 {
		t.Fatalf("scope summary = %#v", summary)
	}
	var excludedAssets int
	if err := d.QueryRow(`SELECT COUNT(*) FROM assets WHERE $1 = ANY(task_ids)
AND (COALESCE(url,'') LIKE '%10.0.0.6%' OR COALESCE(url,'') LIKE '%192.168.11.5%')`, task.ID).Scan(&excludedAssets); err != nil {
		t.Fatal(err)
	}
	if excludedAssets != 0 {
		t.Fatalf("out-of-scope IP assets written: %d", excludedAssets)
	}
}

func TestIngestScanScopeProgramProfilePriorityAndExcluded(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("scan scope program", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)
	scanAddScope(t, d, task.ID, "root_domain", "evil.test")
	ts.SetEngagement(TaskEngagement{Program: db.ProgramProfile{
		Scope:    []string{"*.example.test", "10.10.0.0/16"},
		Excluded: []string{"admin.example.test"},
	}})
	lines := `{"url":"https://app.example.test/","status_code":200}` + "\n" +
		`{"url":"https://admin.example.test/","status_code":200}` + "\n" +
		`{"url":"https://evil.test/","status_code":200}` + "\n" +
		`{"url":"http://10.10.1.5/","status_code":200}` + "\n" +
		`{"url":"http://10.11.1.5/","status_code":200}` + "\n"
	scanWriteFile(t, ts, "httpx.jsonl", lines)
	out, _ := scanCall(t, ts, map[string]any{
		"format": "httpx_jsonl", "file": "httpx.jsonl",
		"source": "scope-program", "scope": "program profile fixture",
	})
	summary := scanSummary(t, out)
	if summary["in_scope"] != 2 || summary["third_party"] != 2 || summary["out_of_scope"] != 1 ||
		summary["unclassified"] != 0 || summary["imported"] != 2 || summary["skipped"] != 3 {
		t.Fatalf("scope summary = %#v", summary)
	}
	skipped, _ := out["skipped_samples"].([]any)
	if len(skipped) != 3 {
		t.Fatalf("skipped_samples = %#v", out["skipped_samples"])
	}
	foundExcluded := false
	for _, raw := range skipped {
		item := raw.(map[string]any)
		scanAssertKeys(t, item, "target", "scope_status", "reason")
		if item["scope_status"] == scanScopeOutOfScope {
			foundExcluded = true
			if !strings.Contains(item["reason"].(string), "excluded") {
				t.Fatalf("excluded reason = %#v", item)
			}
		}
	}
	if !foundExcluded {
		t.Fatalf("ProgramProfile excluded did not win: %#v", skipped)
	}
	var excludedAssets int
	if err := d.QueryRow(`SELECT COUNT(*) FROM assets WHERE $1 = ANY(task_ids)
AND (COALESCE(url,'') LIKE '%admin.example.test%' OR COALESCE(url,'') LIKE '%evil.test%' OR COALESCE(url,'') LIKE '%10.11.1.5%')`,
		task.ID).Scan(&excludedAssets); err != nil {
		t.Fatal(err)
	}
	if excludedAssets != 0 {
		t.Fatalf("excluded/third-party assets written: %d", excludedAssets)
	}
	var status, basis string
	if err := d.QueryRow(`SELECT COALESCE(payload->>'scope_status',''), COALESCE(payload->>'scope_basis','')
FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload->>'target' LIKE '%10.10.1.5%'`,
		task.ExplorationID).Scan(&status, &basis); err != nil {
		t.Fatal(err)
	}
	if status != scanScopeInScope || basis != scanScopeBasisProgram {
		t.Fatalf("program fact scope fields = %q/%q", status, basis)
	}
}

func TestIngestScanScopeUnclassifiedWithoutHostScope(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("scan scope unclassified", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)
	scanAddScope(t, d, task.ID, "keyword", "sample")
	lines := `{"url":"https://app.example.test/","status_code":200}` + "\n" +
		`{"url":"https://evil.test/","status_code":200}` + "\n"
	scanWriteFile(t, ts, "httpx.jsonl", lines)
	out, _ := scanCall(t, ts, map[string]any{
		"format": "httpx_jsonl", "file": "httpx.jsonl",
		"source": "scope-none", "scope": "no host scope fixture",
	})
	summary := scanSummary(t, out)
	if summary["unclassified"] != 2 || summary["imported"] != 2 || summary["skipped"] != 0 {
		t.Fatalf("scope summary = %#v", summary)
	}
	if scanNumber(t, out, "imported_assets") != 2 || scanNumber(t, out, "imported_facts") != 2 {
		t.Fatalf("unclassified ingest = %#v", out)
	}
	sample, _ := out["sample"].([]any)
	if len(sample) != 2 {
		t.Fatalf("sample = %#v", out["sample"])
	}
	if item := sample[0].(map[string]any); item["scope_status"] != scanScopeUnclassified || item["scope_basis"] != scanScopeBasisUnclassified {
		t.Fatalf("unclassified sample = %#v", item)
	}
	var status string
	if err := d.QueryRow(`SELECT COALESCE(payload->>'scope_status','') FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' LIMIT 1`, task.ExplorationID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != scanScopeUnclassified {
		t.Fatalf("fact scope_status = %q", status)
	}
}

func TestIngestScanScopeDryRunSummarizesWithoutWrites(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("scan scope dry run", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)
	scanAddScope(t, d, task.ID, "root_domain", "example.test")
	lines := `{"url":"https://app.example.test/","status_code":200}` + "\n" +
		`{"url":"https://evil.test/","status_code":200}` + "\n"
	scanWriteFile(t, ts, "httpx.jsonl", lines)
	out, _ := scanCall(t, ts, map[string]any{
		"format": "httpx_jsonl", "file": "httpx.jsonl",
		"source": "scope-dry", "scope": "dry run fixture", "dry_run": true,
	})
	if out["dry_run"] != true {
		t.Fatalf("dry_run flag missing: %#v", out)
	}
	if scanNumber(t, out, "imported_assets") != 0 || scanNumber(t, out, "imported_facts") != 0 {
		t.Fatalf("dry run wrote counts: %#v", out)
	}
	summary := scanSummary(t, out)
	if summary["in_scope"] != 1 || summary["third_party"] != 1 || summary["imported"] != 1 || summary["skipped"] != 1 {
		t.Fatalf("dry run scope summary = %#v", summary)
	}
	skipped, _ := out["skipped_samples"].([]any)
	if len(skipped) != 1 {
		t.Fatalf("dry run skipped_samples = %#v", out["skipped_samples"])
	}
	scanAssertKeys(t, skipped[0].(map[string]any), "target", "scope_status", "reason")
	coverage, _ := out["coverage"].(map[string]any)
	scopeCov, ok := coverage["scope"].(map[string]any)
	if !ok || scanNumber(t, scopeCov, "in_scope") != 1 || scanNumber(t, scopeCov, "third_party") != 1 {
		t.Fatalf("coverage scope = %#v", coverage["scope"])
	}
	var assetCount, factCount, scopeCount int
	if err := d.QueryRow(`SELECT COUNT(*) FROM assets WHERE $1 = ANY(task_ids)`, task.ID).Scan(&assetCount); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload ? 'dedupe_key'`, task.ExplorationID).Scan(&factCount); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM task_scope WHERE task_id=$1`, task.ID).Scan(&scopeCount); err != nil {
		t.Fatal(err)
	}
	if assetCount != 0 || factCount != 0 || scopeCount != 1 {
		t.Fatalf("dry run changed state: assets=%d facts=%d scopes=%d", assetCount, factCount, scopeCount)
	}
}

func TestIngestScanScopeKeepsDedupeIndexesAligned(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("scan scope dedupe", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)
	scanAddScope(t, d, task.ID, "root_domain", "example.test")
	lines := `{"url":"https://evil.test/","status_code":200}` + "\n" +
		`{"url":"https://app.example.test/login","status_code":200}` + "\n" +
		`{"url":"https://sub.evil.test/","status_code":200}` + "\n" +
		`{"url":"https://api.example.test/","status_code":200}` + "\n"
	scanWriteFile(t, ts, "httpx.jsonl", lines)
	payload := map[string]any{
		"format": "httpx_jsonl", "file": "httpx.jsonl",
		"source": "scope-dedupe", "scope": "dedupe fixture",
	}
	first, _ := scanCall(t, ts, payload)
	if scanNumber(t, first, "imported_assets") != 2 || scanNumber(t, first, "imported_facts") != 2 ||
		scanNumber(t, first, "deduped") != 0 {
		t.Fatalf("first ingest = %#v", first)
	}
	rows, err := d.Query(`SELECT COALESCE(payload->>'target',''), COALESCE(payload->>'scan_asset_id','')
FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload ? 'dedupe_key' ORDER BY id`, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	checked := 0
	for rows.Next() {
		var target, assetID string
		if err := rows.Scan(&target, &assetID); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(target, "evil.test") {
			t.Fatalf("third-party fact written: %s", target)
		}
		var rawURL, domain string
		if err := d.QueryRow(`SELECT COALESCE(url,''), COALESCE(domain,'') FROM assets WHERE id=$1::bigint`, assetID).
			Scan(&rawURL, &domain); err != nil {
			t.Fatalf("asset id %s for target %s: %v", assetID, target, err)
		}
		host := strings.TrimPrefix(strings.Split(target, "://")[1], "/")
		if idx := strings.IndexByte(host, '/'); idx >= 0 {
			host = host[:idx]
		}
		if !strings.Contains(rawURL, host) && domain != host {
			t.Fatalf("fact target %s aligned with asset %s/%s", target, rawURL, domain)
		}
		checked++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if checked != 2 {
		t.Fatalf("checked facts = %d, want 2", checked)
	}
	second, _ := scanCall(t, ts, payload)
	if scanNumber(t, second, "imported_facts") != 0 || scanNumber(t, second, "deduped") != 2 {
		t.Fatalf("second ingest = %#v", second)
	}
	secondSummary := scanSummary(t, second)
	if secondSummary["imported"] != 2 || secondSummary["skipped"] != 2 || secondSummary["third_party"] != 2 {
		t.Fatalf("second summary = %#v", secondSummary)
	}
}

func TestIngestScanScopeTruncatesErrorsAndSamplesNoSecrets(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("scan scope errors", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)
	scanAddScope(t, d, task.ID, "root_domain", "example.test")
	var b strings.Builder
	b.WriteString(`{"url":"https://evil.test/login?token=SECRET-QUERY-TOKEN","status_code":200,"title":"SECRET-TITLE-TOKEN","tech":["SECRET-TECH-TOKEN"]}` + "\n")
	b.WriteString(`{"url":"https://app.example.test/","status_code":200,"title":"Public","tech":["nginx"]}` + "\n")
	for range 30 {
		b.WriteString("not-json\n")
	}
	scanWriteFile(t, ts, "httpx.jsonl", b.String())
	out, text := scanCall(t, ts, map[string]any{
		"format": "httpx_jsonl", "file": "httpx.jsonl",
		"source": "scope-errors", "scope": "errors fixture",
	})
	if scanNumber(t, out, "error_count") != scanMaxErrors {
		t.Fatalf("error_count = %d, want %d", scanNumber(t, out, "error_count"), scanMaxErrors)
	}
	errs, _ := out["errors"].([]any)
	if len(errs) != scanMaxErrors {
		t.Fatalf("errors length = %d, want %d", len(errs), scanMaxErrors)
	}
	if strings.Contains(text, "SECRET-") {
		t.Fatalf("scan secret leaked into result: %s", text)
	}
	skipped, _ := out["skipped_samples"].([]any)
	if len(skipped) != 1 {
		t.Fatalf("skipped_samples = %#v", out["skipped_samples"])
	}
	item := skipped[0].(map[string]any)
	scanAssertKeys(t, item, "target", "scope_status", "reason")
	if item["target"] != "https://evil.test/login" {
		t.Fatalf("skipped target = %#v", item["target"])
	}
	if scanNumber(t, out, "imported_assets") != 1 || scanNumber(t, out, "imported_facts") != 1 {
		t.Fatalf("ingest result = %#v", out)
	}
}
