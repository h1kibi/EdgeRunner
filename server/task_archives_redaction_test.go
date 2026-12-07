package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveRedactionCoversTablesAndLLMStream(t *testing.T) {
	const canary = "canary-token-7f4c"
	m := &Manager{descriptionSecrets: map[int64][]string{1: {canary}}}
	tables := map[string]json.RawMessage{
		"activity":         []byte(`[{"id":9007199254740993,"detail":"token ` + canary + ` end"}]`),
		"task_credentials": []byte(`[{"secret_cipher":"` + canary + `"}]`), // ciphertext table is skipped
	}
	if err := m.redactArchiveTables(tables); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(tables["activity"]), canary) {
		t.Fatal("activity table kept the canary")
	}
	var rows []map[string]any
	decoder := json.NewDecoder(strings.NewReader(string(tables["activity"])))
	decoder.UseNumber()
	if err := decoder.Decode(&rows); err != nil {
		t.Fatalf("activity table is no longer valid JSON: %v", err)
	}
	if got := rows[0]["id"]; got != json.Number("9007199254740993") {
		t.Fatalf("bigint id lost precision: %#v", got)
	}
	if !strings.Contains(string(tables["task_credentials"]), canary) {
		t.Fatal("credential ciphertext table was unexpectedly rewritten")
	}

	path := filepath.Join(t.TempDir(), "llm-records.jsonl")
	content := `{"body":"` + canary + `"}` + "\n" + `{"body":"safe"}` + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.redactArchiveLLMRecords(path); err != nil {
		t.Fatal(err)
	}
	redacted, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(redacted), canary) {
		t.Fatal("streamed LLM records kept the canary")
	}
	for _, line := range strings.Split(strings.TrimSpace(string(redacted)), "\n") {
		if !json.Valid([]byte(line)) {
			t.Fatalf("redaction broke JSONL line: %q", line)
		}
	}
}

func TestArchiveRedactionDecodesEscapedJSONLValues(t *testing.T) {
	const canary = "canary-line\tbreak"
	m := &Manager{descriptionSecrets: map[int64][]string{1: {canary, "body"}}}
	path := filepath.Join(t.TempDir(), "llm-records.jsonl")
	const input = `{"id":9007199254740993,"body":"canary-line\tbreak","nested":{"big":9223372036854775807}}` + "\n" + `{"body":"safe"}`
	if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.redactArchiveLLMRecords(path); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"body":"[REDACTED]","id":9007199254740993,"nested":{"big":9223372036854775807}}` + "\n" + `{"body":"safe"}`
	if string(got) != want {
		t.Fatalf("redacted rows = %q, want %q", got, want)
	}
}

func TestArchiveRedactionRejectsMalformedJSONLWithoutReplacingFile(t *testing.T) {
	m := &Manager{}
	path := filepath.Join(t.TempDir(), "llm-records.jsonl")
	for _, original := range []string{
		"{\"body\":\"safe\"}\n{\"body\":\n",
		"{} {}\n",
		"null\n",
	} {
		if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := m.redactArchiveLLMRecords(path); err == nil {
			t.Fatalf("malformed record was accepted: %q", original)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != original {
			t.Fatalf("original file changed after failure: %q, %v", got, err)
		}
	}
	if err := m.redactArchiveLLMRecords(filepath.Join(t.TempDir(), "missing.jsonl")); err == nil {
		t.Fatal("missing staged file was accepted")
	}
}

func TestArchiveManifestRedactionOnlyInspectsData(t *testing.T) {
	m := &Manager{descriptionSecrets: map[int64][]string{1: {"format_version"}}}
	const allowed = `{"format_version":3,"task_id":7,"tables":{"activity":[]}}`
	if got, err := m.redactArchiveMember("manifest.json", []byte(allowed)); err != nil || string(got) != allowed {
		t.Fatalf("fixed envelope field name changed the result: %q, %v", got, err)
	}
	for _, data := range []string{
		`{"format_version":3,"hosts":["format\u005fversion"]}`,
		`{"format_version":3,"aggregate_stats":{"skills":{"format\u005fversion":1}}}`,
	} {
		if _, err := m.redactArchiveMember("manifest.json", []byte(data)); err == nil || strings.Contains(err.Error(), "format_version") {
			t.Fatalf("expected a sanitized rejection for sensitive manifest data, got %v", err)
		}
	}
}
