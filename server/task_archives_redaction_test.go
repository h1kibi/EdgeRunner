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
	m.redactArchiveTables(tables)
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

	dir := t.TempDir()
	textFile := filepath.Join(dir, "workspace.txt")
	if err := os.WriteFile(textFile, []byte("env token="+canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	binaryFile := filepath.Join(dir, "artifact.bin")
	if err := os.WriteFile(binaryFile, []byte("HEAD\x00"+canary+"\x00TAIL"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.redactArchiveFiles(dir); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{textFile, binaryFile} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(got), canary) {
			t.Fatalf("%s kept the canary", filepath.Base(path))
		}
	}
}
