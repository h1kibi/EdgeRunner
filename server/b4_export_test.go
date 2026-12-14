package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestFindingsEvidenceZipRequiresRedactionCallback(t *testing.T) {
	var out bytes.Buffer
	err := writeFindingsEvidenceZip(&out, []*db.DBFinding{{ID: 1}}, t.TempDir(), time.Unix(1, 0), nil)
	if err == nil {
		t.Fatal("export without a redaction callback was accepted")
	}
}

func TestFindingsEvidenceZipCleansRedactedEntryNames(t *testing.T) {
	finding := &db.DBFinding{ID: 9, Name: "sekret report", Severity: "low"}
	var out bytes.Buffer
	if err := writeFindingsEvidenceZip(&out, []*db.DBFinding{finding}, t.TempDir(), time.Unix(1, 0), func(value string) string {
		return strings.ReplaceAll(value, "sekret", "credential:1")
	}); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var markdownEntries int
	for _, entry := range archive.File {
		if strings.ContainsAny(entry.Name, `<>:"/\|?*`) {
			t.Fatalf("entry name is not a legal Windows filename: %q", entry.Name)
		}
		if path.Base(entry.Name) != entry.Name {
			t.Fatalf("entry name escaped its directory: %q", entry.Name)
		}
		if strings.HasSuffix(entry.Name, ".md") {
			markdownEntries++
		}
	}
	if markdownEntries != 1 {
		t.Fatalf("markdown entries = %d, want 1", markdownEntries)
	}
}

func TestFindingsEvidenceZipDeduplicatesOnFinalName(t *testing.T) {
	findings := []*db.DBFinding{
		{ID: 1, Name: "first", Severity: "low"},
		{ID: 2, Name: "second", Severity: "low"},
	}
	var out bytes.Buffer
	if err := writeFindingsEvidenceZip(&out, findings, t.TempDir(), time.Unix(1, 0), func(string) string {
		return "same"
	}); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, entry := range archive.File {
		if seen[entry.Name] {
			t.Fatalf("duplicate ZIP entry name %q", entry.Name)
		}
		seen[entry.Name] = true
	}
	for _, want := range []string{"same.md", "same-2.md"} {
		if !seen[want] {
			t.Fatalf("missing %q in %v", want, seen)
		}
	}
}

func TestFindingsExportRejectsFindingWithoutSourceTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	var findingID int64
	if err := m.pg.QueryRow(`INSERT INTO findings(severity,status,summary)
VALUES('low','pending','orphan finding') RETURNING id`).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM findings WHERE id=$1`, findingID) })

	s := &Server{m: m}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", fmt.Sprintf("/api/findings/export?scope=selected&ids=%d&format=md-single", findingID), nil)
	s.findingsExport(w, r)
	if w.Code != 400 {
		t.Fatalf("status = %d body=%s", w.Code, w.Body.String())
	}
	if body := w.Body.String(); !strings.Contains(body, "来源任务") || !strings.Contains(body, "密钥范围") {
		t.Fatalf("rejection did not explain the key scope: %s", body)
	}
}

func TestFindingsEvidenceZipManifestRecordsRedactionLoaded(t *testing.T) {
	stage := t.TempDir()
	body := []byte("proof")
	hash := stageExportBody(t, stage, body)
	finding := &db.DBFinding{
		ID: 42, Severity: "low", Name: "manifest",
		TrafficBindings: []db.FindingTrafficBinding{{
			ID: 7,
			Snapshot: db.TrafficEvidenceSnapshot{
				ReqHead: "GET / HTTP/1.1", RespHead: "HTTP/1.1 200 OK",
				ReqHash: hash, RespHash: hash,
				ReqLen: int64(len(body)), RespLen: int64(len(body)),
			},
		}},
	}
	var out bytes.Buffer
	if err := writeFindingsEvidenceZip(&out, []*db.DBFinding{finding}, stage, time.Unix(1, 0), func(value string) string {
		return value
	}); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range archive.File {
		if entry.Name != "evidence/42/7/manifest.json" {
			continue
		}
		reader, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		var manifest struct {
			Redacted        bool `json:"redacted"`
			RedactionLoaded bool `json:"redaction_loaded"`
		}
		if err := json.Unmarshal(raw, &manifest); err != nil {
			t.Fatal(err)
		}
		if !manifest.Redacted || !manifest.RedactionLoaded {
			t.Fatalf("manifest redaction flags = %+v", manifest)
		}
		return
	}
	t.Fatal("manifest entry not found")
}
