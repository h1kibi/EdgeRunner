package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestFindingsDocxContainsFindingContent(t *testing.T) {
	created := time.Date(2026, 12, 8, 10, 30, 0, 0, time.UTC)
	findings := []*db.DBFinding{{
		ID:        42,
		Name:      "SQL注入",
		VulnClass: "SQLi",
		Severity:  "critical",
		Status:    "confirmed",
		Summary:   "登录接口存在布尔盲注",
		Evidence:  "payload: ' OR 1=1 --",
		CreatedAt: created,
		Reproduction: db.Reproduction{
			EntryPoint: "POST /login",
			Steps: []db.ReproductionStep{{
				Request:  "POST /login HTTP/1.1",
				Response: "HTTP/1.1 200 OK",
				Expected: "返回管理员会话",
			}},
		},
	}}

	data, err := FindingsDocx(findings, created)
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]*zip.File{}
	for _, entry := range archive.File {
		files[entry.Name] = entry
	}
	for _, name := range []string{"[Content_Types].xml", "word/document.xml"} {
		if files[name] == nil {
			t.Fatalf("missing zip entry %s", name)
		}
	}

	contentTypes := readDocxEntry(t, files["[Content_Types].xml"])
	if !strings.Contains(contentTypes, "wordprocessingml.document.main+xml") {
		t.Fatal("content types does not declare the main document part")
	}
	document := readDocxEntry(t, files["word/document.xml"])
	for _, want := range []string{"SQL注入", "登录接口存在布尔盲注", "payload: &#39; OR 1=1 --", "复现步骤", "POST /login HTTP/1.1"} {
		if !strings.Contains(document, want) {
			t.Fatalf("document.xml missing %q", want)
		}
	}
	decoder := xml.NewDecoder(strings.NewReader(document))
	for {
		if _, err := decoder.Token(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("document.xml is not well-formed: %v", err)
		}
	}
}

func readDocxEntry(t *testing.T, entry *zip.File) string {
	t.Helper()
	r, err := entry.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
