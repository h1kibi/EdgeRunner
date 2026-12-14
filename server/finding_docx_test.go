package server

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestFindingsExportDocx(t *testing.T) {
	_, f, request := trafficEvidenceServer(t)
	path := fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=docx", f.FindingID)
	w := request("GET", path, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/vnd.openxmlformats-officedocument.wordprocessingml.document" {
		t.Fatalf("unexpected content type %q", ct)
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment;") || !strings.HasSuffix(cd, `.docx"`) {
		t.Fatalf("unexpected content disposition %q", cd)
	}

	archive, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]*zip.File{}
	for _, entry := range archive.File {
		entries[entry.Name] = entry
	}
	for _, name := range []string{"[Content_Types].xml", "word/document.xml"} {
		if entries[name] == nil {
			t.Fatalf("missing zip entry %s", name)
		}
	}
	r, err := entries["word/document.xml"].Open()
	if err != nil {
		t.Fatal(err)
	}
	document, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Evidence API", "bound evidence"} {
		if !strings.Contains(string(document), want) {
			t.Fatalf("document.xml missing %q", want)
		}
	}
}
