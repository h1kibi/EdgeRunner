package server

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func stageExportBody(t *testing.T, stage string, body []byte) string {
	t.Helper()
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	path := filepath.Join(stage, "blobs", hash[:2], hash+".bin")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return hash
}

func TestFindingsEvidenceZipV3CoversHTTPHeaders(t *testing.T) {
	stage := t.TempDir()
	requestBody := []byte("username=alice")
	responseBody := []byte("welcome")
	requestHash := stageExportBody(t, stage, requestBody)
	responseHash := stageExportBody(t, stage, responseBody)
	requestHead := "POST /login HTTP/1.1\r\nHost: evidence.local"
	responseHead := "HTTP/1.1 200 OK\r\nContent-Type: text/plain"
	finding := &db.DBFinding{
		ID: 42, Severity: "low", Name: "header integrity", Status: "pending",
		TrafficBindings: []db.FindingTrafficBinding{{
			ID: 7,
			Snapshot: db.TrafficEvidenceSnapshot{
				ReqHead: requestHead, RespHead: responseHead,
				ReqHash: requestHash, RespHash: responseHash,
				ReqLen: int64(len(requestBody)), RespLen: int64(len(responseBody)),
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
	entries := map[string][]byte{}
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		entries[entry.Name] = raw
	}

	prefix := "evidence/42/7/"
	var manifest struct {
		Format         string            `json:"format"`
		Redacted       bool              `json:"redacted"`
		SHA256         map[string]string `json:"sha256"`
		OriginalSHA256 map[string]string `json:"original_sha256"`
		HTTPSHA256     map[string]string `json:"http_sha256"`
	}
	if err := json.Unmarshal(entries[prefix+"manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Format != "artex-evidence/v3" || !manifest.Redacted {
		t.Fatalf("format/redacted = %q/%v", manifest.Format, manifest.Redacted)
	}
	if manifest.OriginalSHA256["request"] != requestHash || manifest.OriginalSHA256["response"] != responseHash {
		t.Fatalf("original hashes = %+v", manifest.OriginalSHA256)
	}
	if manifest.SHA256["request"] != requestHash || manifest.SHA256["response"] != responseHash {
		t.Fatalf("body hashes = %+v", manifest.SHA256)
	}
	for _, side := range []struct {
		name   string
		head   string
		body   []byte
		prefix string
	}{
		{"request", requestHead, requestBody, prefix + "request"},
		{"response", responseHead, responseBody, prefix + "response"},
	} {
		rendered := entries[side.prefix+".http"]
		sum := sha256.Sum256(rendered)
		if got := hex.EncodeToString(sum[:]); manifest.HTTPSHA256[side.name] != got {
			t.Fatalf("%s http_sha256 = %q, want %q", side.name, manifest.HTTPSHA256[side.name], got)
		}
		expected := []byte(strings.TrimRight(side.head, "\r\n") + "\n\n")
		expected = append(expected, side.body...)
		if !bytes.Equal(rendered, expected) {
			t.Fatalf("%s .http does not render the stored head and body", side.name)
		}
	}
}

func TestFindingsEvidenceZipRedactsHeadersAndBodies(t *testing.T) {
	stage := t.TempDir()
	requestBody := []byte("token=secret-value")
	responseBody := []byte("cookie=secret-value")
	requestHash := stageExportBody(t, stage, requestBody)
	responseHash := stageExportBody(t, stage, responseBody)
	finding := &db.DBFinding{
		ID: 43, Severity: "low", Name: "secret-value", Status: "pending",
		TrafficBindings: []db.FindingTrafficBinding{{
			ID:   8,
			Note: "note secret-value",
			Snapshot: db.TrafficEvidenceSnapshot{
				URL: "https://app.example/login?token=secret-value", Method: "POST secret-value",
				ContentType: "text/plain secret-value", SourceTrafficID: "traffic-secret-value",
				ReqHead:  "POST /login HTTP/1.1\r\nCookie: secret-value",
				RespHead: "HTTP/1.1 200 OK\r\nSet-Cookie: secret-value",
				ReqHash:  requestHash, RespHash: responseHash,
				ReqLen: int64(len(requestBody)), RespLen: int64(len(responseBody)),
			},
		}},
	}
	var out bytes.Buffer
	if err := writeFindingsEvidenceZip(&out, []*db.DBFinding{finding}, stage, time.Unix(1, 0), func(value string) string {
		return strings.ReplaceAll(value, "secret-value", "[redacted]")
	}); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string][]byte{}
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		entries[entry.Name] = raw
	}
	prefix := "evidence/43/8/"
	for _, name := range []string{"request.http", "response.http", "request.bin", "response.bin"} {
		if bytes.Contains(entries[prefix+name], []byte("secret-value")) ||
			!bytes.Contains(entries[prefix+name], []byte("[redacted]")) {
			t.Fatalf("%s was not redacted: %q", name, entries[prefix+name])
		}
	}
	if bytes.Contains(entries[prefix+"manifest.json"], []byte("secret-value")) {
		t.Fatal("manifest retained a plaintext header secret")
	}
	for name := range entries {
		if strings.Contains(name, "secret-value") {
			t.Fatalf("archive entry name retained a secret: %q", name)
		}
	}
	for name, content := range entries {
		if strings.HasSuffix(name, ".md") && (bytes.Contains(content, []byte("secret-value")) ||
			!bytes.Contains(content, []byte("[redacted]"))) {
			t.Fatalf("%s markdown was not redacted: %q", name, content)
		}
	}
	var manifest struct {
		Format   string            `json:"format"`
		Redacted bool              `json:"redacted"`
		SHA256   map[string]string `json:"sha256"`
	}
	if err := json.Unmarshal(entries[prefix+"manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Format != "artex-evidence/v3" || !manifest.Redacted {
		t.Fatalf("manifest = %+v", manifest)
	}
	sum := sha256.Sum256(entries[prefix+"request.bin"])
	if manifest.SHA256["request"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("redacted body hash = %q, want %q", manifest.SHA256["request"], hex.EncodeToString(sum[:]))
	}
}
