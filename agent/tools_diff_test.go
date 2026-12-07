package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/traffic"
)

func writeDiffFixture(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func decodeDiffOutput(t *testing.T, res interface{ Flatten() string }, isError bool) responseDiffOutput {
	t.Helper()
	if isError {
		t.Fatalf("response_diff rejected: %s", res.Flatten())
	}
	var out responseDiffOutput
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode diff output: %v\n%s", err, res.Flatten())
	}
	return out
}

func TestWorkerToolsExposeDiffAndEvidenceCheck(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	names := map[string]bool{}
	for _, tool := range ts.WorkerTools() {
		names[tool.Name()] = true
	}
	if !names["response_diff"] || !names["evidence_check"] {
		t.Fatalf("worker tools missing new tools: %v", names)
	}
}

func TestResponseDiffIdenticalJSON(t *testing.T) {
	root := t.TempDir()
	body := `{"user":{"id":7,"name":"alice"},"items":[1,2],"ok":true}`
	writeDiffFixture(t, root, "a.json", body)
	writeDiffFixture(t, root, "b.json", body)
	ts := NewToolSet(nil, "worker")
	ts.SetArtifactRoots(root)

	res := callWrite(t, ts.responseDiff(), `{"a":{"source":"a.json"},"b":{"source":"b.json"}}`)
	out := decodeDiffOutput(t, res, res.IsError)
	if out.StatusDiff != nil {
		t.Fatalf("unexpected status diff: %+v", out.StatusDiff)
	}
	if len(out.ValueDiffs) != 0 || len(out.KeysOnlyInA) != 0 || len(out.KeysOnlyInB) != 0 || len(out.NoiseKeys) != 0 {
		t.Fatalf("identical bodies produced diffs: %+v", out)
	}
	if out.LengthDiff.Changed {
		t.Fatalf("identical lengths reported as changed: %+v", out.LengthDiff)
	}
}

func TestResponseDiffIgnoresOnlyNoise(t *testing.T) {
	root := t.TempDir()
	writeDiffFixture(t, root, "a.json", `{
		"created":"2026-12-06T10:00:00Z",
		"id":"123e4567-e89b-12d3-a456-426614174000",
		"unix":1765000000,
		"ms":1765000000123,
		"stable":"same"
	}`)
	writeDiffFixture(t, root, "b.json", `{
		"created":"2026-12-07T11:22:33.456+08:00",
		"id":"123e4567-e89b-12d3-a456-426614174999",
		"unix":1765000099,
		"ms":1765000099123,
		"stable":"same"
	}`)
	ts := NewToolSet(nil, "worker")
	ts.SetArtifactRoots(root)
	res := callWrite(t, ts.responseDiff(), `{"a":{"source":"a.json"},"b":{"source":"b.json"}}`)
	out := decodeDiffOutput(t, res, res.IsError)
	if len(out.ValueDiffs) != 0 {
		t.Fatalf("noise-only changes produced value diffs: %+v", out.ValueDiffs)
	}
	if len(out.NoiseKeys) == 0 {
		t.Fatal("expected noise keys for timestamp/UUID changes")
	}
}

func TestResponseDiffStructuralAndCredential(t *testing.T) {
	root := t.TempDir()
	writeDiffFixture(t, root, "a.json", `{"user":{"id":1,"role":"user","password":"one-secret"},"admin":true,"list":[1,2,3]}`)
	writeDiffFixture(t, root, "b.json", `{"user":{"id":2,"role":"admin","password":"another-secret"},"list":[1,2,4],"extra":1}`)
	ts := NewToolSet(nil, "worker")
	ts.SetArtifactRoots(root)

	res := callWrite(t, ts.responseDiff(), `{"a":{"source":"a.json"},"b":{"source":"b.json"}}`)
	out := decodeDiffOutput(t, res, res.IsError)
	if len(out.KeysOnlyInA) != 1 || out.KeysOnlyInA[0] != "$.admin" {
		t.Fatalf("keys_only_in_a = %v", out.KeysOnlyInA)
	}
	if len(out.KeysOnlyInB) != 1 || out.KeysOnlyInB[0] != "$.extra" {
		t.Fatalf("keys_only_in_b = %v", out.KeysOnlyInB)
	}
	var sawRole, sawCredential bool
	for _, d := range out.ValueDiffs {
		if d.Path == "$.user.role" {
			sawRole = true
		}
		if d.Path == "$.user.password" {
			sawCredential = true
			if !d.Credential || d.A != nil || d.B != nil {
				t.Fatalf("credential diff leaked values: %+v", d)
			}
		}
	}
	if !sawRole || !sawCredential {
		t.Fatalf("missing structural/credential diffs: %+v", out.ValueDiffs)
	}
}

func TestResponseDiffInvalidJSONFallsBackToText(t *testing.T) {
	root := t.TempDir()
	writeDiffFixture(t, root, "a.txt", `[not actually json`)
	writeDiffFixture(t, root, "b.txt", "plain line one\nplain line two")
	ts := NewToolSet(nil, "worker")
	ts.SetArtifactRoots(root)

	res := callWrite(t, ts.responseDiff(), `{"a":{"source":"a.txt"},"b":{"source":"b.txt"}}`)
	out := decodeDiffOutput(t, res, res.IsError)
	if !strings.Contains(out.Note, "合法 JSON") || !strings.Contains(out.Note, "文本") {
		t.Fatalf("invalid JSON note missing: %q", out.Note)
	}
	if len(out.ValueDiffs) == 0 {
		t.Fatal("text fallback produced no line diffs")
	}
}

func TestResponseDiffTextNoiseIsIgnored(t *testing.T) {
	root := t.TempDir()
	writeDiffFixture(t, root, "a.log", "created=2026-12-06T10:00:00Z request_id=123e4567-e89b-12d3-a456-426614174000\nstatus=ok")
	writeDiffFixture(t, root, "b.log", "created=2026-12-07T11:22:33Z request_id=123e4567-e89b-12d3-a456-426614174999\nstatus=ok")
	ts := NewToolSet(nil, "worker")
	ts.SetArtifactRoots(root)
	res := callWrite(t, ts.responseDiff(), `{"a":{"source":"a.log"},"b":{"source":"b.log"}}`)
	out := decodeDiffOutput(t, res, res.IsError)
	if len(out.ValueDiffs) != 0 {
		t.Fatalf("timestamp/UUID-only text changes produced diffs: %+v", out.ValueDiffs)
	}
	if len(out.NoiseKeys) == 0 {
		t.Fatal("expected text noise marker")
	}
}

func TestResponseDiffTextCredentialRedaction(t *testing.T) {
	root := t.TempDir()
	writeDiffFixture(t, root, "a.txt", `password=first-secret`)
	writeDiffFixture(t, root, "b.txt", `password=second-secret`)
	ts := NewToolSet(nil, "worker")
	ts.SetArtifactRoots(root)
	res := callWrite(t, ts.responseDiff(), `{"a":{"source":"a.txt"},"b":{"source":"b.txt"}}`)
	out := decodeDiffOutput(t, res, res.IsError)
	joined := fmt.Sprint(out.ValueDiffs)
	if strings.Contains(joined, "first-secret") || strings.Contains(joined, "second-secret") {
		t.Fatalf("credential values leaked in text diff: %s", joined)
	}
	if !strings.Contains(joined, "REDACTED") {
		t.Fatalf("expected redacted text diff: %s", joined)
	}
}

func TestResponseDiffLongBodiesWriteArtifactAndCapEntries(t *testing.T) {
	root := t.TempDir()
	large := strings.Repeat("x", diffArtifactThreshold+100)
	writeDiffFixture(t, root, "a.txt", large)
	writeDiffFixture(t, root, "b.txt", large+"y")
	ts := NewToolSet(nil, "worker")
	ts.SetArtifactRoots(root)

	res := callWrite(t, ts.responseDiff(), `{"a":{"source":"a.txt"},"b":{"source":"b.txt"}}`)
	out := decodeDiffOutput(t, res, res.IsError)
	if !strings.HasPrefix(out.ArtifactRef, "artifact:") {
		t.Fatalf("long body did not return an artifact ref: %+v", out)
	}
	rel := strings.TrimPrefix(out.ArtifactRef, "artifact:")
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
		t.Fatalf("artifact ref does not resolve: %v", err)
	}

	var aKeys, bKeys strings.Builder
	for i := range 300 {
		fmt.Fprintf(&aKeys, `"k%d":%d,`, i, i)
		fmt.Fprintf(&bKeys, `"z%d":%d,`, i, i)
	}
	writeDiffFixture(t, root, "ka.json", "{"+strings.TrimSuffix(aKeys.String(), ",")+"}")
	writeDiffFixture(t, root, "kb.json", "{"+strings.TrimSuffix(bKeys.String(), ",")+"}")
	res = callWrite(t, ts.responseDiff(), `{"a":{"source":"ka.json"},"b":{"source":"kb.json"}}`)
	out = decodeDiffOutput(t, res, res.IsError)
	if got := len(out.KeysOnlyInA) + len(out.KeysOnlyInB) + len(out.ValueDiffs); got > maxDiffEntries {
		t.Fatalf("diff entries = %d, want <= %d", got, maxDiffEntries)
	}
	if !strings.Contains(out.Note, "已截断") {
		t.Fatalf("entry cap note missing: %q", out.Note)
	}
}

func TestResponseDiffTruncatesLongKeysAndHeaders(t *testing.T) {
	root := t.TempDir()
	longKey := strings.Repeat("k", 1000)
	writeDiffFixture(t, root, "a.json", `{"`+longKey+`":1}`)
	writeDiffFixture(t, root, "b.json", `{"`+longKey+`x":1}`)
	ts := NewToolSet(nil, "worker")
	ts.SetArtifactRoots(root)
	res := callWrite(t, ts.responseDiff(), `{"a":{"source":"a.json"},"b":{"source":"b.json"}}`)
	out := decodeDiffOutput(t, res, res.IsError)
	if len(out.KeysOnlyInA) != 1 || len([]rune(out.KeysOnlyInA[0])) > maxDiffPreviewRunes+1 {
		t.Fatalf("long key not bounded: %+v", out.KeysOnlyInA)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", strings.Repeat("a", 1000))
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", strings.Repeat("b", 1000))
		w.WriteHeader(http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	res = callWrite(t, ts.responseDiff(), fmt.Sprintf(`{"a":{"source":%q},"b":{"source":%q}}`, srv.URL+"/a", srv.URL+"/b"))
	out = decodeDiffOutput(t, res, res.IsError)
	var location string
	for _, d := range out.HeaderDiffs {
		if d.Name == "Location" {
			location = d.A
		}
	}
	if location == "" || len([]rune(location)) > maxDiffPreviewRunes+1 {
		t.Fatalf("long header not bounded: %+v", out.HeaderDiffs)
	}
}

func TestResponseDiffFileTraversalRejected(t *testing.T) {
	root := t.TempDir()
	ts := NewToolSet(nil, "worker")
	ts.SetArtifactRoots(root)
	for _, source := range []string{"../secret.txt", `/etc/passwd`, `C:\Windows\win.ini`} {
		res := callWrite(t, ts.responseDiff(), fmt.Sprintf(`{"a":{"source":%q},"b":{"source":%q}}`, source, source))
		if !res.IsError {
			t.Fatalf("path %q accepted: %s", source, res.Flatten())
		}
	}
}

type fakeDiffTraffic struct {
	owner int64
	id    string
	entry traffic.EvidenceExchange
}

func (f fakeDiffTraffic) ExchangeTaskID(id string) (int64, error) {
	if strings.TrimSpace(id) != f.id {
		return 0, fmt.Errorf("not found")
	}
	return f.owner, nil
}

func (f fakeDiffTraffic) ReadEvidence(_ context.Context, ids []string, consume func(traffic.EvidenceExchange) error) error {
	for _, id := range ids {
		if strings.TrimSpace(id) != f.id {
			return fmt.Errorf("not found")
		}
		if err := consume(f.entry); err != nil {
			return err
		}
	}
	return nil
}

func TestResponseDiffTrafficOwnershipAndRead(t *testing.T) {
	root := t.TempDir()
	body := `{"user":{"id":1},"items":[1,2]}`
	writeDiffFixture(t, root, "local.json", body)
	entry := traffic.EvidenceExchange{
		ID: "ex1", Status: 200, RespLen: int64(len(body)),
		RespHead: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
		Response: bytes.NewReader([]byte(body)),
	}
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(7)
	ts.SetArtifactRoots(root)
	ts.SetTrafficEvidenceReader(fakeDiffTraffic{owner: 9, id: "ex1", entry: entry})

	res := callWrite(t, ts.responseDiff(), `{"a":{"source":"traffic:ex1"},"b":{"source":"local.json"}}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "其他任务") {
		t.Fatalf("cross-task traffic accepted: %s", res.Flatten())
	}

	ts.SetTrafficEvidenceReader(fakeDiffTraffic{owner: 7, id: "ex1", entry: entry})
	res = callWrite(t, ts.responseDiff(), `{"a":{"source":"traffic:ex1"},"b":{"source":"local.json"}}`)
	out := decodeDiffOutput(t, res, res.IsError)
	if len(out.ValueDiffs) != 0 || len(out.KeysOnlyInA) != 0 || len(out.KeysOnlyInB) != 0 {
		t.Fatalf("same traffic body produced diffs: %+v", out)
	}
}

func TestResponseDiffURLRejectsMutatingMethod(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	res := callWrite(t, ts.responseDiff(), `{
		"a":{"source":"http://example.com/a","method":"POST","body":"change=1"},
		"b":{"source":"http://example.com/b"}
	}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "只允许 GET 或 HEAD") {
		t.Fatalf("mutating method accepted: %s", res.Flatten())
	}
}

func TestResponseDiffURLUsesGuardAndCanCompare(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	ts.SetEgressGuard(egress.NewGuard())
	blocked := callWrite(t, ts.responseDiff(), `{"a":{"source":"http://127.0.0.1:9/a"},"b":{"source":"http://127.0.0.1:9/b"}}`)
	if !blocked.IsError || !strings.Contains(blocked.Flatten(), "已拒绝") {
		t.Fatalf("loopback URL bypassed egress guard: %s", blocked.Flatten())
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"user":{"id":1},"items":[1,2]}`)
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"user":{"id":2},"items":[1,2,3]}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ts2 := NewToolSet(nil, "worker")
	ts2.SetHTTPConfig(HTTPRequestConfig{ArtifactDir: t.TempDir()})
	res := callWrite(t, ts2.responseDiff(), fmt.Sprintf(`{"a":{"source":%q},"b":{"source":%q}}`, srv.URL+"/a", srv.URL+"/b"))
	out := decodeDiffOutput(t, res, res.IsError)
	if len(out.ValueDiffs) == 0 {
		t.Fatalf("URL diff produced no value diffs: %+v", out)
	}
}

func TestResponseDiffUnorderedArrays(t *testing.T) {
	root := t.TempDir()
	writeDiffFixture(t, root, "a.json", `{"items":[1,2,3]}`)
	writeDiffFixture(t, root, "b.json", `{"items":[3,1,2]}`)
	ts := NewToolSet(nil, "worker")
	ts.SetArtifactRoots(root)

	ordered := callWrite(t, ts.responseDiff(), `{"a":{"source":"a.json"},"b":{"source":"b.json"}}`)
	out := decodeDiffOutput(t, ordered, ordered.IsError)
	if len(out.ValueDiffs) == 0 {
		t.Fatal("ordered comparison should notice array order changes")
	}
	unordered := callWrite(t, ts.responseDiff(), `{"a":{"source":"a.json"},"b":{"source":"b.json"},"unordered_arrays":true}`)
	out = decodeDiffOutput(t, unordered, unordered.IsError)
	if len(out.ValueDiffs) != 0 {
		t.Fatalf("unordered comparison still reported diffs: %+v", out.ValueDiffs)
	}
}
