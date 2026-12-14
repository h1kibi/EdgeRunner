package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/egress"
)

func whiteboxTestToolSet(t *testing.T, root string) *ToolSet {
	t.Helper()
	ts := NewToolSet(nil, "")
	ts.SetArtifactRoots(root)
	return ts
}

func TestWhiteboxScanReturnsCandidateChain(t *testing.T) {
	root := t.TempDir()
	source := `package sample

import (
	"net/http"
	"os/exec"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	run(r.URL.Query().Get("cmd"))
}

func run(cmd string) {
	_ = exec.Command("sh", "-c", cmd)
}
`
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	ts := whiteboxTestToolSet(t, root)
	res, err := ts.whiteboxScan().Call(context.Background(), json.RawMessage(`{"dir":"."}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("whitebox_scan failed: %v %s", err, res.Flatten())
	}
	var out struct {
		Candidates []struct {
			Entry string   `json:"entry"`
			Sink  string   `json:"sink"`
			Chain []string `json:"chain"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Candidates) != 1 || out.Candidates[0].Entry != "Handler" ||
		out.Candidates[0].Sink != "exec.Command" || len(out.Candidates[0].Chain) != 2 {
		t.Fatalf("candidates = %+v", out.Candidates)
	}

	res, err = ts.whiteboxScan().Call(context.Background(), json.RawMessage(`{"dir":"../outside"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("path traversal accepted: %s", res.Flatten())
	}
}

func TestLookupIntelRemoteFeed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `[{"product":"fastjson","versions":["1.2.24"],"cve":"CVE-REMOTE-0001","summary":"remote feed"}]`)
	}))
	defer server.Close()
	t.Setenv("ARTEX_INTEL_FEED_URL", server.URL)

	ts := whiteboxTestToolSet(t, t.TempDir())
	res, err := ts.lookupIntel().Call(context.Background(),
		json.RawMessage(`{"product":"fastjson","version":"1.2.24"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("lookup_intel failed: %v %s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "CVE-REMOTE-0001") ||
		!strings.Contains(res.Flatten(), `"remote_feed"`) {
		t.Fatalf("remote hint = %s", res.Flatten())
	}
}

// A redirect changes the destination. The feed URL itself is operator
// configuration, but each hop still goes through the outbound guard.
func TestLookupIntelRechecksRedirectDestination(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer server.Close()

	ts := whiteboxTestToolSet(t, t.TempDir())
	ts.SetEgressGuard(egress.NewGuard())
	_, err := ts.fetchIntelFeed(context.Background(), server.URL)
	if err == nil || !strings.Contains(err.Error(), "重定向出站检查拒绝") {
		t.Fatalf("redirect was not re-checked: %v", err)
	}
}

func TestLookupIntelReturnsHintsOnly(t *testing.T) {
	root := t.TempDir()
	intelDir := filepath.Join(root, "shared", "intel")
	if err := os.MkdirAll(intelDir, 0o700); err != nil {
		t.Fatal(err)
	}
	index := `[
		{"product":"fastjson","versions":["1.2.24"],"cve":"CVE-2017-18349","summary":"反序列化","affected":"<=1.2.24"},
		{"product":"nginx","versions":["1.18.0"],"cve":"CVE-2021-23017","summary":"DNS resolver"}
	]`
	if err := os.WriteFile(filepath.Join(intelDir, "index.json"), []byte(index), 0o600); err != nil {
		t.Fatal(err)
	}
	ts := whiteboxTestToolSet(t, root)
	res, err := ts.lookupIntel().Call(context.Background(), json.RawMessage(`{"product":"fastjson","version":"1.2.24"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("lookup_intel failed: %v %s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "CVE-2017-18349") ||
		!strings.Contains(res.Flatten(), `"requires_verification":true`) {
		t.Fatalf("hint output = %s", res.Flatten())
	}

	res, err = ts.lookupIntel().Call(context.Background(), json.RawMessage(`{"product":"fastjson","version":"2.0.0"}`), nil)
	if err != nil || res.IsError || strings.Contains(res.Flatten(), "CVE-2017-18349") {
		t.Fatalf("version mismatch returned a hint: %v %s", err, res.Flatten())
	}

	emptyRoot := t.TempDir()
	empty := whiteboxTestToolSet(t, emptyRoot)
	res, err = empty.lookupIntel().Call(context.Background(), json.RawMessage(`{"product":"fastjson"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"configured":false`) {
		t.Fatalf("missing index = %v %s", err, res.Flatten())
	}
}
