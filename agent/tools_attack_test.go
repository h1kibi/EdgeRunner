package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// captureChannelStore is an in-memory ChannelStore for structured tools that
// register created target-side resources.
type captureChannelStore struct {
	upserts []db.TaskChannel
	states  []string
}

func (s *captureChannelStore) UpsertTaskChannel(in db.TaskChannel) (db.TaskChannel, error) {
	in.ID = int64(len(s.upserts) + 1)
	s.upserts = append(s.upserts, in)
	return in, nil
}

func (s *captureChannelStore) ListTaskChannels(int64, int) ([]db.TaskChannel, error) {
	return s.upserts, nil
}

func (s *captureChannelStore) SetTaskChannelState(_ int64, _, _, state, _ string) (bool, error) {
	s.states = append(s.states, state)
	for i := range s.upserts {
		if state != "" {
			s.upserts[i].State = state
			s.upserts[i].CleanupRequired = state != "cleaned"
		}
	}
	return true, nil
}

func TestSSRFEncodeBuildsPayloadsWithoutNetworkRequests(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	target := server.URL + "/fetch?url=baseline"
	ts := NewToolSet(nil, "")
	for _, payload := range ssrfPayloadTypes {
		t.Run(payload, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{
				"target": target, "param": "url", "payload": payload,
			})
			res, err := ts.ssrfEncode().Call(context.Background(), raw, nil)
			if err != nil || res.IsError {
				t.Fatalf("ssrf_encode %s failed: err=%v result=%s", payload, err, res.Flatten())
			}
			var out struct {
				Dimension string `json:"dimension"`
				Payloads  []struct {
					URL   string `json:"url"`
					Value string `json:"value"`
				} `json:"payloads"`
				Boundary string `json:"boundary"`
			}
			if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
				t.Fatal(err)
			}
			if out.Dimension != DimensionSSRF || len(out.Payloads) == 0 {
				t.Fatalf("dimension/payloads = %q/%d", out.Dimension, len(out.Payloads))
			}
			if !strings.Contains(out.Boundary, "未向任何地址发起请求") {
				t.Fatalf("boundary = %q", out.Boundary)
			}
			for _, item := range out.Payloads {
				u, err := url.Parse(item.URL)
				if err != nil || u.Hostname() != "127.0.0.1" {
					t.Fatalf("payload URL %q is not the target origin: %v", item.URL, err)
				}
				if !strings.Contains(item.URL, "url=") {
					t.Fatalf("payload URL lost the injected parameter: %s", item.URL)
				}
			}
		})
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("ssrf_encode sent %d network requests, want0", got)
	}
}

func TestSSRFEncodeCoversDocumentedAddressFamilies(t *testing.T) {
	ts := NewToolSet(nil, "")
	call := func(payload string) string {
		raw, _ := json.Marshal(map[string]any{
			"target": "https://app.example/fetch", "param": "url", "payload": payload,
			"encoded_variants": false,
		})
		res, err := ts.ssrfEncode().Call(context.Background(), raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("%s: err=%v result=%s", payload, err, res.Flatten())
		}
		return res.Flatten()
	}
	metadata := call(ssrfCloudMetadata)
	for _, want := range []string{"169.254.169.254", "metadata.google.internal", "100.100.100.200"} {
		if !strings.Contains(metadata, want) {
			t.Fatalf("cloud_metadata missing %s: %s", want, metadata)
		}
	}
	for payload, want := range map[string]string{
		ssrfLocalhost:  "http://127.0.0.1/",
		ssrfFile:       "file:///etc/passwd",
		ssrfGopher:     "gopher://127.0.0.1:6379/_",
		ssrfDict:       "dict://127.0.0.1:6379/info",
		ssrfInternalIP: "http://10.0.0.1/",
	} {
		if text := call(payload); !strings.Contains(text, want) {
			t.Fatalf("%s missing %q: %s", payload, want, text)
		}
	}
}

func TestUploadProbeUploadsAndRegistersCreatedFile(t *testing.T) {
	var storedContent, storedName string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/upload":
			reader, err := r.MultipartReader()
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for {
				part, err := reader.NextPart()
				if err != nil {
					break
				}
				if part.FormName() == "file" {
					storedName = part.FileName()
					data, _ := io.ReadAll(part)
					storedContent = string(data)
				}
			}
			w.Header().Set("Location", "/upload/"+storedName)
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"ok":true}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/upload/"):
			name := strings.TrimPrefix(r.URL.Path, "/upload/")
			if name != storedName || storedContent == "" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, storedContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	store := &captureChannelStore{}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(7)
	ts.SetChannelStore(store)
	content := "EdgeRunner upload fixture5f4d"
	raw, _ := json.Marshal(map[string]any{
		"url": server.URL + "/upload", "field": "file", "filename": "probe.txt",
		"content_type": "text/plain", "content": content,
	})
	res, err := ts.uploadProbe().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("upload_probe failed: err=%v result=%s", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if storedName != "probe.txt" || storedContent != content {
		t.Fatalf("target received name=%q content=%q", storedName, storedContent)
	}
	if out["accepted"] != true || out["verdict"] != "not_proven" {
		t.Fatalf("upload verdict = %v", out)
	}
	landing, _ := out["landing_paths"].([]any)
	if len(landing) == 0 {
		t.Fatalf("no landing path probes: %v", out)
	}
	first, _ := landing[0].(map[string]any)
	if first["content_matches_uploaded"] != true || first["readable"] != true {
		t.Fatalf("landing probe = %+v", first)
	}
	if len(store.upserts) != 1 {
		t.Fatalf("channel ledger writes = %d, want1", len(store.upserts))
	}
	channel := store.upserts[0]
	if channel.Kind != "bridge_file" || !channel.CleanupRequired || !strings.Contains(channel.Name, "probe.txt") {
		t.Fatalf("registered channel = %+v", channel)
	}
	if channel.CleanupNote == "" || channel.Location != server.URL+"/upload" {
		t.Fatalf("channel cleanup/location = %+v", channel)
	}
	if out["channel_registered"] != true {
		t.Fatalf("result did not report the channel: %v", out)
	}
}

func TestInjectionProbeComparesBaselineAndPayloadSignals(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Query().Get("q") {
		case "artex-baseline":
			io.WriteString(w, "results:3")
		case "'":
			w.WriteHeader(http.StatusInternalServerError)
			io.WriteString(w, "You have an error in your SQL syntax; check the manual near '''")
		default:
			io.WriteString(w, "results:0")
		}
	}))
	defer server.Close()

	ts := NewToolSet(nil, "")
	raw, _ := json.Marshal(map[string]any{
		"url": server.URL + "/search", "injection_type": "sql", "param": "q",
		"baseline_value": "artex-baseline", "max_payloads": 6,
	})
	res, err := ts.injectionProbe().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("injection_probe failed: err=%v result=%s", err, res.Flatten())
	}
	var out struct {
		Dimension   string           `json:"dimension"`
		Verdict     string           `json:"verdict"`
		Comparisons []map[string]any `json:"comparisons"`
		Signals     []map[string]any `json:"signals"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out.Dimension != DimensionInjection || out.Verdict != "not_proven" {
		t.Fatalf("dimension/verdict = %q/%q", out.Dimension, out.Verdict)
	}
	if len(out.Comparisons) != 6 || requests.Load() != 7 {
		t.Fatalf("comparisons=%d requests=%d", len(out.Comparisons), requests.Load())
	}
	found := false
	for _, signal := range out.Signals {
		if signal["kind"] == "error_signature" && signal["payload_id"] == "sql-error" {
			found = true
		}
	}
	if !found {
		t.Fatalf("error-based SQL signal missing: %+v", out.Signals)
	}
}

func TestInjectionProbeReportsNoSignalWhenResponsesMatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "stable response")
	}))
	defer server.Close()
	ts := NewToolSet(nil, "")
	raw, _ := json.Marshal(map[string]any{
		"url": server.URL + "/search", "injection_type": "sql", "max_payloads": 2,
	})
	res, err := ts.injectionProbe().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("injection_probe failed: %v %s", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out["verdict"] != "control_consistent" || out["signal_count"] != float64(0) {
		t.Fatalf("verdict = %v", out)
	}
}

func TestInjectionProbeUsesOASTCallbackInCommandPayloads(t *testing.T) {
	candidates := buildInjectionCandidates(injectionCommand, "http://oast.example/token123")
	found := false
	for _, candidate := range candidates {
		if strings.Contains(candidate.Value, "oast.example") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no OAST command payload: %+v", candidates)
	}
}
