package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestToolHealthReportsCatalogAndRuntimeCounts(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopAllServerTasks(s, m)

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/tools/health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		RuntimeTools    int      `json:"runtime_tools"`
		CatalogTools    int      `json:"catalog_tools"`
		MissingRuntime  []string `json:"missing_runtime"`
		UnseededRuntime []string `json:"unseeded_runtime"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.RuntimeTools == 0 || out.CatalogTools == 0 {
		t.Fatalf("empty tool inventory: %+v", out)
	}
	for _, key := range out.MissingRuntime {
		if key == "report_finding" {
			t.Fatalf("report_finding reported missing from runtime: %+v", out.MissingRuntime)
		}
	}
}
