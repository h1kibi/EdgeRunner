package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTaskAuthorizedCIDRsHTTP(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTask("authorized cidrs http", "scope", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	s := &Server{m: m}
	call := func(method, body string) (*httptest.ResponseRecorder, []string) {
		req := httptest.NewRequest(method, "/api/tasks/"+task.ID+"/authorized-cidrs", strings.NewReader(body))
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		if method == http.MethodPut {
			s.setTaskAuthorizedCIDRs(rec, req)
		} else {
			s.taskAuthorizedCIDRs(rec, req)
		}
		var payload struct {
			CIDRs []string `json:"cidrs"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &payload)
		return rec, payload.CIDRs
	}

	rec, cidrs := call(http.MethodPut, `{"cidrs":["10.0.0.0/8","10.0.0.0/8"]}`)
	if rec.Code != http.StatusOK || len(cidrs) != 1 || cidrs[0] != "10.0.0.0/8" {
		t.Fatalf("PUT status=%d cidrs=%v body=%s", rec.Code, cidrs, rec.Body.String())
	}
	rec, cidrs = call(http.MethodGet, "")
	if rec.Code != http.StatusOK || len(cidrs) != 1 || cidrs[0] != "10.0.0.0/8" {
		t.Fatalf("GET status=%d cidrs=%v body=%s", rec.Code, cidrs, rec.Body.String())
	}
	rec, _ = call(http.MethodPut, `{"cidrs":["not-a-cidr"]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	_, cidrs = call(http.MethodGet, "")
	if len(cidrs) != 1 {
		t.Fatalf("invalid PUT changed stored CIDRs: %v", cidrs)
	}
}
