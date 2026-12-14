package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestCreateTaskEngagementReadOnlyByBoundary(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &Server{ctx: ctx, m: m, engine: NewEngine(m), taskAgents: map[string]*taskAgentBundle{}}

	create := func(body string) TaskDTO {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.createTask(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
		}
		var dto TaskDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			drain, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			_ = s.waitTaskQuiescent(drain, dto.ID)
			_, _ = m.DeleteTask(dto.ID, DeleteTaskOptions{})
		})
		return dto
	}

	readOnly := create(`{"description":"src no scope","goal":"fixture","engagement_type":"src"}`)
	if readOnly.EngagementType != db.EngagementSRC || !readOnly.ReadOnly || readOnly.ReadOnlyReason == "" {
		t.Fatalf("src no scope dto = %+v", readOnly)
	}
	if readOnly.ProgramProfile.ScopeConfigured() {
		t.Fatalf("src no scope profile = %+v", readOnly.ProgramProfile)
	}
	// An explicit envelope lifts read-only mode on the live task, not only in the DB.
	live, ok := m.Task(readOnly.ID)
	if !ok || live == nil {
		t.Fatalf("live task %s missing", readOnly.ID)
	}
	put := httptest.NewRequest(http.MethodPut, "/api/tasks/"+readOnly.ID+"/authorized-cidrs",
		strings.NewReader(`{"cidrs":["10.9.0.0/16"],"reason":"customer authorized"}`))
	put.SetPathValue("id", readOnly.ID)
	putRec := httptest.NewRecorder()
	s.setTaskAuthorizedCIDRs(putRec, put)
	if putRec.Code != http.StatusOK {
		t.Fatalf("authorize status=%d body=%s", putRec.Code, putRec.Body.String())
	}
	if live.ReadOnly || live.ReadOnlyReason != "" {
		t.Fatalf("live task stayed read-only after the envelope was added: %+v", live)
	}

	withCIDR := create(`{"description":"src cidr","goal":"fixture","engagement_type":"src","authorized_cidrs":["10.0.0.0/8"]}`)
	if withCIDR.EngagementType != db.EngagementSRC || withCIDR.ReadOnly {
		t.Fatalf("src with CIDR dto = %+v", withCIDR)
	}

	companyName := fmt.Sprintf("engagement-api-%d", time.Now().UnixNano())
	companyID, _, _, _, _, err := m.pg.Companies().CreateCompanyWithScope(companyName, "", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.Companies().DeleteCompany(companyID)
	withCompany := create(fmt.Sprintf(`{"description":"src company","goal":"fixture","engagement_type":"src","company_ids":[%d]}`, companyID))
	if withCompany.EngagementType != db.EngagementSRC || withCompany.ReadOnly {
		t.Fatalf("src with company dto = %+v", withCompany)
	}

	benchmark := create(`{"description":"benchmark","goal":"fixture","engagement_type":"benchmark"}`)
	if benchmark.EngagementType != db.EngagementBenchmark || benchmark.ReadOnly || !benchmark.ProgramProfile.IsEmpty() {
		t.Fatalf("benchmark dto = %+v", benchmark)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"description":"bad","goal":"fixture","engagement_type":"unknown"}`))
	rec := httptest.NewRecorder()
	s.createTask(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown engagement status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Omitting the type must not silently create an unrestricted benchmark task.
	implicit := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"description":"implicit benchmark","goal":"fixture"}`))
	implicitRec := httptest.NewRecorder()
	s.createTask(implicitRec, implicit)
	if implicitRec.Code != http.StatusBadRequest {
		t.Fatalf("omitted engagement type status=%d body=%s", implicitRec.Code, implicitRec.Body.String())
	}
	var created int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM tasks WHERE description='implicit benchmark'`).Scan(&created); err != nil {
		t.Fatal(err)
	}
	if created != 0 {
		t.Fatalf("omitted engagement type created %d tasks", created)
	}
}
