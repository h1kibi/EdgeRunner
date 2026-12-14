package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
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

	rec, cidrs := call(http.MethodPut, `{"cidrs":["10.0.0.0/8","10.0.0.0/8"],"reason":"initial scope"}`)
	if rec.Code != http.StatusOK || len(cidrs) != 1 || cidrs[0] != "10.0.0.0/8" {
		t.Fatalf("PUT status=%d cidrs=%v body=%s", rec.Code, cidrs, rec.Body.String())
	}
	rec, cidrs = call(http.MethodGet, "")
	if rec.Code != http.StatusOK || len(cidrs) != 1 || cidrs[0] != "10.0.0.0/8" {
		t.Fatalf("GET status=%d cidrs=%v body=%s", rec.Code, cidrs, rec.Body.String())
	}
	rec, _ = call(http.MethodPut, `{"cidrs":["not-a-cidr"],"reason":"invalid"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	_, cidrs = call(http.MethodGet, "")
	if len(cidrs) != 1 {
		t.Fatalf("invalid PUT changed stored CIDRs: %v", cidrs)
	}

	for _, body := range []string{
		`{}`,
		`null`,
		`{"cidrs":null}`,
		`{"cidrs":[null]}`,
		`{"cidrs":[" "]}`,
		`{"cidrs":{}}`,
		`{"cidrs":[],"cidrs":[]}`,
		`{"cidrs":[]}`,
		`{"cidrs":[],"reason":" "}`,
		`{"cidrs":[],"unknown":true}`,
		`{"cidrs":["10.1.0.0/16"`,
		`{"cidrs":[]} {"cidrs":[]}`,
		`{"cidrs":[]} trailing`,
	} {
		if rec, _ := call(http.MethodPut, body); rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT %q: status=%d body=%s", body, rec.Code, rec.Body.String())
		}
		if rec, cidrs := call(http.MethodGet, ""); rec.Code != http.StatusOK || len(cidrs) != 1 || cidrs[0] != "10.0.0.0/8" {
			t.Fatalf("PUT %q changed stored scope: status=%d cidrs=%v", body, rec.Code, cidrs)
		}
	}
	if rec, _ := call(http.MethodPut, `{"cidrs":[],"reason":"oversized"}`+strings.Repeat(" ", maxAuthorizedCIDRsBody)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec, cidrs := call(http.MethodGet, ""); rec.Code != http.StatusOK || len(cidrs) != 1 || cidrs[0] != "10.0.0.0/8" {
		t.Fatalf("oversized PUT changed stored scope: status=%d cidrs=%v", rec.Code, cidrs)
	}
	if rec, _ := call(http.MethodPut, `{"cidrs":[],"reason":"explicit clear"}`); rec.Code != http.StatusOK {
		t.Fatalf("explicit clear status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec, cidrs := call(http.MethodGet, ""); rec.Code != http.StatusOK || cidrs == nil || len(cidrs) != 0 {
		t.Fatalf("explicit clear left scope: status=%d cidrs=%v", rec.Code, cidrs)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	changes, err := m.PG().ListTaskPolicyChanges(taskID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 {
		t.Fatalf("policy changes = %d, want 2 (initial set + clear)", len(changes))
	}
	if changes[0].Reason != "explicit clear" || changes[0].Operator == "" ||
		len(changes[0].Before) != 1 || len(changes[0].After) != 0 {
		t.Fatalf("clear change = %+v", changes[0])
	}
	if changes[1].Reason != "initial scope" || len(changes[1].Before) != 0 || len(changes[1].After) != 1 {
		t.Fatalf("initial change = %+v", changes[1])
	}
}

func TestCreateTaskCarriesAuthorizedCIDRs(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{ctx: ctx, m: m, engine: NewEngine(m), taskAgents: map[string]*taskAgentBundle{}}
	body := `{"description":"envelope via create","goal":"scope","engagement_type":"benchmark","authorized_cidrs":["10.0.0.0/8","10.0.0.0/8"]}`
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.createTask(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("create response = %s (%v)", rec.Body.String(), err)
	}
	defer func() {
		drain, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = s.waitTaskQuiescent(drain, created.ID)
		_, _ = m.DeleteTask(created.ID, DeleteTaskOptions{})
	}()
	taskID, _ := strconv.ParseInt(created.ID, 10, 64)
	cidrs, err := m.PG().ListTaskAuthorizedCIDRs(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cidrs) != 1 || cidrs[0].String() != "10.0.0.0/8" {
		t.Fatalf("created envelope = %v", cidrs)
	}

	bad := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"description":"bad","goal":"scope","engagement_type":"benchmark","authorized_cidrs":["not-a-cidr"]}`))
	badRec := httptest.NewRecorder()
	s.createTask(badRec, bad)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid envelope status=%d body=%s", badRec.Code, badRec.Body.String())
	}
}

func TestInsertAssetsViaPivotBindsFoothold(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTask("via pivot insert", "scope", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	assetID, err := m.PG().Assets().UpsertRootDomain(db.UpsertRootDomainReq{
		Domain: fmt.Sprintf("via-pivot-%d.example", taskID), TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PG().UpsertTaskFoothold(db.TaskFoothold{
		TaskID: taskID, AssetID: assetID, Kind: "ssh", PivotName: "via-api",
		InternalNICs: []db.InternalNIC{{CIDR: "172.20.0.2/32", Source: "probed"}},
	}); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	body := fmt.Sprintf(`{"task_id":%d,"assets":[{"type":"ip","ip":"172.20.0.2","via_pivot":"via-api"}]}`, taskID)
	req := httptest.NewRequest(http.MethodPost, "/api/assets", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.insertAssets(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("insert status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Results []struct {
			ID int64 `json:"id"`
		} `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Results) != 1 {
		t.Fatalf("insert response = %s (%v)", rec.Body.String(), err)
	}
	rows, err := m.PG().Assets().GetByIDs([]int64{got.Results[0].ID})
	if err != nil || len(rows) != 1 {
		t.Fatalf("asset = %+v, %v", rows, err)
	}
	if rows[0].ViaFootholdID == nil || strings.TrimSpace(rows[0].NetworkZone) == "" ||
		!strings.Contains(rows[0].NetworkZone, ":via:fh:") {
		t.Fatalf("asset not bound to foothold: %+v", rows[0])
	}
}
