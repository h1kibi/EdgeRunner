package agent

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func matrixCredential(id int64, endpoint, protocol, health string) db.TaskCredential {
	return db.TaskCredential{
		ID: id, TaskID: 7, Role: "user", Kind: "password", Username: "alice",
		Endpoint: endpoint, Protocol: protocol, Health: health,
	}
}

func TestCredentialMatrixSynthesizesUntestedCells(t *testing.T) {
	now := time.Now().UTC()
	svc := &attemptRecordingService{fakeCredentialService: newFakeCredentialService()}
	svc.items[1] = db.TaskCredential{
		ID: 1, TaskID: 7, Role: "user", Kind: "password", Username: "alice",
		Endpoint: "10.1.0.5:22", Protocol: "ssh", Health: "unknown",
		CreatedAt: now.Add(-2 * time.Hour),
	}
	svc.items[2] = matrixCredential(2, "", "", "unknown")
	ts := &ToolSet{taskID: 7, creds: svc, credentialAttemptLimit: 4}

	matrix := ts.credentialMatrix(10)
	if matrix.Total != 2 || matrix.Untested != 1 || matrix.Counts[db.AttemptNeedsReview] != 1 {
		t.Fatalf("matrix = %+v", matrix)
	}
	byID := map[int64]CredentialMatrixCell{}
	for _, cell := range matrix.Cells {
		byID[cell.CredentialID] = cell
	}
	known := byID[1]
	if known.Status != db.AttemptNeedsReview || known.Target != "10.1.0.5:22" ||
		known.AttemptLimit != 4 || known.RemainingTries != 4 {
		t.Fatalf("known target cell = %+v", known)
	}
	if known.UntestedAgeSecs < 7000 || !known.NeedsReview || !strings.Contains(known.ReviewReason, "人工复核") {
		t.Fatalf("overdue credential was not flagged for review: %+v", known)
	}
	unknown := byID[2]
	if unknown.Target != "" || !unknown.NeedsReview || unknown.ReviewReason != "缺少可验证目标" {
		t.Fatalf("missing target cell = %+v", unknown)
	}
}

func TestCredentialReviewAtOneHour(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		createdAt time.Time
		status    string
		want      bool
	}{
		{"before deadline", now.Add(-time.Hour + time.Second), db.AttemptUntested, false},
		{"at deadline", now.Add(-time.Hour), db.AttemptUntested, true},
		{"already verified", now.Add(-time.Hour), db.AttemptOK, false},
		{"unknown registration time", time.Time{}, db.AttemptUntested, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			review, reason := credentialNeedsReview(db.TaskCredential{CreatedAt: tc.createdAt}, tc.status, now)
			if review != tc.want || (reason != "") != tc.want {
				t.Fatalf("review = %t (%q), want %t", review, reason, tc.want)
			}
		})
	}
}

func TestCredentialMatrixStatusCountsRemainingAndSorting(t *testing.T) {
	ts := time.Now().UTC()
	verified := ts.Add(-30 * time.Minute)
	svc := &attemptRecordingService{fakeCredentialService: newFakeCredentialService()}
	svc.items[1] = func() db.TaskCredential {
		c := matrixCredential(1, "", "", "ok")
		c.LastVerifiedAt = &verified
		return c
	}()
	svc.items[2] = matrixCredential(2, "", "", "locked")
	svc.items[3] = matrixCredential(3, "", "", "failed")
	past := ts.Add(-time.Hour)
	svc.items[3] = func() db.TaskCredential {
		c := svc.items[3]
		c.CooldownUntil = &past
		return c
	}()
	svc.items[4] = matrixCredential(4, "10.0.0.6:6379", "redis", "unknown")
	svc.attempts = []db.CredentialAttempt{
		{CredentialID: 1, TargetHost: "10.0.0.1", TargetPort: 22, Protocol: "ssh", Status: db.AttemptOK, AttemptCount: 1, UpdatedAt: ts.Add(-3 * time.Minute)},
		{CredentialID: 1, TargetHost: "10.0.0.2", TargetPort: 22, Protocol: "ssh", Status: db.AttemptFail, AttemptCount: 5, UpdatedAt: ts.Add(-2 * time.Minute)},
		{CredentialID: 1, TargetHost: "10.0.0.3", TargetPort: 22, Protocol: "ssh", Status: db.AttemptLocked, AttemptCount: 2, UpdatedAt: ts.Add(-4 * time.Minute)},
		{CredentialID: 2, TargetHost: "10.0.0.4", TargetPort: 5432, Protocol: "postgres", Status: db.AttemptNetErr, AttemptCount: 1, UpdatedAt: ts.Add(-1 * time.Minute)},
		{CredentialID: 3, TargetHost: "10.0.0.5", TargetPort: 3306, Protocol: "mysql", Status: db.AttemptNetErr, AttemptCount: 1, UpdatedAt: ts.Add(-5 * time.Minute)},
	}
	tsx := &ToolSet{taskID: 7, creds: svc, credentialAttemptLimit: 5}

	matrix := tsx.credentialMatrix(10)
	if matrix.Total != 6 || matrix.Untested != 1 || matrix.AuthOK != 1 || matrix.Failed != 1 ||
		matrix.Locked != 2 || matrix.NetErr != 1 {
		t.Fatalf("counts = %+v", matrix)
	}
	if matrix.NeedsReview != 3 {
		t.Fatalf("needs_review = %d, matrix=%+v", matrix.NeedsReview, matrix)
	}
	wantOrder := []string{db.AttemptUntested, db.AttemptNetErr, db.AttemptOK, db.AttemptLocked, db.AttemptLocked, db.AttemptFail}
	for i, want := range wantOrder {
		if matrix.Cells[i].Status != want {
			t.Fatalf("cell %d status = %q, want %q (order=%+v)", i, matrix.Cells[i].Status, want, matrix.Cells)
		}
	}
	for _, cell := range matrix.Cells {
		switch {
		case cell.CredentialID == 1 && cell.Status == db.AttemptOK:
			if cell.RemainingTries != 4 || cell.LastVerifiedAt == nil {
				t.Fatalf("auth_ok cell = %+v", cell)
			}
		case cell.CredentialID == 1 && cell.Status == db.AttemptFail:
			if cell.RemainingTries != 0 || cell.NeedsReview {
				t.Fatalf("auth_fail cell = %+v", cell)
			}
		case cell.CredentialID == 2:
			if cell.Status != db.AttemptLocked || !cell.NeedsReview || cell.RemainingTries != 0 {
				t.Fatalf("health locked cell = %+v", cell)
			}
		case cell.CredentialID == 3:
			if !cell.NeedsReview || cell.ReviewReason == "" {
				t.Fatalf("failed health cell = %+v", cell)
			}
		}
	}

	truncated := tsx.credentialMatrix(2)
	if len(truncated.Cells) != 2 {
		t.Fatalf("truncated cells = %d", len(truncated.Cells))
	}
	if truncated.Total != 6 || truncated.Counts[db.AttemptFail] != 1 {
		t.Fatalf("truncation changed counts: %+v", truncated)
	}
}

func TestCredentialMatrixReportsUnknownAndErrorKinds(t *testing.T) {
	svc := &attemptRecordingService{fakeCredentialService: newFakeCredentialService()}
	svc.items[1] = matrixCredential(1, "", "", "unknown")
	svc.attempts = []db.CredentialAttempt{
		{CredentialID: 1, TargetHost: "10.2.0.1", TargetPort: 443, Protocol: "https",
			Identity: "alice", Status: db.AttemptUnknown, ErrorKind: db.AttemptErrorTargetDenied, AttemptCount: 1},
		{CredentialID: 1, TargetHost: "10.2.0.1", TargetPort: 443, Protocol: "https",
			Identity: "alice@corp.example", Status: db.AttemptNetErr, ErrorKind: db.AttemptErrorTransport, AttemptCount: 2},
	}
	ts := &ToolSet{taskID: 7, creds: svc, credentialAttemptLimit: 5}
	matrix := ts.credentialMatrix(10)
	if matrix.Unknown != 1 || matrix.NetErr != 1 || matrix.AuthOK != 0 || matrix.Failed != 0 {
		t.Fatalf("status counts = %+v", matrix)
	}
	if matrix.ErrorKinds[db.AttemptErrorTargetDenied] != 1 || matrix.ErrorKinds[db.AttemptErrorTransport] != 1 {
		t.Fatalf("error-kind counts = %+v", matrix.ErrorKinds)
	}
	if matrix.NeedsReview != 1 {
		t.Fatalf("unknown cell must need review: %+v", matrix)
	}
	byIdentity := map[string]CredentialMatrixCell{}
	for _, cell := range matrix.Cells {
		byIdentity[cell.Identity] = cell
	}
	unknown := byIdentity["alice"]
	if unknown.Status != db.AttemptUnknown || unknown.ErrorKind != db.AttemptErrorTargetDenied ||
		unknown.AttemptCount != 1 || unknown.RemainingTries != 4 || !unknown.NeedsReview {
		t.Fatalf("unknown cell = %+v", unknown)
	}
	if _, ok := byIdentity["alice@corp.example"]; !ok {
		t.Fatalf("identity domain lost: %+v", matrix.Cells)
	}
	summary := ts.compactCredentialMatrix(matrix, 10)
	if summary["auth_unknown"] != 1 {
		t.Fatalf("summary auth_unknown = %v", summary["auth_unknown"])
	}
	kinds, _ := summary["error_kinds"].(map[string]int)
	if kinds[db.AttemptErrorTargetDenied] != 1 {
		t.Fatalf("summary error kinds = %+v", summary["error_kinds"])
	}
}

func TestCredentialMatrixCooldownOverridesAuthOK(t *testing.T) {
	now := time.Now().UTC()
	future := now.Add(20 * time.Minute)
	verified := now.Add(-time.Hour)
	svc := &attemptRecordingService{fakeCredentialService: newFakeCredentialService()}
	cred := matrixCredential(9, "", "", "ok")
	cred.CooldownUntil = &future
	cred.LastVerifiedAt = &verified
	svc.items[9] = cred
	svc.attempts = []db.CredentialAttempt{{
		CredentialID: 9, TargetHost: "10.0.0.9", TargetPort: 22, Protocol: "ssh",
		Status: db.AttemptOK, AttemptCount: 1,
	}}
	ts := &ToolSet{taskID: 7, creds: svc, credentialAttemptLimit: 5}
	matrix := ts.credentialMatrix(10)
	if matrix.Locked != 1 || matrix.AuthOK != 0 {
		t.Fatalf("cooldown counts = %+v", matrix)
	}
	cell := matrix.Cells[0]
	if cell.Status != db.AttemptLocked || !cell.NeedsReview || cell.LastVerifiedAt == nil || cell.RemainingTries != 0 {
		t.Fatalf("cooldown cell = %+v", cell)
	}
}

func TestCredentialMatrixNetworkZoneAndToolRedaction(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("credential matrix zone", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.33.0.7", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	svc := &attemptRecordingService{fakeCredentialService: newFakeCredentialService()}
	const hintCanary = "hint-canary-credential-matrix"
	cred := matrixCredential(1, "", "", "ok")
	cred.SecretHint = hintCanary
	svc.items[1] = cred
	svc.attempts = []db.CredentialAttempt{{
		CredentialID: 1, TargetHost: "10.33.0.7", TargetPort: 22, Protocol: "ssh",
		Status: db.AttemptOK, AttemptCount: 1,
	}}
	ts := newLedgerToolSet(t, d, task)
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(5)

	cell := ts.credentialMatrix(10).Cells[0]
	wantZone := "task:" + strconv.FormatInt(task.ID, 10) + ":direct"
	if cell.NetworkZone != wantZone {
		t.Fatalf("network zone = %q, want %q", cell.NetworkZone, wantZone)
	}

	res, err := ts.credentialMatrixTool().Call(t.Context(), json.RawMessage(`{"limit":30}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("credential_matrix failed: err=%v result=%s", err, res.Flatten())
	}
	if strings.Contains(res.Flatten(), hintCanary) || strings.Contains(res.Flatten(), "secret_hint") {
		t.Fatalf("credential matrix leaked secret hint: %s", res.Flatten())
	}
	var out struct {
		Summary map[string]any         `json:"summary"`
		Cells   []CredentialMatrixCell `json:"cells"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Cells) != 1 || out.Summary["total"] != float64(1) {
		t.Fatalf("tool output = %+v", out)
	}
}

func TestCredentialMatrixToolLimitAndRegistration(t *testing.T) {
	svc := &attemptRecordingService{fakeCredentialService: newFakeCredentialService()}
	for i := 1; i <= 120; i++ {
		svc.items[int64(i)] = matrixCredential(int64(i), "10.9.0.1:22", "ssh", "unknown")
	}
	ts := &ToolSet{taskID: 7, creds: svc, credentialAttemptLimit: 5}
	found := false
	for _, tool := range ts.IntranetTools() {
		if tool.Name() == "credential_matrix" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("credential_matrix missing from IntranetTools")
	}
	res, err := ts.credentialMatrixTool().Call(t.Context(), json.RawMessage(`{"limit":500}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("credential_matrix failed: %v %s", err, res.Flatten())
	}
	var out struct {
		Cells []CredentialMatrixCell `json:"cells"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Cells) != 100 {
		t.Fatalf("tool limit = %d, want 100", len(out.Cells))
	}
}

func TestPlannerOverviewIncludesCredentialMatrix(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("credential matrix overview", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	svc := &attemptRecordingService{fakeCredentialService: newFakeCredentialService()}
	svc.items[1] = matrixCredential(1, "10.9.0.1:22", "ssh", "unknown")
	ts := newLedgerToolSet(t, d, task)
	ts.SetCredentialService(svc)
	if _, ok := ts.plannerOverviewData()["credential_matrix"]; !ok {
		t.Fatalf("planner overview missing credential_matrix: %#v", ts.plannerOverviewData())
	}
	raw, err := json.Marshal(ts.plannerOverviewData())
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > plannerOverviewMaxBytes {
		t.Fatalf("planner overview = %d bytes, budget = %d", len(raw), plannerOverviewMaxBytes)
	}
}
