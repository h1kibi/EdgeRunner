package agent

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type attemptRecordingService struct {
	*fakeCredentialService
	attempts []db.CredentialAttempt
	status   string
	detail   string
}

func (s *attemptRecordingService) RecordCredentialOutcome(_ int64, _ int64, _ string, _ int, _ string, status, detail string, _ time.Time) error {
	s.status = status
	s.detail = detail
	return nil
}

func (s *attemptRecordingService) ListCredentialAttempts(int64, int) ([]db.CredentialAttempt, error) {
	return s.attempts, nil
}

type zoneRecordingService struct {
	*fakeCredentialService
	zone   string
	status string
}

func (s *zoneRecordingService) RecordCredentialOutcomeInZone(_ int64, _ int64, _ string, _ int, _, zone, status, _ string, _ time.Time) error {
	s.zone, s.status = zone, status
	return nil
}

func TestRecordCredentialOutcomeUsesExplicitZone(t *testing.T) {
	svc := &zoneRecordingService{fakeCredentialService: newFakeCredentialService()}
	ts := &ToolSet{taskID: 7, creds: svc}
	ts.recordCredentialOutcomeInZone(3, "10.0.0.5", 22, "ssh", "task:7:via:fh:2", db.AttemptOK, "")
	if svc.zone != "task:7:via:fh:2" || svc.status != db.AttemptOK {
		t.Fatalf("zone writeback = %q/%q", svc.zone, svc.status)
	}
	ts.recordCredentialOutcome(3, "10.0.0.5", 22, "ssh", db.AttemptNetErr, "timeout")
	if svc.zone != "" || svc.status != db.AttemptNetErr {
		t.Fatalf("legacy writeback zone = %q/%q", svc.zone, svc.status)
	}
}

func TestClassifySSHFailure(t *testing.T) {
	cases := []struct {
		message string
		status  string
	}{
		{"ssh: unable to authenticate, attempted methods [none password], no supported methods remain", db.AttemptFail},
		{"ssh: unable to authenticate, attempted methods [none password]", db.AttemptFail},
		{"Permission denied (publickey,password)", db.AttemptFail},
		{"i/o timeout", db.AttemptNetErr},
		{"context deadline exceeded", db.AttemptNetErr},
		{"connection refused", db.AttemptNetErr},
	}
	for _, tc := range cases {
		status, detail := classifySSHFailure(errors.New(tc.message))
		if status != tc.status || detail == "" {
			t.Fatalf("classifySSHFailure(%q)=%q/%q want %q", tc.message, status, detail, tc.status)
		}
	}
	if status, _ := classifySSHFailureWithMethods(errors.New("unable to authenticate"), []string{"publickey"}, true, false); status != db.AttemptMethodUnsupported {
		t.Fatalf("password on publickey-only server = %q", status)
	}
	if status, _ := classifySSHFailureWithMethods(errors.New("unable to authenticate"), []string{"password"}, true, false); status != db.AttemptFail {
		t.Fatalf("wrong password on password server = %q", status)
	}
	if status, _ := classifySSHFailureWithMethods(errors.New("unable to authenticate"), []string{"publickey"}, false, true); status != db.AttemptFail {
		t.Fatalf("key attempt = %q", status)
	}
}

func TestRecordCredentialOutcomeKeepsTransportOutOfBreaker(t *testing.T) {
	// Without a matrix-capable store the helper falls back to health updates.
	fallback := newFakeCredentialService()
	ts := &ToolSet{taskID: 7, creds: fallback}
	ts.recordCredentialOutcome(3, "10.0.0.5", 5432, "postgres", db.AttemptNetErr, "dial tcp: i/o timeout")
	if len(fallback.results) != 0 {
		t.Fatalf("transport error reached RecordResult: %v", fallback.results)
	}
	ts.recordCredentialOutcome(3, "10.0.0.5", 5432, "postgres", db.AttemptOK, "")
	if len(fallback.results) != 1 || fallback.results[0] != "ok" {
		t.Fatalf("auth success not mirrored in fallback: %v", fallback.results)
	}

	// With a matrix-capable store the DB owns both the cell and the health
	// decision; the tool layer must not duplicate the write.
	recorder := &attemptRecordingService{fakeCredentialService: newFakeCredentialService()}
	ts = &ToolSet{taskID: 7, creds: recorder}
	ts.recordCredentialOutcome(3, "10.0.0.5", 5432, "postgres", db.AttemptNetErr, "dial tcp: i/o timeout")
	if recorder.status != db.AttemptNetErr || recorder.detail == "" {
		t.Fatalf("transport outcome not delegated: %+v", recorder)
	}
	if len(recorder.results) != 0 {
		t.Fatalf("delegated outcome double-wrote health: %v", recorder.results)
	}
}

func TestRecordCredentialOutcomeWritesAuthOKFact(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("auth progress", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assetID, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.44.0.7", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	intent, err := store.AddIntent(map[string]any{"summary": "auth"}, 0, []int64{assetID}, "worker")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetCredentialService(newFakeCredentialService())
	ts.SetOwnerNode(intent)
	ts.recordCredentialOutcome(1, "10.44.0.7", 5432, "postgres", db.AttemptOK, "")
	facts, err := store.ListByKind(db.KindFact, 10)
	if err != nil {
		t.Fatal(err)
	}
	var authFact *db.Node
	for _, fact := range facts {
		if db.ParseFactPayload(fact.Payload).ProgressEvent == "auth_ok" {
			authFact = fact
			break
		}
	}
	if authFact == nil {
		t.Fatalf("auth_ok fact missing: %+v", facts)
	}
	anchors, err := store.AssetIDsForNodes([]int64{authFact.ID})
	if err != nil {
		t.Fatal(err)
	}
	if !containsAssetID(anchors[authFact.ID], assetID) {
		t.Fatalf("auth fact anchors = %v, want %d", anchors[authFact.ID], assetID)
	}
}

func findAuthOKFact(t *testing.T, store *db.ExplorationStore) *db.Node {
	t.Helper()
	facts, err := store.ListByKind(db.KindFact, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range facts {
		if db.ParseFactPayload(fact.Payload).ProgressEvent == "auth_ok" {
			return fact
		}
	}
	t.Fatalf("auth_ok fact missing: %+v", facts)
	return nil
}

func authProgressToolSet(t *testing.T, task *db.Task, d *db.DB) (*ToolSet, *db.ExplorationStore) {
	t.Helper()
	store := d.Exploration(task.ExplorationID)
	intent, err := store.AddIntent(map[string]any{"summary": "auth"}, 0, nil, "worker")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetCredentialService(newFakeCredentialService())
	ts.SetOwnerNode(intent)
	return ts, store
}

func TestAuthOKFactCarriesCredentialObservationContext(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("auth progress credential", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	cred, err := d.UpsertTaskCredential(db.TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: "ops",
		SecretCipher: []byte{1}, SecretHash: "auth-progress-hash",
		Endpoint: "10.44.0.7", Protocol: "ssh",
	})
	if err != nil {
		t.Fatal(err)
	}
	ts, store := authProgressToolSet(t, task, d)
	ts.recordCredentialOutcome(cred.ID, "10.44.0.7", 5432, "postgres", db.AttemptOK, "")

	ctx := db.ObservationContextOf(findAuthOKFact(t, store))
	if ctx.Target != "10.44.0.7" || ctx.Identity != "credential:"+strconv.FormatInt(cred.ID, 10) ||
		ctx.Channel != "postgres" || ctx.Action != "authenticate" ||
		ctx.ResultKind != db.ObservationResultSuccess {
		t.Fatalf("auth_ok observation context = %+v", ctx)
	}

	if _, err := d.UpsertTaskCredential(db.TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: "ops",
		SecretCipher: []byte{2}, SecretHash: "rotated-hash",
		Endpoint: "10.44.0.7", Protocol: "ssh",
	}); err != nil {
		t.Fatal(err)
	}
	state, reason, _ := db.ReviewState(findAuthOKFact(t, store))
	if state != db.ObservationReviewNeedsReview || !strings.Contains(reason, "轮换") {
		t.Fatalf("rotated auth_ok state=%q reason=%q", state, reason)
	}
}

func TestTargetClosureMarksAuthOKFact(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("auth progress closure", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	cred, err := d.UpsertTaskCredential(db.TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: "ops",
		SecretCipher: []byte{1}, SecretHash: "closure-hash",
		Endpoint: "10.44.0.8", Protocol: "ssh",
	})
	if err != nil {
		t.Fatal(err)
	}
	ts, store := authProgressToolSet(t, task, d)
	ts.recordCredentialOutcome(cred.ID, "10.44.0.8", 22, "ssh", db.AttemptOK, "")
	if ctx := db.ObservationContextOf(findAuthOKFact(t, store)); ctx.Target != "10.44.0.8" {
		t.Fatalf("auth_ok target = %q, want normalized host", ctx.Target)
	}

	if err := ts.applyTargetClosure(map[string]any{
		"progress_event": "target_closed", "target_host": "10.44.0.8",
		"summary": "目标已完成",
	}, 0); err != nil {
		t.Fatal(err)
	}
	state, reason, _ := db.ReviewState(findAuthOKFact(t, store))
	if state != db.ObservationReviewNeedsReview || !strings.Contains(reason, "收口") {
		t.Fatalf("closed-target auth_ok state=%q reason=%q", state, reason)
	}
}

func TestCredentialMatrixPendingFiltersAuthNoise(t *testing.T) {
	svc := &attemptRecordingService{fakeCredentialService: newFakeCredentialService(), attempts: []db.CredentialAttempt{
		{ID: 1, CredentialID: 4, TargetHost: "10.0.0.6", TargetPort: 22, Protocol: "ssh", Status: db.AttemptFail, AttemptCount: 2, LastError: "SSH 认证失败"},
		{ID: 2, CredentialID: 5, TargetHost: "10.0.0.5", TargetPort: 5432, Protocol: "postgres", Status: db.AttemptNetErr, AttemptCount: 1, LastError: "连接或查询超时"},
		{ID: 3, CredentialID: 6, TargetHost: "10.0.0.7", TargetPort: 3306, Protocol: "mysql", Status: db.AttemptOK, AttemptCount: 1},
	}}
	ts := &ToolSet{taskID: 7, creds: svc}
	pending := ts.credentialMatrixPending(5)
	if len(pending) != 2 {
		t.Fatalf("pending = %+v", pending)
	}
	if pending[0]["target"] != "10.0.0.5:5432" || pending[0]["status"] != db.AttemptNetErr {
		t.Fatalf("first pending = %+v", pending[0])
	}
	if pending[1]["credential_id"] != int64(6) || pending[1]["protocol"] != "mysql" {
		t.Fatalf("second pending = %+v", pending[1])
	}
}
