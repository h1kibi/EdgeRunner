package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
)

// The platform opens the default loopback verification endpoint, but an
// operator block rule on that address must still stop the check.
func TestSessionEgressLoopbackStillLoadsBlockRules(t *testing.T) {
	block := []db.AssetInterceptRule{{Action: "block", Enabled: true, Kind: "exact_ip", Pattern: "127.0.0.1"}}
	allow := []db.AssetInterceptRule{{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "10.9.9.9"}}
	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		return block, allow, nil
	})
	guard.SetResolver(func(_ context.Context, host string) ([]net.IP, error) {
		if host != "verify.local" {
			return nil, errors.New("unexpected host")
		}
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	})
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetEgressGuard(guard)
	sess := &pivot.Session{Name: "pf", StartedAt: time.Unix(1_700_000_000, 0)}
	_, err := ts.checkSessionEgress(context.Background(), sess, "verify.local", 80, "", true)
	if err == nil || !strings.Contains(err.Error(), "命中资产拦截规则") {
		t.Fatalf("loopback verification skipped the block rule: %v", err)
	}
}

// Only the allow list is skipped for the platform loopback endpoint. A session
// must open even when the operator allow list names other hosts.
func TestSessionEgressLoopbackSkipsAllowList(t *testing.T) {
	allow := []db.AssetInterceptRule{{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: "10.9.9.9"}}
	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		return nil, allow, nil
	})
	guard.SetResolver(func(_ context.Context, host string) ([]net.IP, error) {
		if host != "verify.local" {
			return nil, errors.New("unexpected host")
		}
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	})
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetEgressGuard(guard)
	sess := &pivot.Session{Name: "pf", StartedAt: time.Unix(1_700_000_000, 0)}
	if _, err := ts.checkSessionEgress(context.Background(), sess, "verify.local", 80, "", true); err != nil {
		t.Fatalf("platform loopback should skip only the allow list: %v", err)
	}
}

// A private key that cannot be parsed fails locally before any target
// connection, so the reserved authentication attempt is refunded.
func TestPivotOpenPrivateKeyParseFailureRefundsAttempt(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	svc := &reservingCredentialService{verifyCredentialService: &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}}
	credential, err := svc.StoreCandidate(1, db.TaskCredential{
		Role: "user", Kind: "ssh_key", Username: "root", Endpoint: "10.0.0.5:22", Protocol: "ssh",
	}, "-----BEGIN OPENSSH PRIVATE KEY-----\ninvalid\n-----END OPENSSH PRIVATE KEY-----")
	if err != nil {
		t.Fatal(err)
	}
	ts := pivotPolicyToolSet("10.0.0.5")
	ts.SetPivotManager(manager)
	ts.SetCredentialService(svc)
	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "bad-key", "mode": pivot.ModeSSH, "host": "10.0.0.5", "port": 22,
		"user": "root", "credential_id": credential.ID,
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "私钥失败") {
		t.Fatalf("invalid private key was not reported: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if svc.released != 1 || len(svc.settled) != 0 {
		t.Fatalf("pre-auth key failure released=%d settled=%+v, want one refund and no settlement", svc.released, svc.settled)
	}
	if _, ok := manager.Get("bad-key"); ok {
		t.Fatal("invalid private key left a session behind")
	}
}

type c2SettleFailingService struct {
	*controlCredentialService
	settleCalls int
}

func (s *c2SettleFailingService) RecordReservedCredentialOutcomeDetail(int64, int64, int64, string, string, string, time.Time, bool) error {
	s.settleCalls++
	return errors.New("ledger write failed")
}

// A live session whose authentication outcome cannot be recorded must be closed
// before the tool returns, so the pivot name and loopback listener are reusable.
func TestPivotOpenSettleFailureClosesSession(t *testing.T) {
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	manager.SetDriverFactory(func(pivot.Spec) (pivot.Driver, error) {
		return &verifyRecordingDriver{}, nil
	})
	svc := &c2SettleFailingService{controlCredentialService: &controlCredentialService{fakeCredentialService: newFakeCredentialService()}}
	credential, err := svc.StoreCandidate(1, db.TaskCredential{
		Role: "user", Kind: "password", Username: "root", Endpoint: "10.0.0.5:22", Protocol: "ssh",
	}, "secret")
	if err != nil {
		t.Fatal(err)
	}
	ts := pivotPolicyToolSet("10.0.0.5")
	ts.SetPivotManager(manager)
	ts.SetCredentialService(svc)
	res := callAgentTool(t, ts.pivotOpen(), map[string]any{
		"name": "settle", "mode": pivot.ModeSSH, "host": "10.0.0.5", "port": 22,
		"user": "root", "credential_id": credential.ID,
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "认证结果写入失败") {
		t.Fatalf("settlement failure was not reported: isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if svc.settleCalls != 1 {
		t.Fatalf("settlement calls = %d, want1", svc.settleCalls)
	}
	if _, ok := manager.Get("settle"); ok {
		t.Fatal("settlement failure left the session open")
	}
	if sessions := manager.List(); len(sessions) != 0 {
		t.Fatalf("settlement failure left sessions: %+v", sessions)
	}
}

type c2ListFailingCredentialService struct {
	*fakeCredentialService
}

func (s *c2ListFailingCredentialService) List(int64) ([]db.TaskCredential, error) {
	return nil, errors.New("credential ledger unavailable")
}

type c2AttemptFailingCredentialService struct {
	*fakeCredentialService
}

func (s *c2AttemptFailingCredentialService) ListCredentialAttempts(int64, int) ([]db.CredentialAttempt, error) {
	return nil, errors.New("attempt ledger unavailable")
}

// A failed ledger read must be distinguishable from an empty credential matrix,
// both in the compact planner block and in the credential_matrix tool output.
func TestCredentialMatrixQueryFailureIsReported(t *testing.T) {
	t.Run("credential list", func(t *testing.T) {
		svc := &c2ListFailingCredentialService{fakeCredentialService: newFakeCredentialService()}
		ts := &ToolSet{taskID: 7, creds: svc}
		matrix := ts.credentialMatrix(10)
		if matrix.QueryError() == nil {
			t.Fatal("credential list failure returned a matrix without an error")
		}
		block := ts.compactCredentialMatrix(matrix, 10)
		if block["status"] != "query_failed" || block["query"] != "credential_matrix" || block["error"] == "" {
			t.Fatalf("compact failure block = %#v", block)
		}
		res, err := ts.credentialMatrixTool().Call(context.Background(), json.RawMessage(`{"limit":30}`), nil)
		if err != nil || res.IsError {
			t.Fatalf("credential_matrix failed: err=%v result=%s", err, res.Flatten())
		}
		var out struct {
			Status string `json:"status"`
			Query  string `json:"query"`
		}
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatal(err)
		}
		if out.Status != "query_failed" || out.Query != "credential_matrix" {
			t.Fatalf("tool output = %+v", out)
		}
	})
	t.Run("attempt list", func(t *testing.T) {
		svc := &c2AttemptFailingCredentialService{fakeCredentialService: newFakeCredentialService()}
		svc.items[1] = matrixCredential(1, "10.0.0.5:22", "ssh", "ok")
		ts := &ToolSet{taskID: 7, creds: svc}
		matrix := ts.credentialMatrix(10)
		if matrix.QueryError() == nil || !strings.Contains(matrix.QueryError().Error(), "尝试记录") {
			t.Fatalf("attempt list failure = %v", matrix.QueryError())
		}
		block := ts.compactCredentialMatrix(matrix, 10)
		if block["status"] != "query_failed" || block["query"] != "credential_matrix" {
			t.Fatalf("compact failure block = %#v", block)
		}
	})
}
