package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
)

// reservingCredentialService reports an atomic reservation to the tool and
// records how each claim was settled.
type reservingCredentialService struct {
	*verifyCredentialService
	mu            sync.Mutex
	reservations  []db.CredentialCellKey
	reservationID int64
	released      int
	releaseErr    error
	settled       []reservedSettlement
}

type reservedSettlement struct {
	status  string
	consume bool
}

func (s *reservingCredentialService) ReserveCredentialAttempt(_ int64, _ int64, _ string, _ int, _ string, key db.CredentialCellKey, limit int) (db.CredentialAttemptReservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	used := s.used + len(s.reservations)
	if used >= limit {
		return db.CredentialAttemptReservation{Used: used, Limit: limit}, nil
	}
	s.reservations = append(s.reservations, key)
	s.reservationID++
	return db.CredentialAttemptReservation{
		Allowed: true, Used: used + 1, Limit: limit,
		Identity: key.Identity, NetworkZone: key.Zone,
		ReservationID: s.reservationID,
	}, nil
}

func (s *reservingCredentialService) ReleaseCredentialAttempt(int64, int64, int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.released++
	return s.releaseErr
}

func (s *reservingCredentialService) RecordReservedCredentialOutcomeDetail(_ int64, _ int64, _ int64, status, _, _ string, _ time.Time, consume bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settled = append(s.settled, reservedSettlement{status: status, consume: consume})
	return nil
}

func newReservingToolSet(t *testing.T, endpoint string) (*ToolSet, *reservingCredentialService, db.TaskCredential) {
	t.Helper()
	svc := &reservingCredentialService{verifyCredentialService: &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}}
	cred, err := svc.StoreCandidate(1, db.TaskCredential{
		Role: "web", Kind: "password", Username: "alice", Endpoint: endpoint, Protocol: "http",
	}, "s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(1)
	ts.loginEgressCheck = func(context.Context, string, string, int, string) error { return nil }
	return ts, svc, cred
}

// A dial failure happens before any credential is sent, so the reserved
// attempt is refunded instead of spending the authentication budget.
func TestCredentialVerifyRefundsPreAuthDialFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	ts, svc, cred := newReservingToolSet(t, "http://"+addr+"/login")

	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"credential_id":%d}`, cred.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("dial failure was reported as success: %s", res.Flatten())
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.reservations) != 1 {
		t.Fatalf("reservations = %+v, want one claim", svc.reservations)
	}
	if len(svc.settled) != 1 {
		t.Fatalf("settlements = %+v, want one", svc.settled)
	}
	if got := svc.settled[0]; got.status != db.AttemptNetErr || got.consume {
		t.Fatalf("pre-auth failure settled as %+v, want refunded %s", got, db.AttemptNetErr)
	}
	if svc.released != 0 {
		t.Fatalf("pre-auth failure released %d times, want a settled refund", svc.released)
	}
}

// An unknown response may have carried the credential, so its reservation is
// kept rather than refunded.
func TestCredentialVerifyKeepsUnknownResultReservation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	ts, svc, cred := newReservingToolSet(t, srv.URL+"/login")

	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"credential_id":%d}`, cred.ID)), nil)
	if err != nil || res.IsError {
		t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.settled) != 1 || svc.settled[0].status != db.AttemptUnknown || !svc.settled[0].consume {
		t.Fatalf("unknown result settlements = %+v", svc.settled)
	}
}

// A local egress refusal never sends the credential, so the reservation taken
// for the attempt is refunded instead of settled as a result.
func TestCredentialVerifyEgressRefusalReleasesReservation(t *testing.T) {
	svc := &reservingCredentialService{verifyCredentialService: &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}}
	cred, err := svc.StoreCandidate(1, db.TaskCredential{
		Role: "ssh", Kind: "password", Username: "root", Endpoint: "127.0.0.1:22", Protocol: "ssh",
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(5)

	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"credential_id":%d,"target":"192.0.2.10:22","protocol":"ssh"}`, cred.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "出站") {
		t.Fatalf("egress refusal missing: %s", res.Flatten())
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.reservations) != 1 || svc.released != 1 || len(svc.settled) != 0 {
		t.Fatalf("reservations=%d released=%d settled=%+v, want one refunded claim",
			len(svc.reservations), svc.released, svc.settled)
	}
}

// A failed refund must reach the tool result: the operator has to know that the
// reservation may still block the credential after its lease elapses.
func TestCredentialVerifyEgressRefusalReportsFailedRefund(t *testing.T) {
	svc := &reservingCredentialService{
		verifyCredentialService: &verifyCredentialService{fakeCredentialService: newFakeCredentialService()},
		releaseErr:              errors.New("ledger unavailable"),
	}
	cred, err := svc.StoreCandidate(1, db.TaskCredential{
		Role: "ssh", Kind: "password", Username: "root", Endpoint: "127.0.0.1:22", Protocol: "ssh",
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(5)

	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"credential_id":%d,"target":"192.0.2.10:22","protocol":"ssh"}`, cred.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "退回预留") ||
		!strings.Contains(res.Flatten(), "ledger unavailable") {
		t.Fatalf("failed refund was not reported: %s", res.Flatten())
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if svc.released != 1 {
		t.Fatalf("release attempts = %d, want one reported failure", svc.released)
	}
}

// A 2xx response that only sets a cookie proves nothing: rejected logins and
// pre-auth pages issue cookies too. The attempt counts conservatively as an
// unknown result and never marks the credential authenticated.
func TestCredentialVerifyHTTPCookieOnlyIsNotSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Set-Cookie", "sid=preauth; Path=/")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	ts, svc, cred := newReservingToolSet(t, srv.URL+"/login")

	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"credential_id":%d}`, cred.ID)), nil)
	if err != nil || res.IsError {
		t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), db.AttemptUnknown) || !strings.Contains(res.Flatten(), "unverified") {
		t.Fatalf("cookie-only 2xx was reported as authenticated: %s", res.Flatten())
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.settled) != 1 || svc.settled[0].status != db.AttemptUnknown || !svc.settled[0].consume {
		t.Fatalf("cookie-only settlements = %+v, want one counted unknown", svc.settled)
	}
}

// tokenStoreFailureService fails only the post-authentication token write, so
// the test can prove the reservation is still settled and counted.
type tokenStoreFailureService struct {
	*reservingCredentialService
}

func (s *tokenStoreFailureService) StoreCandidate(taskID int64, in db.TaskCredential, plaintext string) (db.TaskCredential, error) {
	if in.Kind == "token" {
		return db.TaskCredential{}, errors.New("vault unavailable")
	}
	return s.reservingCredentialService.StoreCandidate(taskID, in, plaintext)
}

// The target authenticated before the token could be stored locally. That
// outcome must still settle the reservation as unknown and keep it counted;
// returning early must not leave the claimed attempt unsettled or refundable.
func TestCredentialVerifyTokenSaveFailureSettlesReservation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fixture-token"}`))
	}))
	defer srv.Close()

	base := &reservingCredentialService{verifyCredentialService: &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}}
	svc := &tokenStoreFailureService{reservingCredentialService: base}
	cred, err := base.StoreCandidate(1, db.TaskCredential{
		Role: "web", Kind: "password", Username: "alice", Endpoint: srv.URL + "/login", Protocol: "http",
	}, "s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(1)
	ts.loginEgressCheck = func(context.Context, string, string, int, string) error { return nil }

	res, err := ts.credentialVerify().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"credential_id":%d,"token_field":"access_token"}`, cred.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "保存失败") {
		t.Fatalf("token save failure was not reported: %s", res.Flatten())
	}
	base.mu.Lock()
	defer base.mu.Unlock()
	if len(base.reservations) != 1 {
		t.Fatalf("reservations = %+v, want one claim", base.reservations)
	}
	if len(base.settled) != 1 || base.settled[0].status != db.AttemptUnknown || !base.settled[0].consume {
		t.Fatalf("token save failure settlements = %+v, want one counted unknown", base.settled)
	}
	if base.released != 0 {
		t.Fatalf("token save failure refunded %d attempts, want the claim kept", base.released)
	}
}

// Refusal at the cap happens before a reservation is taken and never settles a
// cell.
func TestCredentialVerifyRefusesWithoutReservation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("request should not be sent after the cap")
	}))
	defer srv.Close()
	ts, svc, _ := newReservingToolSet(t, srv.URL+"/login")
	svc.used = 1

	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(`{"credential_id":1}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "单目标上限") {
		t.Fatalf("expected cap refusal, got %s", res.Flatten())
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.settled) != 0 {
		t.Fatalf("cap refusal settled a cell: %+v", svc.settled)
	}
}

func TestHTTPLoginReservesAfterCookieLock(t *testing.T) {
	requests := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests <- struct{}{}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	ts, svc, cred := newReservingToolSet(t, srv.URL+"/login")
	ts.httpCfg.CookieDir = t.TempDir()
	unlock := lockCookieFile(filepath.Join(ts.httpCfg.CookieDir, "shared.cookies"))
	reachedEgress := make(chan struct{})
	continueLogin := make(chan struct{})
	ts.loginEgressCheck = func(context.Context, string, string, int, string) error {
		close(reachedEgress)
		<-continueLogin
		return nil
	}
	type outcome struct {
		isError bool
		text    string
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := ts.performSessionLogin(context.Background(), sessionLoginInput{
			CredentialID: cred.ID, Endpoint: srv.URL + "/login", Session: "shared",
		})
		done <- outcome{res.IsError, res.Flatten(), err}
	}()
	<-reachedEgress
	svc.mu.Lock()
	claims := len(svc.reservations)
	// Another authentication consumes the remaining budget while this login
	// cannot acquire the session file lock.
	svc.used = 1
	svc.mu.Unlock()
	close(continueLogin)
	unlock()
	result := <-done
	if claims != 0 {
		t.Fatalf("reserved %d attempts before acquiring the cookie lock", claims)
	}
	if result.err != nil || !result.isError || !strings.Contains(result.text, "单目标上限") {
		t.Fatalf("expected budget refusal, got %q, error %v", result.text, result.err)
	}
	select {
	case <-requests:
		t.Fatal("sent credentials after the budget was consumed")
	default:
	}
}

// A service that only reports counts cannot enforce the cap atomically, so the
// tool must refuse before sending the credential.
func TestCredentialVerifyRefusesServiceWithoutAtomicReservation(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	svc := newFakeCredentialService()
	cred, err := svc.StoreCandidate(1, db.TaskCredential{
		Role: "web", Kind: "password", Username: "alice", Endpoint: srv.URL + "/login", Protocol: "http",
	}, "s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(1)
	ts.loginEgressCheck = func(context.Context, string, string, int, string) error { return nil }

	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"credential_id":%d}`, cred.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "原子") {
		t.Fatalf("service without atomic reservation was not refused: %s", res.Flatten())
	}
	if requests != 0 {
		t.Fatalf("refused service still sent %d login requests", requests)
	}
}

// A query reconnection error is wrapped as post-auth once Ping succeeded. It
// must consume the reserved attempt even though the driver text looks like a
// pre-auth dial failure.
func TestSettleDBAttemptKeepsPostAuthReconnectFailure(t *testing.T) {
	ts, svc, cred := newReservingToolSet(t, "http://127.0.0.1:1/login")
	budget, err := ts.reserveCredentialAttempt(cred.ID, "alice", "127.0.0.1", 5432, "postgres", "")
	if err != nil {
		t.Fatal(err)
	}
	settleDBAttempt(budget, postAuthError(&targetDialError{err: errors.New("dial tcp 127.0.0.1:5432: connect: connection refused")}))
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.settled) != 1 {
		t.Fatalf("settlements = %+v, want one", svc.settled)
	}
	if got := svc.settled[0]; got.status != db.AttemptOK || !got.consume {
		t.Fatalf("post-auth reconnect failure settled as %+v, want consumed %s", got, db.AttemptOK)
	}
	if svc.released != 0 {
		t.Fatalf("post-auth reconnect failure refunded %d attempts", svc.released)
	}
}

// failingSettlementService rejects the matrix writeback and models the
// reservation states of the database: once settlement is attempted the
// reservation stops being an in-flight attempt, so every ToolSet sharing this
// service is refused until an operator reviews it.
type failingSettlementService struct {
	*reservingCredentialService
	blockMu    sync.Mutex
	markErr    error
	marked     int
	unresolved int64
	failSettle bool
}

func (s *failingSettlementService) ReserveCredentialAttempt(taskID, credID int64, host string, port int, protocol string, key db.CredentialCellKey, limit int) (db.CredentialAttemptReservation, error) {
	s.blockMu.Lock()
	unresolved := s.unresolved
	s.blockMu.Unlock()
	if unresolved > 0 {
		return db.CredentialAttemptReservation{
			SettlementFailed: true, BlockedReservationID: unresolved,
		}, nil
	}
	return s.reservingCredentialService.ReserveCredentialAttempt(taskID, credID, host, port, protocol, key, limit)
}

func (s *failingSettlementService) RecordReservedCredentialOutcomeDetail(taskID, credID, reservationID int64, status, errorKind, detail string, now time.Time, consume bool) error {
	s.blockMu.Lock()
	fail := s.failSettle
	if fail {
		s.unresolved = reservationID
	}
	s.blockMu.Unlock()
	if fail {
		return errors.New("ledger write failed")
	}
	return s.reservingCredentialService.RecordReservedCredentialOutcomeDetail(
		taskID, credID, reservationID, status, errorKind, detail, now, consume)
}

func (s *failingSettlementService) MarkCredentialAttemptUnsettled(int64, int64, int64, string) error {
	s.blockMu.Lock()
	defer s.blockMu.Unlock()
	s.marked++
	return s.markErr
}

// review simulates an operator closing the unresolved reservation.
func (s *failingSettlementService) review() {
	s.blockMu.Lock()
	defer s.blockMu.Unlock()
	s.unresolved = 0
	s.failSettle = false
}

func newToolSetWithService(t *testing.T, svc CredentialService) *ToolSet {
	t.Helper()
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(5)
	ts.loginEgressCheck = func(context.Context, string, string, int, string) error { return nil }
	return ts
}

func newSettlementFailureToolSet(t *testing.T, endpoint string, markErr error) (*ToolSet, *failingSettlementService) {
	t.Helper()
	base := &reservingCredentialService{verifyCredentialService: &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}}
	svc := &failingSettlementService{reservingCredentialService: base, markErr: markErr, failSettle: true}
	if _, err := base.StoreCandidate(1, db.TaskCredential{
		Role: "web", Kind: "password", Username: "alice", Endpoint: endpoint, Protocol: "http",
	}, "s3cr3t"); err != nil {
		t.Fatal(err)
	}
	return newToolSetWithService(t, svc), svc
}

// A settlement write failure must reach the caller and block the credential.
// The persisted marker may also fail (database outage); either way another
// ToolSet sharing the same reservation service must be refused before it sends
// the credential, because the reservation is no longer a proven in-flight
// attempt.
func TestFailedSettlementBlocksOtherToolSets(t *testing.T) {
	for name, markErr := range map[string]error{
		"marker written": nil,
		"marker failed":  errors.New("database unavailable"),
	} {
		t.Run(name, func(t *testing.T) {
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests++
				w.WriteHeader(http.StatusForbidden)
			}))
			defer srv.Close()

			first, svc := newSettlementFailureToolSet(t, srv.URL+"/login", markErr)
			res, err := first.credentialVerify().Call(context.Background(), json.RawMessage(`{"credential_id":1}`), nil)
			if err != nil {
				t.Fatal(err)
			}
			if !res.IsError || !strings.Contains(res.Flatten(), "认证结果写入失败") {
				t.Fatalf("failed settlement was not propagated: %s", res.Flatten())
			}
			svc.blockMu.Lock()
			marked := svc.marked
			svc.blockMu.Unlock()
			svc.mu.Lock()
			reservations := len(svc.reservations)
			svc.mu.Unlock()
			if marked != 1 {
				t.Fatalf("unsettled marker writes = %d, want 1", marked)
			}
			if reservations != 1 || requests != 1 {
				t.Fatalf("reservations=%d requests=%d, want one each", reservations, requests)
			}

			other := newToolSetWithService(t, svc)
			blocked, err := other.credentialVerify().Call(context.Background(), json.RawMessage(`{"credential_id":1}`), nil)
			if err != nil {
				t.Fatal(err)
			}
			if !blocked.IsError || !strings.Contains(blocked.Flatten(), "结果未记录") {
				t.Fatalf("other ToolSet was not blocked: %s", blocked.Flatten())
			}
			svc.mu.Lock()
			reservations, requestsAfter := len(svc.reservations), requests
			svc.mu.Unlock()
			if reservations != 1 || requestsAfter != 1 {
				t.Fatalf("blocked ToolSet reached the target: reservations=%d requests=%d", reservations, requestsAfter)
			}
		})
	}
}

// A private key that cannot be parsed locally never reaches the target, so the
// reserved attempt is refunded instead of counted as an authentication.
func TestCredentialVerifySSHLocalKeyFailureReleasesReservation(t *testing.T) {
	svc := &reservingCredentialService{verifyCredentialService: &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}}
	cred, err := svc.StoreCandidate(1, db.TaskCredential{
		Role: "ssh", Kind: "ssh_key", Username: "root", Endpoint: "192.0.2.10:22", Protocol: "ssh",
	}, "-----BEGIN OPENSSH PRIVATE KEY-----\nbroken\n-----END OPENSSH PRIVATE KEY-----")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(5)
	ts.SetEgressGuard(egress.NewGuard())

	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"credential_id":%d,"target":"192.0.2.10:22","protocol":"ssh"}`, cred.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "本地解析") {
		t.Fatalf("unparseable key was not reported locally: %s", res.Flatten())
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.reservations) != 1 {
		t.Fatalf("reservations = %+v, want one claim", svc.reservations)
	}
	if svc.released != 1 || len(svc.settled) != 0 {
		t.Fatalf("released=%d settled=%+v, want one refund and no result", svc.released, svc.settled)
	}
}

// A reviewed reservation must let every ToolSet retry: the reservation service
// answers the next claim instead of a process-local block that only the ToolSet
// which failed the settlement knows about.
func TestReviewedReservationAllowsOtherToolSets(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	first, svc := newSettlementFailureToolSet(t, srv.URL+"/login", nil)
	if res, err := first.credentialVerify().Call(context.Background(), json.RawMessage(`{"credential_id":1}`), nil); err != nil || !res.IsError {
		t.Fatalf("failed settlement was not reported: err=%v result=%s", err, res.Flatten())
	}
	other := newToolSetWithService(t, svc)
	blocked, err := other.credentialVerify().Call(context.Background(), json.RawMessage(`{"credential_id":1}`), nil)
	if err != nil || !blocked.IsError || !strings.Contains(blocked.Flatten(), "结果未记录") || requests != 1 {
		t.Fatalf("unresolved reservation did not block: err=%v result=%s requests=%d", err, blocked.Flatten(), requests)
	}
	svc.review() // operator closed the unresolved reservation
	recovered, err := other.credentialVerify().Call(context.Background(), json.RawMessage(`{"credential_id":1}`), nil)
	if err != nil || recovered.IsError {
		t.Fatalf("reviewed credential was not retried: err=%v result=%s", err, recovered.Flatten())
	}
	if requests != 2 {
		t.Fatalf("reviewed credential reached the target %d times, want 2", requests)
	}
}

// pgReservationService is the real database reservation ledger shared by two
// ToolSets. The embedded fake supplies the read-only credential methods that the
// reservation path does not use.
type pgReservationService struct {
	*fakeCredentialService
	d *db.DB
}

func (s *pgReservationService) ReserveCredentialAttempt(taskID, credID int64, host string, port int, protocol string, key db.CredentialCellKey, limit int) (db.CredentialAttemptReservation, error) {
	return s.d.ReserveCredentialAttempt(taskID, credID, host, port, protocol, key, limit)
}

func (s *pgReservationService) ReleaseCredentialAttempt(taskID, credID, reservationID int64) error {
	return s.d.ReleaseCredentialAttempt(taskID, credID, reservationID)
}

func (s *pgReservationService) RecordReservedCredentialOutcomeDetail(taskID, credID, reservationID int64, status, errorKind, detail string, now time.Time, consume bool) error {
	return s.d.RecordReservedCredentialOutcomeDetail(taskID, credID, reservationID,
		status, errorKind, detail, now, consume, db.DefaultCredentialPolicy)
}

func (s *pgReservationService) MarkCredentialAttemptUnsettled(taskID, credID, reservationID int64, detail string) error {
	return s.d.MarkCredentialAttemptUnsettled(taskID, credID, reservationID, detail)
}

// With the real ledger, a settlement and its unsettled marker failing together
// must refuse a different ToolSet of the same process, and settling the
// reservation after the database recovers must reopen it.
func TestFailedSettlementBlocksOtherToolSetsOnPostgres(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("credential reservation cross-toolset", "reservation consistency", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	cred, err := d.UpsertTaskCredential(db.TaskCredential{
		TaskID: task.ID, Role: "web", Kind: "password", Username: "alice",
		SecretCipher: []byte{1, 2, 3}, SecretHash: "cred-cross-toolset",
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := &pgReservationService{fakeCredentialService: newFakeCredentialService(), d: d}
	first := newToolSetWithService(t, svc)
	first.SetTaskID(task.ID)
	second := newToolSetWithService(t, svc)
	second.SetTaskID(task.ID)
	host, port, protocol := "10.9.50.7", 5432, "postgres"

	budget, err := first.reserveCredentialAttempt(cred.ID, "", host, port, protocol, "")
	if err != nil || budget == nil {
		t.Fatalf("first ToolSet reservation = %+v err=%v", budget, err)
	}
	// A second ToolSet in the same process may claim its own in-flight attempt;
	// the first reservation is still live, not an unresolved settlement.
	concurrent, err := second.reserveCredentialAttempt(cred.ID, "", host, port, protocol, "")
	if err != nil || concurrent == nil {
		t.Fatalf("second ToolSet could not reserve concurrently: budget=%+v err=%v", concurrent, err)
	}
	if err := concurrent.release(); err != nil {
		t.Fatal(err)
	}
	fn := fmt.Sprintf("agent_cred_fail_%d", task.ID)
	if _, err := d.Exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN RAISE EXCEPTION 'forced settlement failure'; END $$`, fn)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec("DROP FUNCTION IF EXISTS " + fn + "() CASCADE") })
	if _, err := d.Exec(fmt.Sprintf(`CREATE TRIGGER agent_cred_fail BEFORE UPDATE ON credential_attempt_reservations
FOR EACH ROW WHEN (OLD.task_id = %d) EXECUTE FUNCTION %s()`, task.ID, fn)); err != nil {
		t.Fatal(err)
	}
	if err := budget.settle(db.AttemptOK, "", "", true); err == nil || !strings.Contains(err.Error(), "认证结果写入失败") {
		t.Fatalf("failed settlement was not reported: %v", err)
	}

	blocked, err := second.reserveCredentialAttempt(cred.ID, "", host, port, protocol, "")
	if err == nil || blocked != nil {
		t.Fatalf("other ToolSet reserved after an unresolved settlement: budget=%+v err=%v", blocked, err)
	}
	if !strings.Contains(err.Error(), "结果未记录") {
		t.Fatalf("other ToolSet refusal = %v", err)
	}

	if _, err := d.Exec(`DROP TRIGGER agent_cred_fail ON credential_attempt_reservations`); err != nil {
		t.Fatal(err)
	}
	if err := svc.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, budget.reservationID,
		db.AttemptOK, "", "", time.Now(), true); err != nil {
		t.Fatalf("retried settlement failed: %v", err)
	}
	recovered, err := second.reserveCredentialAttempt(cred.ID, "", host, port, protocol, "")
	if err != nil || recovered == nil {
		t.Fatalf("settled reservation still blocked the other ToolSet: budget=%+v err=%v", recovered, err)
	}
	if err := recovered.settle(db.AttemptOK, "", "", true); err != nil {
		t.Fatal(err)
	}
}
