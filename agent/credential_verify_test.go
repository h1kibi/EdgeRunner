package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/ssh"
)

type verifyCredentialService struct {
	*fakeCredentialService
	used     int
	countErr error
	recorded []string
	seeded   []string
}

func (f *verifyCredentialService) SeedCredentialUntested(_ int64, _ int64, host string, port int, protocol string) error {
	f.seeded = append(f.seeded, protocol+"://"+host+":"+strconv.Itoa(port))
	return nil
}

func (f *verifyCredentialService) CredentialAttemptCount(int64, int64, string, int, string) (int, error) {
	if f.countErr != nil {
		return 0, f.countErr
	}
	return f.used, nil
}

func (f *verifyCredentialService) RecordCredentialOutcome(_ int64, credID int64, _ string, _ int, protocol, status, _ string, _ time.Time) error {
	f.recorded = append(f.recorded, protocol+":"+status)
	if status == db.AttemptOK {
		c := f.items[credID]
		c.Health = "ok"
		f.items[credID] = c
	}
	return nil
}

func newVerifyToolSet(t *testing.T, endpoint, username, secret string) (*ToolSet, *verifyCredentialService) {
	t.Helper()
	svc := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
	cred, err := svc.StoreCandidate(1, db.TaskCredential{
		Role: "web", Kind: "password", Username: username, Endpoint: endpoint, Protocol: "http",
	}, secret)
	if err != nil {
		t.Fatal(err)
	}
	_ = cred
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(5)
	ts.loginEgressCheck = func(_, _ string, _ int, _ string) error { return nil }
	return ts, svc
}

func TestCredentialVerifyHTTPDelegatesAndWritesMatrix(t *testing.T) {
	var gotUser, gotPass string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotUser = r.Form.Get("username")
		gotPass = r.Form.Get("password")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(`{"credential_id":1}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
	}
	if gotUser != "alice" || gotPass != "s3cr3t" {
		t.Fatalf("login form = %q/%q", gotUser, gotPass)
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:auth_ok" {
		t.Fatalf("recorded = %v", svc.recorded)
	}
}

func TestCredentialVerifyHTTPRejectsMissingPivot(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(`{"credential_id":1,"pivot":"missing"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "跳板") {
		t.Fatalf("missing pivot was not refused: %s", res.Flatten())
	}
	if requests != 0 {
		t.Fatalf("HTTP verify sent %d requests with a missing pivot", requests)
	}
	if len(svc.recorded) != 0 {
		t.Fatalf("missing pivot wrote credential health: %v", svc.recorded)
	}
}

func TestCredentialVerifyStopsAtPerTargetAttemptLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("HTTP request should not be sent after the attempt cap")
	}))
	defer srv.Close()

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	svc.used = 5
	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(`{"credential_id":1}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "单目标上限") {
		t.Fatalf("expected attempt-cap refusal, got %s", res.Flatten())
	}
	if len(svc.recorded) != 0 {
		t.Fatalf("cap refusal must not write a matrix outcome: %v", svc.recorded)
	}
}

// The tool infers SSH from a host:port target when the credential has no
// protocol. It must refuse before dialing when the cell is exhausted.
func TestCredentialVerifySSHInfersProtocolAndCaps(t *testing.T) {
	svc := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
	if _, err := svc.StoreCandidate(1, db.TaskCredential{
		Role: "ssh", Kind: "password", Username: "root", Endpoint: "127.0.0.1:22",
	}, "pw"); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(1)
	svc.used = 1
	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(`{"credential_id":1,"target":"127.0.0.1:`+strconv.Itoa(22)+`"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "单目标上限") {
		t.Fatalf("expected SSH attempt-cap refusal, got %s", res.Flatten())
	}
}

func TestCredentialVerifyRefusesWhenAttemptCountFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("HTTP request should not be sent when the attempt count cannot be read")
	}))
	defer srv.Close()

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	svc.countErr = errors.New("database unavailable")
	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(`{"credential_id":1}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "读取尝试次数失败") {
		t.Fatalf("expected fail-fast refusal, got %s", res.Flatten())
	}
}

// A credential without an endpoint uses its component-fingerprint sibling as
// the target. Exactly one reachable sibling resolves the request.
func TestCredentialVerifyInfersTargetFromSiblingAssets(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("credential target inference", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	hits := 0
	sibling := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer sibling.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer source.Close()

	sourceID := upsertFingerprintService(t, d, task.ID, source.URL, "infer-favicon")
	upsertFingerprintService(t, d, task.ID, sibling.URL, "infer-favicon")

	svc := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
	cred, err := svc.StoreCandidate(task.ID, db.TaskCredential{
		Role: "web", Kind: "password", Username: "alice", Protocol: "http",
		SourceAssetID: &sourceID,
	}, "s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(5)
	ts.loginEgressCheck = func(_, _ string, _ int, _ string) error { return nil }

	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"credential_id":%d}`, cred.ID)), nil)
	if err != nil || res.IsError {
		t.Fatalf("inferred verify failed: err=%v result=%s", err, res.Flatten())
	}
	if hits != 1 {
		t.Fatalf("sibling target hits = %d, want 1", hits)
	}
	if len(svc.seeded) != 1 || !strings.HasPrefix(svc.seeded[0], "http://") {
		t.Fatalf("untested cell not seeded: %v", svc.seeded)
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:auth_ok" {
		t.Fatalf("recorded = %v", svc.recorded)
	}
}

// Several sibling candidates are ambiguous; the tool refuses before dialing and
// asks for an explicit target.
func TestCredentialVerifyRejectsAmbiguousInferredTarget(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("credential target ambiguity", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	hits := 0
	newSibling := func() *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits++
			w.WriteHeader(http.StatusOK)
		}))
	}
	source, first, second := newSibling(), newSibling(), newSibling()
	defer source.Close()
	defer first.Close()
	defer second.Close()

	sourceID := upsertFingerprintService(t, d, task.ID, source.URL, "ambiguous-favicon")
	upsertFingerprintService(t, d, task.ID, first.URL, "ambiguous-favicon")
	upsertFingerprintService(t, d, task.ID, second.URL, "ambiguous-favicon")

	svc := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
	cred, err := svc.StoreCandidate(task.ID, db.TaskCredential{
		Role: "web", Kind: "password", Username: "alice", Protocol: "http",
		SourceAssetID: &sourceID,
	}, "s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(5)
	ts.loginEgressCheck = func(_, _ string, _ int, _ string) error { return nil }

	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"credential_id":%d}`, cred.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "同族目标") || !strings.Contains(res.Flatten(), "请显式提供 target") {
		t.Fatalf("expected ambiguity refusal, got %s", res.Flatten())
	}
	if hits != 0 {
		t.Fatalf("ambiguous inference dialed %d targets", hits)
	}
}

func TestDatabaseTargetKeepsURLPath(t *testing.T) {
	host, port, database, err := databaseTarget("postgres://db.example:6543/app%20db", "postgres", 0)
	if err != nil {
		t.Fatal(err)
	}
	if host != "db.example" || port != 6543 || database != "app db" {
		t.Fatalf("target = %s:%d/%q", host, port, database)
	}
	if _, _, database, err := databaseTarget("db.example", "mysql", 0); err != nil || database != "" {
		t.Fatalf("host-only database = %q, %v", database, err)
	}
}

// mysql must dispatch into db_inspect. Without an outbound guard the gate
// refuses before dialing, and the same matrix path records net_err.
func TestCredentialVerifyDBDispatchRecordsNetErr(t *testing.T) {
	svc := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
	cred, err := svc.StoreCandidate(1, db.TaskCredential{
		Role: "db", Kind: "password", Username: "lab", Protocol: "mysql",
	}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(5)

	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(
		fmt.Sprintf(`{"credential_id":%d,"target":"127.0.0.1:3306","protocol":"mysql"}`, cred.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("unguarded MySQL verification unexpectedly succeeded: %s", res.Flatten())
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "mysql:net_err" {
		t.Fatalf("recorded = %v", svc.recorded)
	}
}

func upsertFingerprintService(t *testing.T, d *db.DB, taskID int64, rawURL, favicon string) int64 {
	t.Helper()
	id, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: rawURL, FaviconMMH3: favicon, TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The SSH branch must authenticate against a real SSH server, not a stub.
func TestVerifySSHCredentialRealHandshake(t *testing.T) {
	host, port := newTestSSHServer(t, "alice", "s3cr3t")
	ts := NewToolSet(nil, "")
	client, _, err := ts.verifySSHCredential(context.Background(), "", host, port, "alice", "s3cr3t", 5*time.Second)
	if err != nil {
		t.Fatalf("real SSH handshake failed: %v", err)
	}
	_ = client.Close()
	if _, _, err := ts.verifySSHCredential(context.Background(), "", host, port, "alice", "wrong", 5*time.Second); err == nil {
		t.Fatal("wrong password was accepted")
	}
}

func newTestSSHServer(t *testing.T, username, password string) (string, int) {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{
		PasswordCallback: func(meta ssh.ConnMetadata, supplied []byte) (*ssh.Permissions, error) {
			if meta.User() == username && string(supplied) == password {
				return nil, nil
			}
			return nil, errors.New("invalid credentials")
		},
	}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveTestSSHConn(conn, config)
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func serveTestSSHConn(conn net.Conn, config *ssh.ServerConfig) {
	server, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		_ = conn.Close()
		return
	}
	go ssh.DiscardRequests(requests)
	go func() {
		for channel := range channels {
			_ = channel.Reject(ssh.UnknownChannelType, "test only")
		}
	}()
	_ = server.Close()
}
