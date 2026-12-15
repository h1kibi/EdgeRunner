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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/crypto/ssh"
)

// newHTTPVerifyTool calls the unified credential_verify entry with the legacy
// endpoint payload shape mapped onto target + protocol=http, so existing HTTP
// login scenarios continue exercising the single auth entry point.
type httpVerifyTool struct {
	actool.CoreTool
	base actool.CoreTool
}

func newHTTPVerifyTool(ts *ToolSet) httpVerifyTool {
	base := ts.credentialVerify()
	return httpVerifyTool{CoreTool: base, base: base}
}

func (h httpVerifyTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var m map[string]any
	if err := json.Unmarshal(in, &m); err != nil {
		return h.base.Call(ctx, in, tc)
	}
	if ep, ok := m["endpoint"]; ok {
		if _, has := m["target"]; !has {
			m["target"] = ep
		}
		delete(m, "endpoint")
	}
	if _, ok := m["protocol"]; !ok {
		m["protocol"] = "http"
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return h.base.Call(ctx, in, tc)
	}
	return h.base.Call(ctx, raw, tc)
}

type verifyCredentialService struct {
	*fakeCredentialService
	used           int
	countErr       error
	countKey       db.CredentialCellKey
	recorded       []string
	seeded         []string
	settlements    []reservedSettlement
	reservationSeq int64
	reservationFor map[int64]string
	reservationKey map[int64]db.CredentialCellKey
}

// cellRecordingService captures the identity × zone key and error class of each
// matrix write.
type cellRecordingService struct {
	*verifyCredentialService
	keys      []db.CredentialCellKey
	statuses  []string
	errorKind []string
}

// verifyChannelStore records the account channel and its proven capabilities.
type verifyChannelStore struct {
	upserts []db.TaskChannel
}

func (s *verifyChannelStore) UpsertTaskChannel(in db.TaskChannel) (db.TaskChannel, error) {
	in.ID = int64(len(s.upserts) + 1)
	s.upserts = append(s.upserts, in)
	return in, nil
}

func (s *verifyChannelStore) ListTaskChannels(int64, int) ([]db.TaskChannel, error) {
	return nil, nil
}

func (s *verifyChannelStore) SetTaskChannelState(int64, string, string, string, string) (bool, error) {
	return false, nil
}

func (s *cellRecordingService) RecordCredentialOutcomeDetail(_ int64, _ int64, _ string, _ int, protocol string, key db.CredentialCellKey, status, errorKind, _ string, _ time.Time) error {
	s.keys = append(s.keys, key)
	s.statuses = append(s.statuses, protocol+":"+status)
	s.errorKind = append(s.errorKind, errorKind)
	return nil
}

func (s *cellRecordingService) RecordReservedCredentialOutcomeDetail(taskID, credID, reservationID int64, status, errorKind, detail string, now time.Time, consume bool) error {
	s.keys = append(s.keys, s.verifyCredentialService.reservationKey[reservationID])
	protocol := s.verifyCredentialService.reservationFor[reservationID]
	s.statuses = append(s.statuses, protocol+":"+status)
	s.errorKind = append(s.errorKind, errorKind)
	return s.verifyCredentialService.RecordReservedCredentialOutcomeDetail(taskID, credID, reservationID, status, errorKind, detail, now, consume)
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

func (f *verifyCredentialService) CredentialAttemptCountCell(_ int64, _ int64, _ string, _ int, _ string, key db.CredentialCellKey) (int, error) {
	f.countKey = key
	if f.countErr != nil {
		return 0, f.countErr
	}
	return f.used, nil
}

func (f *verifyCredentialService) ReserveCredentialAttempt(_ int64, _ int64, _ string, _ int, protocol string, key db.CredentialCellKey, limit int) (db.CredentialAttemptReservation, error) {
	f.countKey = key
	if f.countErr != nil {
		return db.CredentialAttemptReservation{}, f.countErr
	}
	if f.used >= limit {
		return db.CredentialAttemptReservation{Used: f.used, Limit: limit, Identity: key.Identity, NetworkZone: key.Zone}, nil
	}
	f.used++
	f.reservationSeq++
	if f.reservationFor == nil {
		f.reservationFor = map[int64]string{}
		f.reservationKey = map[int64]db.CredentialCellKey{}
	}
	f.reservationFor[f.reservationSeq] = protocol
	f.reservationKey[f.reservationSeq] = key
	return db.CredentialAttemptReservation{
		Allowed: true, Used: f.used, Limit: limit,
		Identity: key.Identity, NetworkZone: key.Zone,
		ReservationID: f.reservationSeq,
	}, nil
}

func (f *verifyCredentialService) ReleaseCredentialAttempt(int64, int64, int64) error {
	if f.used > 0 {
		f.used--
	}
	return nil
}

func (f *verifyCredentialService) RecordReservedCredentialOutcomeDetail(_ int64, credID, reservationID int64, status, _, _ string, _ time.Time, consume bool) error {
	f.settlements = append(f.settlements, reservedSettlement{status: status, consume: consume})
	if !consume && f.used > 0 {
		f.used--
	}
	protocol := f.reservationFor[reservationID]
	if protocol == "" {
		protocol = "unknown"
	}
	return f.RecordCredentialOutcome(0, credID, "", 0, protocol, status, "", time.Time{})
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
	ts.SetChannelStore(&verifyChannelStore{})
	ts.loginEgressCheck = func(_ context.Context, _, _ string, _ int, _ string) error { return nil }
	return ts, svc
}

// A login is only proven by the independent verify_url probe: the anonymous
// request is rejected and the same resource answers the session.
func TestCredentialVerifyHTTPDelegatesAndWritesMatrix(t *testing.T) {
	var gotUser, gotPass string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			if cookie, err := r.Cookie("sid"); err != nil || cookie.Value != "session-ok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("welcome"))
			return
		}
		_ = r.ParseForm()
		gotUser = r.Form.Get("username")
		gotPass = r.Form.Get("password")
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session-ok", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fixture-token"}`))
	}))
	defer srv.Close()

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	res, err := ts.credentialVerify().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"credential_id":1,"token_field":"access_token","verify_url":%q}`, srv.URL+"/admin")), nil)
	if err != nil || res.IsError {
		t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
	}
	if gotUser != "alice" || gotPass != "s3cr3t" {
		t.Fatalf("login form = %q/%q", gotUser, gotPass)
	}
	if !strings.Contains(res.Flatten(), `"verified":true`) {
		t.Fatalf("verified probe result missing: %s", res.Flatten())
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:auth_ok" {
		t.Fatalf("recorded = %v", svc.recorded)
	}
}

// The caller's token_field is target-controlled: it is stored for later use but
// never proves the credential.
func TestCredentialVerifyHTTPTokenFieldAloneIsUnknown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fixture-token-value"}`))
	}))
	defer srv.Close()
	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	res, err := ts.credentialVerify().Call(context.Background(),
		json.RawMessage(`{"credential_id":1,"token_field":"access_token"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), db.AttemptUnknown) || strings.Contains(res.Flatten(), db.AttemptOK) {
		t.Fatalf("token field alone was reported as success: %s", res.Flatten())
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptUnknown {
		t.Fatalf("recorded = %v, want one unknown cell", svc.recorded)
	}
}

// A verify URL readable without a session proves nothing even when the session
// request also succeeds.
func TestCredentialVerifyHTTPPublicVerifyURLStaysUnknown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("public page"))
	}))
	defer srv.Close()
	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	res, err := ts.credentialVerify().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"credential_id":1,"verify_url":%q}`, srv.URL+"/public")), nil)
	if err != nil || res.IsError {
		t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"verified":false`) || !strings.Contains(res.Flatten(), "不要求登录") {
		t.Fatalf("public verify URL was reported as success: %s", res.Flatten())
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptUnknown {
		t.Fatalf("recorded = %v, want one unknown cell", svc.recorded)
	}
}

// The probe stays on the login origin: another host cannot prove this login.
func TestCredentialVerifyHTTPVerifyURLMustShareLoginHost(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fixture-token"}`))
	}))
	defer srv.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	res, err := ts.credentialVerify().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"credential_id":1,"verify_url":%q}`, "http://localhost:"+port+"/admin")), nil)
	if err != nil || res.IsError {
		t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "同主机") {
		t.Fatalf("cross-host verify URL was not refused: %s", res.Flatten())
	}
	if requests != 1 {
		t.Fatalf("cross-host verify URL sent %d requests, want only the login", requests)
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptUnknown {
		t.Fatalf("recorded = %v, want one unknown cell", svc.recorded)
	}
}

// Cookies loaded from the session file belong to an earlier login. The probe
// must start from the cookies this login set, so the stale cookie cannot grant
// the verify URL on its own.
func TestCredentialVerifyHTTPIgnoresHistoricalSessionCookie(t *testing.T) {
	var probes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			cookie, err := r.Cookie("sid")
			if err != nil {
				probes = append(probes, "")
			} else {
				probes = append(probes, cookie.Value)
			}
			if err == nil && cookie.Value == "stale-ok" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "fresh", Value: "session-new", Path: "/"})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	ts.httpCfg.CookieDir = t.TempDir()
	cookiePath := filepath.Join(ts.httpCfg.CookieDir, "default.cookies")
	if err := os.WriteFile(cookiePath, []byte("127.0.0.1\tFALSE\t/\tFALSE\t0\tsid\tstale-ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := newHTTPVerifyTool(ts).Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"credential_id":1,"endpoint":%q,"verify_url":%q}`, srv.URL, srv.URL+"/admin")), nil)
	if err != nil || res.IsError {
		t.Fatalf("login failed: err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"verified":false`) {
		t.Fatalf("stale session cookie proved the login: %s", res.Flatten())
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptUnknown {
		t.Fatalf("recorded = %v, want one unknown cell", svc.recorded)
	}
	if len(probes) != 2 || probes[0] != "" || probes[1] != "" {
		t.Fatalf("verify probes sent cookies = %v, want anonymous then login-only session", probes)
	}
	data, err := os.ReadFile(cookiePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "\tsid\tstale-ok") || !strings.Contains(string(data), "\tfresh\tsession-new") {
		t.Fatalf("saved cookie file lost an entry:\n%s", data)
	}
}

// A server that renews a cookie from an earlier session must not authenticate
// the current credentials. The login request starts without stored cookies, so
// the target cannot grant or renew a session from them.
func TestCredentialVerifyHTTPLoginStartsWithoutHistoricalCookie(t *testing.T) {
	var loginCookies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			if cookie, err := r.Cookie("sid"); err == nil && cookie.Value == "stale-ok" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		cookie, err := r.Cookie("sid")
		if err != nil {
			loginCookies = append(loginCookies, "")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		loginCookies = append(loginCookies, cookie.Value)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: cookie.Value, Path: "/"})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "wrong")
	ts.httpCfg.CookieDir = t.TempDir()
	cookiePath := filepath.Join(ts.httpCfg.CookieDir, "default.cookies")
	if err := os.WriteFile(cookiePath, []byte("127.0.0.1\tFALSE\t/\tFALSE\t0\tsid\tstale-ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := newHTTPVerifyTool(ts).Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"credential_id":1,"endpoint":%q,"verify_url":%q}`, srv.URL, srv.URL+"/admin")), nil)
	if err != nil || res.IsError {
		t.Fatalf("login failed: err=%v result=%s", err, res.Flatten())
	}
	if len(loginCookies) != 1 || loginCookies[0] != "" {
		t.Fatalf("login request carried a historical cookie: %v", loginCookies)
	}
	if !strings.Contains(res.Flatten(), `"verified":false`) || !strings.Contains(res.Flatten(), `"cookie_verified":false`) {
		t.Fatalf("renewed historical session proved the login: %s", res.Flatten())
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptFail {
		t.Fatalf("recorded = %v, want one rejected login", svc.recorded)
	}
}

// A cookie that alone reads the protected resource proves the cookie capability
// only; the token probe sends no cookie and must not inherit that success.
func TestCredentialVerifyHTTPCookieAloneRegistersCookieCapability(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			if cookie, err := r.Cookie("sid"); err == nil && cookie.Value == "session-ok" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session-ok", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fixture-token"}`))
	}))
	defer srv.Close()

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	ts.httpCfg.CookieDir = t.TempDir()
	res, err := ts.credentialVerify().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"credential_id":1,"token_field":"access_token","verify_url":%q}`, srv.URL+"/admin")), nil)
	if err != nil || res.IsError {
		t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"cookie_verified":true`) || !strings.Contains(res.Flatten(), `"token_verified":false`) {
		t.Fatalf("cookie-only proof was not isolated: %s", res.Flatten())
	}
	channels := ts.channels.(*verifyChannelStore).upserts
	if len(channels) != 1 {
		t.Fatalf("channels = %+v, want one account channel", channels)
	}
	if got := strings.Join(channels[0].Capabilities, ","); got != "http_cookie" {
		t.Fatalf("capabilities = %q, want only http_cookie", got)
	}
	if channels[0].CredentialID == nil || *channels[0].CredentialID != 1 {
		t.Fatalf("channel credential = %v, want the login credential", channels[0].CredentialID)
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptOK {
		t.Fatalf("recorded = %v, want one auth_ok cell", svc.recorded)
	}
}

// A token that alone reads the protected resource proves the header capability
// only; the rejected cookie must not be registered as a capability.
func TestCredentialVerifyHTTPTokenAloneRegistersHeaderCapability(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			if r.Header.Get("Authorization") == "Bearer fixture-token" {
				http.SetCookie(w, &http.Cookie{Name: "token-probe", Value: "must-not-persist", Path: "/"})
				w.WriteHeader(http.StatusOK)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "anonymous-probe", Value: "must-not-persist", Path: "/"})
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session-rejected", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fixture-token"}`))
	}))
	defer srv.Close()

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	ts.httpCfg.CookieDir = t.TempDir()
	res, err := ts.credentialVerify().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"credential_id":1,"token_field":"access_token","verify_url":%q}`, srv.URL+"/admin")), nil)
	if err != nil || res.IsError {
		t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"cookie_verified":false`) || !strings.Contains(res.Flatten(), `"token_verified":true`) {
		t.Fatalf("token-only proof was not isolated: %s", res.Flatten())
	}
	var tokenID int64
	for id, credential := range svc.items {
		if credential.Kind == "token" {
			tokenID = id
		}
	}
	if tokenID == 0 {
		t.Fatal("token credential was not stored")
	}
	channels := ts.channels.(*verifyChannelStore).upserts
	if len(channels) != 1 {
		t.Fatalf("channels = %+v, want one account channel", channels)
	}
	if got := strings.Join(channels[0].Capabilities, ","); got != "http_header" {
		t.Fatalf("capabilities = %q, want only http_header", got)
	}
	if channels[0].CredentialID == nil || *channels[0].CredentialID != tokenID {
		t.Fatalf("channel credential = %v, want token credential %d", channels[0].CredentialID, tokenID)
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptOK {
		t.Fatalf("recorded = %v, want one auth_ok cell", svc.recorded)
	}
	data, err := os.ReadFile(filepath.Join(ts.httpCfg.CookieDir, "default.cookies"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "token-probe") || strings.Contains(string(data), "anonymous-probe") {
		t.Fatalf("probe-only cookie entered the persistent session:\n%s", data)
	}
}

// A protected resource may rotate the session cookie while proving it. The
// renewed value must replace the stored one, keep the stored path and security
// attributes, and authenticate a later request that loads the session file.
func TestCredentialVerifyHTTPRotatedCookiePersists(t *testing.T) {
	valid := map[string]bool{"old-session": true}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "old-session", Path: "/app", Secure: true, HttpOnly: true})
			w.WriteHeader(http.StatusOK)
		case "/app/admin":
			cookie, err := r.Cookie("sid")
			if err != nil || !valid[cookie.Value] {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if cookie.Value == "old-session" {
				delete(valid, "old-session")
				valid["rotated-session"] = true
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "rotated-session"})
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("rotated session"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ts, _ := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	ts.httpCfg.CookieDir = t.TempDir()
	res, err := newHTTPVerifyTool(ts).Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"credential_id":1,"endpoint":%q,"verify_url":%q,"insecure_tls":true}`, srv.URL, srv.URL+"/app/admin")), nil)
	if err != nil || res.IsError {
		t.Fatalf("login failed: err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"verified":true`) || !strings.Contains(res.Flatten(), `"cookie_verified":true`) {
		t.Fatalf("rotated cookie did not prove the login: %s", res.Flatten())
	}

	data, err := os.ReadFile(filepath.Join(ts.httpCfg.CookieDir, "default.cookies"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "\tsid\t") {
			rows = append(rows, line)
		}
	}
	if len(rows) != 1 {
		t.Fatalf("cookie file kept %d sid rows, want the rotated one only:\n%s", len(rows), data)
	}
	cols := strings.Split(rows[0], "\t")
	if len(cols) != 7 || cols[0] != "127.0.0.1" || cols[1] != "FALSE" || cols[2] != "/app" ||
		cols[3] != "FALSE" || cols[6] != "rotated-session" {
		t.Fatalf("rotated cookie has incorrect scope or security attributes: %q", rows[0])
	}

	text, isErr, err := callHTTPTool(t, HTTPRequestConfig{CookieDir: ts.httpCfg.CookieDir},
		fmt.Sprintf(`{"url":%q,"insecure_tls":true}`, srv.URL+"/app/admin"))
	if err != nil || isErr || !strings.Contains(text, "HTTP 200") {
		t.Fatalf("persisted rotated session did not authenticate: err=%v isErr=%v text=%s", err, isErr, text)
	}
}

// Neither a cookie nor a token reads the protected resource: the login result
// stays unknown and no account capability is registered.
func TestCredentialVerifyHTTPNeitherCredentialProvesLogin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session-rejected", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"rejected-token"}`))
	}))
	defer srv.Close()

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	ts.httpCfg.CookieDir = t.TempDir()
	res, err := ts.credentialVerify().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"credential_id":1,"token_field":"access_token","verify_url":%q}`, srv.URL+"/admin")), nil)
	if err != nil || res.IsError {
		t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
	}
	flattened := res.Flatten()
	if !strings.Contains(flattened, `"verified":false`) ||
		!strings.Contains(flattened, `"cookie_verified":false`) ||
		!strings.Contains(flattened, `"token_verified":false`) {
		t.Fatalf("rejected credentials were reported as success: %s", flattened)
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptUnknown {
		t.Fatalf("recorded = %v, want one unknown cell", svc.recorded)
	}
	if channels := ts.channels.(*verifyChannelStore).upserts; len(channels) != 0 {
		t.Fatalf("rejected credentials registered channels: %+v", channels)
	}
}

// Both credentials independently read the protected resource. Each proven
// capability is registered once, and the login is recorded as a success.
func TestCredentialVerifyHTTPCookieAndTokenEachProven(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			cookieOK := false
			if cookie, err := r.Cookie("sid"); err == nil && cookie.Value == "session-ok" {
				cookieOK = true
			}
			tokenOK := r.Header.Get("Authorization") == "Bearer fixture-token"
			if cookieOK || tokenOK {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session-ok", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fixture-token"}`))
	}))
	defer srv.Close()

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	ts.httpCfg.CookieDir = t.TempDir()
	res, err := ts.credentialVerify().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"credential_id":1,"token_field":"access_token","verify_url":%q}`, srv.URL+"/admin")), nil)
	if err != nil || res.IsError {
		t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"cookie_verified":true`) || !strings.Contains(res.Flatten(), `"token_verified":true`) {
		t.Fatalf("independent proofs were not both recorded: %s", res.Flatten())
	}
	var tokenID int64
	for id, credential := range svc.items {
		if credential.Kind == "token" {
			tokenID = id
		}
	}
	channels := ts.channels.(*verifyChannelStore).upserts
	if len(channels) != 1 {
		t.Fatalf("channels = %+v, want one account channel", channels)
	}
	if got := strings.Join(channels[0].Capabilities, ","); got != "http_cookie,http_header" {
		t.Fatalf("capabilities = %q, want both proven capabilities", got)
	}
	if tokenID == 0 || channels[0].CredentialID == nil || *channels[0].CredentialID != tokenID {
		t.Fatalf("channel credential = %v, want token credential %d", channels[0].CredentialID, tokenID)
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptOK {
		t.Fatalf("recorded = %v, want one auth_ok cell", svc.recorded)
	}
}

// The verify URL must stay on the login origin: a sibling service on another
// port cannot prove this login.
func TestCredentialVerifyHTTPVerifyURLMustShareLoginPort(t *testing.T) {
	var otherHits int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherHits++
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer other.Close()
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session-ok", Path: "/"})
		w.WriteHeader(http.StatusOK)
	}))
	defer login.Close()

	ts, svc := newVerifyToolSet(t, login.URL, "alice", "s3cr3t")
	res, err := newHTTPVerifyTool(ts).Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"credential_id":1,"endpoint":%q,"verify_url":%q}`, login.URL, other.URL+"/admin")), nil)
	if err != nil || res.IsError {
		t.Fatalf("login failed: err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "相同端口") {
		t.Fatalf("cross-port verify URL was not refused: %s", res.Flatten())
	}
	if otherHits != 0 {
		t.Fatalf("cross-port verify URL sent %d requests", otherHits)
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptUnknown {
		t.Fatalf("recorded = %v, want one unknown cell", svc.recorded)
	}
}

// A TLS login cannot be verified over plain HTTP on the same host and port.
func TestCredentialVerifyHTTPRefusesProtocolDowngrade(t *testing.T) {
	var requests int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session-ok", Path: "/"})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	res, err := newHTTPVerifyTool(ts).Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"credential_id":1,"endpoint":%q,"insecure_tls":true,"verify_url":%q}`, srv.URL, "http://"+host+"/admin")), nil)
	if err != nil || res.IsError {
		t.Fatalf("login failed: err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "相同协议") {
		t.Fatalf("protocol downgrade was not refused: %s", res.Flatten())
	}
	if requests != 1 {
		t.Fatalf("downgraded verify URL sent %d requests, want only the login", requests)
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "https:"+db.AttemptUnknown {
		t.Fatalf("recorded = %v, want one unknown cell", svc.recorded)
	}
}

// Userinfo in verify_url hides a second credential and is refused before any
// request is sent.
func TestCredentialVerifyHTTPRefusesVerifyURLUserInfo(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session-ok", Path: "/"})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	res, err := newHTTPVerifyTool(ts).Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"credential_id":1,"endpoint":%q,"verify_url":%q}`, srv.URL, "http://user:topsecret@"+host+"/admin")), nil)
	if err != nil || res.IsError {
		t.Fatalf("login failed: err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "用户信息") {
		t.Fatalf("userinfo verify URL was not refused: %s", res.Flatten())
	}
	if strings.Contains(res.Flatten(), "topsecret") {
		t.Fatalf("userinfo secret leaked into the result: %s", res.Flatten())
	}
	if requests != 1 {
		t.Fatalf("userinfo verify URL sent %d requests, want only the login", requests)
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptUnknown {
		t.Fatalf("recorded = %v, want one unknown cell", svc.recorded)
	}
}

// A rate-limited or failing anonymous request is not an authorization
// challenge; a 2xx session response must not turn it into success.
func TestCredentialVerifyHTTPAnonymousThrottleOrErrorStaysUnknown(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/admin" {
					if cookie, err := r.Cookie("sid"); err != nil || cookie.Value != "session-ok" {
						w.WriteHeader(status)
						return
					}
					w.WriteHeader(http.StatusOK)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session-ok", Path: "/"})
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
			res, err := newHTTPVerifyTool(ts).Call(context.Background(), json.RawMessage(fmt.Sprintf(
				`{"credential_id":1,"endpoint":%q,"verify_url":%q}`, srv.URL, srv.URL+"/admin")), nil)
			if err != nil || res.IsError {
				t.Fatalf("login failed: err=%v result=%s", err, res.Flatten())
			}
			if !strings.Contains(res.Flatten(), `"verified":false`) {
				t.Fatalf("anonymous HTTP %d proved the login: %s", status, res.Flatten())
			}
			if !strings.Contains(res.Flatten(), "不构成明确的未授权对照") {
				t.Fatalf("anonymous HTTP %d note is not explicit: %s", status, res.Flatten())
			}
			if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptUnknown {
				t.Fatalf("recorded = %v, want one unknown cell", svc.recorded)
			}
		})
	}
}

// 401 and 403 are explicit authorization challenges; with a readable session
// response they prove the login.
func TestCredentialVerifyHTTPExplicitUnauthorizedBaselineProvesLogin(t *testing.T) {
	for _, baseline := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(strconv.Itoa(baseline), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/admin" {
					if cookie, err := r.Cookie("sid"); err != nil || cookie.Value != "session-ok" {
						w.WriteHeader(baseline)
						return
					}
					w.WriteHeader(http.StatusOK)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session-ok", Path: "/"})
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
			res, err := newHTTPVerifyTool(ts).Call(context.Background(), json.RawMessage(fmt.Sprintf(
				`{"credential_id":1,"endpoint":%q,"verify_url":%q}`, srv.URL, srv.URL+"/admin")), nil)
			if err != nil || res.IsError {
				t.Fatalf("login failed: err=%v result=%s", err, res.Flatten())
			}
			if !strings.Contains(res.Flatten(), `"verified":true`) {
				t.Fatalf("anonymous HTTP %d with session 200 was not proof: %s", baseline, res.Flatten())
			}
			if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptOK {
				t.Fatalf("recorded = %v, want one auth_ok cell", svc.recorded)
			}
		})
	}
}

// A verify URL that redirects is not followed: the anonymous 3xx cannot be
// replaced by a readable response from another origin.
func TestCredentialVerifyHTTPVerifyURLRedirectNotFollowed(t *testing.T) {
	var crossHits int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		crossHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			if cookie, err := r.Cookie("sid"); err != nil || cookie.Value != "session-ok" {
				w.Header().Set("Location", other.URL+"/admin")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session-ok", Path: "/"})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	res, err := newHTTPVerifyTool(ts).Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"credential_id":1,"endpoint":%q,"verify_url":%q}`, srv.URL, srv.URL+"/admin")), nil)
	if err != nil || res.IsError {
		t.Fatalf("login failed: err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"verified":false`) || !strings.Contains(res.Flatten(), "重定向") {
		t.Fatalf("redirected verify URL was not refused: %s", res.Flatten())
	}
	if crossHits != 0 {
		t.Fatalf("verify probe followed the redirect %d times", crossHits)
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptUnknown {
		t.Fatalf("recorded = %v, want one unknown cell", svc.recorded)
	}
}

func TestCredentialVerifyHTTP2xxWithoutCookieRecordsUnknown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(`{"credential_id":1}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptUnknown {
		t.Fatalf("cookie-less 2xx result = %v, want one %s cell", svc.recorded, db.AttemptUnknown)
	}
	if !strings.Contains(res.Flatten(), "unverified") || !strings.Contains(res.Flatten(), db.AttemptUnknown) {
		t.Fatalf("cookie-less 2xx did not report an unknown outcome: %s", res.Flatten())
	}
}

func TestCredentialVerifyHTTPTokenBodyStoresHeaderCredential(t *testing.T) {
	const rawToken = "fixture-token-value"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"` + rawToken + `"}`))
	}))
	defer srv.Close()
	ts, svc := newVerifyToolSet(t, srv.URL, "alice", "s3cr3t")
	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(`{"credential_id":1,"token_field":"access_token"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
	}
	if strings.Contains(res.Flatten(), rawToken) {
		t.Fatalf("token leaked into result: %s", res.Flatten())
	}
	if len(svc.recorded) != 1 || svc.recorded[0] != "http:"+db.AttemptUnknown {
		t.Fatalf("recorded = %v, want one unknown cell: a stored token is not proof", svc.recorded)
	}
	found := false
	for id, credential := range svc.items {
		if credential.Kind != "token" {
			continue
		}
		found = true
		if credential.HeaderName != "Authorization" {
			t.Fatalf("token header = %q", credential.HeaderName)
		}
		if got := svc.secrets[id]; got != "Bearer "+rawToken {
			t.Fatalf("stored token = %q", got)
		}
	}
	if !found {
		t.Fatalf("token credential not stored: %+v", svc.items)
	}
}

// 401 is a definite rejection; 403/429 can be produced by a WAF or gateway
// before authentication, and other statuses do not prove the credential wrong.
func TestCredentialVerifyHTTPFailureClasses(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		wantStatus string
		wantKind   string
	}{
		{"unauthorized", http.StatusUnauthorized, db.AttemptFail, db.AttemptErrorAuthRejected},
		{"forbidden", http.StatusForbidden, db.AttemptUnknown, db.AttemptErrorTargetDenied},
		{"throttled", http.StatusTooManyRequests, db.AttemptUnknown, db.AttemptErrorTargetDenied},
		{"server error", http.StatusInternalServerError, db.AttemptUnknown, db.AttemptErrorUnknown},
		{"redirect", http.StatusFound, db.AttemptUnknown, db.AttemptErrorUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.status == http.StatusFound {
					w.Header().Set("Location", "/next")
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()

			base := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
			svc := &cellRecordingService{verifyCredentialService: base}
			cred, err := svc.StoreCandidate(1, db.TaskCredential{
				Role: "web", Kind: "password", Username: "alice", Endpoint: srv.URL, Protocol: "http",
			}, "s3cr3t")
			if err != nil {
				t.Fatal(err)
			}
			ts := NewToolSet(nil, "")
			ts.SetTaskID(1)
			ts.SetCredentialService(svc)
			ts.SetCredentialAttemptLimit(5)
			ts.loginEgressCheck = func(_ context.Context, _, _ string, _ int, _ string) error { return nil }

			res, err := ts.credentialVerify().Call(context.Background(),
				json.RawMessage(fmt.Sprintf(`{"credential_id":%d,"network_zone":"global"}`, cred.ID)), nil)
			if err != nil || res.IsError {
				t.Fatalf("verify failed: err=%v result=%s", err, res.Flatten())
			}
			if len(svc.statuses) != 1 || svc.statuses[0] != "http:"+tc.wantStatus {
				t.Fatalf("matrix status = %v, want %s", svc.statuses, tc.wantStatus)
			}
			if len(svc.errorKind) != 1 || svc.errorKind[0] != tc.wantKind {
				t.Fatalf("error kind = %v, want %s", svc.errorKind, tc.wantKind)
			}
			if svc.keys[0].Identity != "alice" || svc.keys[0].Zone != "global" {
				t.Fatalf("cell key = %+v, want alice/global", svc.keys[0])
			}
			if !strings.Contains(res.Flatten(), tc.wantStatus) {
				t.Fatalf("result does not report %s: %s", tc.wantStatus, res.Flatten())
			}
		})
	}
}

func TestSessionLoginAttemptBudgetUsesIdentityAndZone(t *testing.T) {
	svc := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
	cred, err := svc.StoreCandidate(1, db.TaskCredential{
		Role: "web", Kind: "password", Username: "alice",
		Endpoint: "https://login.example.invalid/", Protocol: "https",
	}, "s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	svc.used = 5
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(5)
	egressChecked := false
	ts.loginEgressCheck = func(_ context.Context, _, _ string, _ int, _ string) error {
		egressChecked = true
		return nil
	}
	res, err := newHTTPVerifyTool(ts).Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"credential_id":%d,"endpoint":"https://login.example.invalid/","network_zone":"global"}`, cred.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "单目标上限") {
		t.Fatalf("attempt cap was not enforced: %s", res.Flatten())
	}
	if !egressChecked {
		t.Fatal("outbound check was skipped before attempt reservation")
	}
	if svc.countKey.Identity != "alice" || svc.countKey.Zone != "global" {
		t.Fatalf("attempt budget key = %+v, want alice/global", svc.countKey)
	}
}

// A local egress refusal never sends the credential, so it must not create an
// authentication cell or consume the target budget.
func TestCredentialVerifySSHRefusesEgressWithoutAttempt(t *testing.T) {
	base := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
	svc := &cellRecordingService{verifyCredentialService: base}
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
		`{"credential_id":%d,"target":"127.0.0.1:22","protocol":"ssh"}`, cred.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "出站") {
		t.Fatalf("SSH verify was not refused by the outbound gate: %s", res.Flatten())
	}
	if len(svc.statuses) != 0 {
		t.Fatalf("egress refusal wrote an authentication cell: %v", svc.statuses)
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
	if !res.IsError || !strings.Contains(res.Flatten(), "预留尝试次数失败") {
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
	sibling := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/home" {
			if cookie, err := r.Cookie("sid"); err != nil || cookie.Value != "ok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		hits++
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ok", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fixture-token"}`))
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
	ts.loginEgressCheck = func(_ context.Context, _, _ string, _ int, _ string) error { return nil }

	res, err := ts.credentialVerify().Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"credential_id":%d,"token_field":"access_token","verify_url":%q}`, cred.ID, sibling.URL+"/home")), nil)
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
	ts.loginEgressCheck = func(_ context.Context, _, _ string, _ int, _ string) error { return nil }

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
// refuses before dialing; a local policy refusal never sends the credential and
// therefore creates no authentication attempt.
func TestCredentialVerifyDBDispatchRefusesBeforeAttempt(t *testing.T) {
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
	if !res.IsError || !strings.Contains(res.Flatten(), "出站") {
		t.Fatalf("unguarded MySQL verification was not refused: %s", res.Flatten())
	}
	if len(svc.recorded) != 0 {
		t.Fatalf("egress refusal wrote an authentication cell: %v", svc.recorded)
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

func TestSSHSinglePasswordSubmission(t *testing.T) {
	for _, interactiveOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("interactive_only=%t", interactiveOnly), func(t *testing.T) {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := ssh.NewSignerFromKey(key)
			if err != nil {
				t.Fatal(err)
			}
			requests := make(chan string, 4)
			config := &ssh.ServerConfig{KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
				for range 2 {
					answers, err := challenge("", "", []string{"Password:"}, []bool{false})
					if err != nil {
						return nil, err
					}
					requests <- answers[0]
				}
				return nil, errors.New("rejected")
			}}
			if !interactiveOnly {
				config.PasswordCallback = func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
					requests <- string(password)
					return nil, errors.New("rejected")
				}
			}
			config.AddHostKey(signer)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := listener.Accept()
				if err == nil {
					serveTestSSHConn(conn, config)
				}
			}()
			port := listener.Addr().(*net.TCPAddr).Port
			ts := NewToolSet(nil, "")
			client, _, err := ts.verifySSHCredential(context.Background(), "", "127.0.0.1", port, "alice", "secret", 5*time.Second)
			if client != nil {
				client.Close()
			}
			if err == nil {
				t.Fatal("rejected authentication succeeded")
			}
			<-done
			close(requests)
			var got []string
			for request := range requests {
				got = append(got, request)
			}
			if len(got) != 1 || got[0] != "secret" {
				t.Fatalf("password submissions = %v, want one", got)
			}
		})
	}
}

func TestSessionLoginRejectsCredentialFieldOverrides(t *testing.T) {
	for _, field := range []string{"account", "secret"} {
		t.Run(field, func(t *testing.T) {
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ }))
			defer srv.Close()
			ts, svc := newVerifyToolSet(t, srv.URL, "alice", "password")
			input := fmt.Sprintf(`{"credential_id":1,"endpoint":%q,"username_field":"account","password_field":"secret","extra_fields":{%q:"replacement"}}`, srv.URL, field)
			result, err := newHTTPVerifyTool(ts).Call(context.Background(), json.RawMessage(input), nil)
			if err != nil || !result.IsError || !strings.Contains(result.Flatten(), "extra_fields") {
				t.Fatalf("result=%s err=%v", result.Flatten(), err)
			}
			if requests != 0 || svc.used != 0 {
				t.Fatalf("requests=%d attempts=%d", requests, svc.used)
			}
		})
	}
}

func TestSessionLoginRejectsMatchingCredentialFields(t *testing.T) {
	for _, fields := range []struct{ username, password string }{
		{"account", "account"},
		{" username ", "username"},
		{"", "username"},
		{"password", ""},
	} {
		t.Run(fmt.Sprintf("%q_%q", fields.username, fields.password), func(t *testing.T) {
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ }))
			defer srv.Close()
			ts, svc := newVerifyToolSet(t, srv.URL, "alice", "password")
			input, err := json.Marshal(sessionLoginInput{CredentialID: 1, Endpoint: srv.URL, UsernameField: fields.username, PasswordField: fields.password})
			if err != nil {
				t.Fatal(err)
			}
			result, err := newHTTPVerifyTool(ts).Call(context.Background(), input, nil)
			if err != nil || !result.IsError {
				t.Fatalf("result=%s err=%v", result.Flatten(), err)
			}
			if requests != 0 || svc.used != 0 {
				t.Fatalf("requests=%d attempts=%d", requests, svc.used)
			}
		})
	}
}
