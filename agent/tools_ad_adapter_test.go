package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	actool "github.com/Autumn-27/norma/tool"
)

type adTestReservation struct {
	identity string
	host     string
	port     int
	protocol string
}

type adTestSettlement struct {
	status    string
	errorKind string
	detail    string
	consume   bool
}

type adTestCredentialService struct {
	*fakeCredentialService
	mu              sync.Mutex
	breakerAllowed  bool
	breakerReason   string
	used            int
	reservations    []adTestReservation
	settlements     []adTestSettlement
	released        int
	releaseErr      error
	settleErr       error
	nextReservation int64
	decryptErr      error
}

func (s *adTestCredentialService) CheckBreaker(int64, int64, time.Time) (bool, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.breakerAllowed, s.breakerReason, nil
}

func (s *adTestCredentialService) Decrypt(taskID, id int64) (string, *db.TaskCredential, error) {
	s.mu.Lock()
	err := s.decryptErr
	s.mu.Unlock()
	if err != nil {
		return "", nil, err
	}
	return s.fakeCredentialService.Decrypt(taskID, id)
}

func (s *adTestCredentialService) ReserveCredentialAttempt(_ int64, _ int64, host string, port int, protocol string, key db.CredentialCellKey, limit int) (db.CredentialAttemptReservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.breakerAllowed {
		return db.CredentialAttemptReservation{BreakerReason: s.breakerReason, Limit: limit}, nil
	}
	if s.used >= limit {
		return db.CredentialAttemptReservation{Used: s.used, Limit: limit}, nil
	}
	s.used++
	s.nextReservation++
	s.reservations = append(s.reservations, adTestReservation{
		identity: key.Identity, host: host, port: port, protocol: protocol,
	})
	return db.CredentialAttemptReservation{
		Allowed: true, Used: s.used, Limit: limit, ReservationID: s.nextReservation,
		Identity: key.Identity, NetworkZone: key.Zone,
	}, nil
}

func (s *adTestCredentialService) ReleaseCredentialAttempt(int64, int64, int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.released++
	if s.releaseErr != nil {
		return s.releaseErr
	}
	if s.used > 0 {
		s.used--
	}
	return nil
}

func (s *adTestCredentialService) RecordReservedCredentialOutcomeDetail(_ int64, _ int64, _ int64, status, errorKind, detail string, _ time.Time, consume bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.settleErr != nil {
		return s.settleErr
	}
	s.settlements = append(s.settlements, adTestSettlement{
		status: status, errorKind: errorKind, detail: detail, consume: consume,
	})
	if !consume && s.used > 0 {
		s.used--
	}
	return nil
}

func newADAdapterTestToolSet(t *testing.T, targetIP string) (*ToolSet, *adTestCredentialService, db.TaskCredential) {
	t.Helper()
	svc := &adTestCredentialService{
		fakeCredentialService: newFakeCredentialService(),
		breakerAllowed:        true,
	}
	cred, err := svc.StoreCandidate(1, db.TaskCredential{
		Role: "ad", Kind: "password", Username: `CORP\Alice`, Protocol: "smb", Health: "unknown",
	}, "S3cretPass!")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(1)
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(5)
	ts.SetArtifactRoots(t.TempDir())
	guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		return nil, []db.AssetInterceptRule{{Action: "allow", Enabled: true, Kind: "exact_ip", Pattern: targetIP}}, nil
	})
	_, network, err := net.ParseCIDR(targetIP + "/32")
	if err != nil {
		t.Fatal(err)
	}
	guard.SetAuthorizedCIDRsLoader(func(int64) ([]*net.IPNet, error) {
		return []*net.IPNet{network}, nil
	})
	guard.SetResolver(func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP(targetIP)}, nil
	})
	ts.SetEgressGuard(guard)
	return ts, svc, cred
}

type adRunCapture struct {
	called bool
	path   string
	args   []string
	dir    string
}

func stubADAdapter(t *testing.T, result adAdapterRunResult, output string) *adRunCapture {
	t.Helper()
	prevLook := adAdapterLookPath
	prevCommand := adAdapterCommand
	t.Cleanup(func() {
		adAdapterLookPath = prevLook
		adAdapterCommand = prevCommand
	})
	capture := &adRunCapture{}
	adAdapterLookPath = func(name string) (string, error) {
		return "/fake/bin/" + name, nil
	}
	adAdapterCommand = func(_ context.Context, path string, args []string, dir string, out io.Writer) adAdapterRunResult {
		capture.called = true
		capture.path = path
		capture.args = append([]string(nil), args...)
		capture.dir = dir
		if output != "" {
			_, _ = io.WriteString(out, output)
		}
		return result
	}
	return capture
}

func adSuccessResult() adAdapterRunResult {
	return adAdapterRunResult{ExitCode: 0, Started: true}
}

func callADAdapter(t *testing.T, ts *ToolSet, payload map[string]any) (actool.Result, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ts.adAdapter().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("ad_adapter call error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil && !res.IsError {
		t.Fatalf("ad_adapter result is not JSON: %v\n%s", err, res.Flatten())
	}
	return res, out
}

func TestADAdapterArgvAndNormalizationForAllActions(t *testing.T) {
	const secret = "S3cretPass!"
	cases := []struct {
		name           string
		action         string
		target         string
		domain         string
		credUsername   string
		wantExeSuffix  string
		wantArgs       []string
		wantDomain     string
		wantUsername   string
		wantTarget     string
		wantPort       int
		wantProtocol   string
		wantCertipyDir bool
	}{
		{
			name: "nxc smb users", action: "nxc_smb_users", target: "DC01.Corp.Local", credUsername: `CORP\Alice`,
			wantExeSuffix: "nxc", wantArgs: []string{"smb", "dc01.corp.local", "-u", "Alice", "-p", secret, "-d", "corp", "--users"},
			wantDomain: "corp", wantUsername: "Alice", wantTarget: "dc01.corp.local", wantPort: 445, wantProtocol: "smb",
		},
		{
			name: "nxc smb groups explicit domain", action: "nxc_smb_groups", target: "10.1.2.3", domain: " Other.COM. ",
			credUsername: `CORP\Alice`, wantExeSuffix: "nxc",
			wantArgs:   []string{"smb", "10.1.2.3", "-u", "Alice", "-p", secret, "-d", "other.com", "--groups"},
			wantDomain: "other.com", wantUsername: "Alice", wantTarget: "10.1.2.3", wantPort: 445, wantProtocol: "smb",
		},
		{
			name: "nxc ldap users derived upn", action: "nxc_ldap_users", target: "dc01.corp.local",
			credUsername: "Alice@CORP.LOCAL", wantExeSuffix: "nxc",
			wantArgs:   []string{"ldap", "dc01.corp.local", "-u", "Alice", "-p", secret, "-d", "corp.local", "--users"},
			wantDomain: "corp.local", wantUsername: "Alice", wantTarget: "dc01.corp.local", wantPort: 389, wantProtocol: "ldap",
		},
		{
			name: "impacket getadusers", action: "impacket_getadusers", target: "dc01.corp.local",
			credUsername: `ATLAS\Bob`, wantExeSuffix: "impacket-GetADUsers",
			wantArgs:   []string{"atlas/Bob:" + secret, "-all", "-dc-ip", "dc01.corp.local"},
			wantDomain: "atlas", wantUsername: "Bob", wantTarget: "dc01.corp.local", wantPort: 389, wantProtocol: "ldap",
		},
		{
			name: "impacket getuserspns", action: "impacket_getuserspns", target: "dc01.corp.local",
			credUsername: "Bob@Atlas.Local", wantExeSuffix: "impacket-GetUserSPNs",
			wantArgs:   []string{"atlas.local/Bob:" + secret, "-dc-ip", "dc01.corp.local"},
			wantDomain: "atlas.local", wantUsername: "Bob", wantTarget: "dc01.corp.local", wantPort: 389, wantProtocol: "kerberos",
		},
		{
			name: "certipy find", action: "certipy_find", target: "dc01.corp.local",
			credUsername: "carol@CORP.LOCAL", wantExeSuffix: "certipy",
			wantArgs:   []string{"find", "-u", "carol@corp.local", "-p", secret, "-dc-ip", "dc01.corp.local"},
			wantDomain: "corp.local", wantUsername: "carol", wantTarget: "dc01.corp.local", wantPort: 389, wantProtocol: "adcs",
			wantCertipyDir: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
			item := svc.items[cred.ID]
			item.Username = tc.credUsername
			svc.items[cred.ID] = item
			capture := stubADAdapter(t, adSuccessResult(), "enumerated")

			payload := map[string]any{"action": tc.action, "target": tc.target, "credential_id": cred.ID}
			if tc.domain != "" {
				payload["domain"] = tc.domain
			}
			res, out := callADAdapter(t, ts, payload)
			if res.IsError {
				t.Fatalf("ad_adapter failed: %s", res.Flatten())
			}
			if !capture.called || !strings.HasSuffix(capture.path, tc.wantExeSuffix) {
				t.Fatalf("executable = %q called=%v, want suffix %q", capture.path, capture.called, tc.wantExeSuffix)
			}
			if len(capture.args) != len(tc.wantArgs) {
				t.Fatalf("argv = %#v, want %#v", capture.args, tc.wantArgs)
			}
			for i := range tc.wantArgs {
				if capture.args[i] != tc.wantArgs[i] {
					t.Fatalf("argv[%d] = %q, want %q; full=%#v", i, capture.args[i], tc.wantArgs[i], capture.args)
				}
			}
			for _, arg := range capture.args {
				if tc.action == "impacket_getuserspns" && strings.EqualFold(strings.TrimSpace(arg), "-request") {
					t.Fatalf("GetUserSPNs must stay read-only, got argv %#v", capture.args)
				}
				if tc.action == "certipy_find" && strings.EqualFold(strings.TrimSpace(arg), "-save") {
					t.Fatalf("certipy must not use write/save flags: %#v", capture.args)
				}
			}
			if tc.wantCertipyDir {
				if capture.dir == "" {
					t.Fatal("certipy_find did not use an isolated working directory")
				}
				rel, err := filepath.Rel(ts.artifactRoots[0], capture.dir)
				if err != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
					t.Fatalf("certipy workdir %q is outside task root %q", capture.dir, ts.artifactRoots[0])
				}
				if _, err := os.Stat(capture.dir); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("certipy workdir %q was not cleaned up: %v", capture.dir, err)
				}
			} else if capture.dir != "" {
				t.Fatalf("%s unexpectedly set workdir %q", tc.action, capture.dir)
			}
			if out["action"] != tc.action || out["target"] != tc.wantTarget || out["username"] != tc.wantUsername ||
				out["domain"] != tc.wantDomain || out["success"] != true || out["exit_code"].(float64) != 0 {
				t.Fatalf("result fields = %#v", out)
			}
			if intValue(out["port"]) != tc.wantPort || out["protocol"] != tc.wantProtocol {
				t.Fatalf("result port/protocol = %v/%v", out["port"], out["protocol"])
			}
			if strings.Contains(res.Flatten(), secret) {
				t.Fatalf("secret leaked into result: %s", res.Flatten())
			}
			svc.mu.Lock()
			defer svc.mu.Unlock()
			if len(svc.reservations) != 1 {
				t.Fatalf("reservations = %+v, want 1", svc.reservations)
			}
			gotRes := svc.reservations[0]
			if gotRes.identity != tc.wantUsername || gotRes.host != tc.wantTarget ||
				gotRes.port != tc.wantPort || gotRes.protocol != tc.wantProtocol {
				t.Fatalf("reservation = %+v", gotRes)
			}
			if len(svc.settlements) != 1 || svc.settlements[0].status != db.AttemptOK || !svc.settlements[0].consume {
				t.Fatalf("settlements = %+v, want one consumed auth_ok", svc.settlements)
			}
		})
	}
}

func TestADAdapterNXCWithoutDomainOmitsDomainFlag(t *testing.T) {
	ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
	item := svc.items[cred.ID]
	item.Username = "Alice"
	svc.items[cred.ID] = item
	capture := stubADAdapter(t, adSuccessResult(), "ok")
	res, out := callADAdapter(t, ts, map[string]any{
		"action": "nxc_smb_users", "target": "dc01", "credential_id": cred.ID,
	})
	if res.IsError {
		t.Fatalf("nxc without domain failed: %s", res.Flatten())
	}
	want := []string{"smb", "dc01", "-u", "Alice", "-p", "S3cretPass!", "--users"}
	if strings.Join(capture.args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("argv = %#v, want %#v", capture.args, want)
	}
	if out["domain"] != "" {
		t.Fatalf("domain = %v, want empty", out["domain"])
	}
}

func TestADAdapterRejectsInvalidInputAndCredentialStates(t *testing.T) {
	ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
	capture := stubADAdapter(t, adSuccessResult(), "ok")
	base := func() map[string]any {
		return map[string]any{"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID}
	}

	checkError := func(t *testing.T, payload map[string]any, want ...string) {
		t.Helper()
		res, _ := callADAdapter(t, ts, payload)
		if !res.IsError {
			t.Fatalf("payload %#v succeeded: %s", payload, res.Flatten())
		}
		text := res.Flatten()
		for _, part := range want {
			if !strings.Contains(text, part) {
				t.Fatalf("error %q missing %q", text, part)
			}
		}
		if strings.Contains(text, "S3cretPass!") {
			t.Fatalf("error leaked secret: %s", text)
		}
	}

	payload := base()
	payload["username"] = "plain"
	checkError(t, payload, "credential_id")
	payload = base()
	payload["password"] = "plain"
	checkError(t, payload, "credential_id")

	payload = base()
	payload["credential_id"] = 0
	checkError(t, payload, "credential_id")
	payload = base()
	payload["credential_id"] = -3
	checkError(t, payload, "credential_id")
	payload = base()
	payload["credential_id"] = 999
	checkError(t, payload, "不存在", "不属于")

	item := svc.items[cred.ID]
	item.TaskID = 2
	svc.items[cred.ID] = item
	checkError(t, map[string]any{"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID}, "不属于")
	item.TaskID = 1
	item.Kind = "ssh_key"
	svc.items[cred.ID] = item
	checkError(t, base(), "password")
	item.Kind = "hash"
	svc.items[cred.ID] = item
	checkError(t, base(), "password")
	item.Kind = "password"
	svc.items[cred.ID] = item

	item.Username = ""
	svc.items[cred.ID] = item
	checkError(t, base(), "用户名")
	item.Username = "Alice"
	svc.items[cred.ID] = item
	checkError(t, map[string]any{"action": "impacket_getadusers", "target": "10.1.2.3", "credential_id": cred.ID}, "domain")
	checkError(t, map[string]any{"action": "certipy_find", "target": "10.1.2.3", "credential_id": cred.ID}, "domain")
	item.Username = `CORP\Alice`
	svc.items[cred.ID] = item

	svc.secrets[cred.ID] = ""
	checkError(t, base(), "口令")
	svc.secrets[cred.ID] = "bad\x00secret"
	checkError(t, base(), "NUL")
	svc.secrets[cred.ID] = "S3cretPass!"
	svc.decryptErr = errors.New("vault unavailable")
	checkError(t, base(), "解密")
	svc.decryptErr = nil

	for _, target := range []string{
		"http://10.1.2.3", "/etc/passwd", "10.1.2.3/x", "10.1.2.3 445",
		"10.1.2.3\x00", "10.1.2.3:445", "[::1]",
	} {
		payload = base()
		payload["target"] = target
		checkError(t, payload, "target")
	}
	for _, timeout := range []int{999, 180001, -1} {
		payload = base()
		payload["timeout_ms"] = timeout
		checkError(t, payload, "timeout_ms")
	}
	payload = base()
	payload["action"] = "nope"
	checkError(t, payload, "action")
	if capture.called {
		t.Fatal("runner was called for invalid input")
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if svc.used != 0 || len(svc.reservations) != 0 || len(svc.settlements) != 0 {
		t.Fatalf("invalid input consumed budget: used=%d reservations=%+v settlements=%+v",
			svc.used, svc.reservations, svc.settlements)
	}
}

func TestADAdapterRedactsSecretsTruncatesOutputAndClassifiesFailures(t *testing.T) {
	t.Run("success output redacted", func(t *testing.T) {
		ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
		capture := stubADAdapter(t, adSuccessResult(), "user Alice password S3cretPass! ok")
		res, out := callADAdapter(t, ts, map[string]any{
			"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID,
		})
		if res.IsError {
			t.Fatalf("adapter failed: %s", res.Flatten())
		}
		if !capture.called {
			t.Fatal("runner was not called")
		}
		output, _ := out["output"].(string)
		if strings.Contains(output, "S3cretPass!") || !strings.Contains(output, "[REDACTED]") {
			t.Fatalf("output not redacted: %q", output)
		}
		if strings.Contains(res.Flatten(), "S3cretPass!") {
			t.Fatalf("secret leaked into result JSON: %s", res.Flatten())
		}
		svc.mu.Lock()
		defer svc.mu.Unlock()
		if len(svc.settlements) != 1 || svc.settlements[0].status != db.AttemptOK || !svc.settlements[0].consume {
			t.Fatalf("settlements = %+v", svc.settlements)
		}
	})

	t.Run("auth failure consumes attempt without leaking", func(t *testing.T) {
		ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
		output := "[-] CORP\\Alice:S3cretPass! STATUS_LOGON_FAILURE"
		stubADAdapter(t, adAdapterRunResult{ExitCode: 1, Started: true}, output)
		res, _ := callADAdapter(t, ts, map[string]any{
			"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID,
		})
		if !res.IsError {
			t.Fatalf("auth failure returned success: %s", res.Flatten())
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatalf("failure result is not JSON: %v\n%s", err, res.Flatten())
		}
		if out["success"] != false || out["status"] != db.AttemptFail || out["error_kind"] != db.AttemptErrorAuthRejected {
			t.Fatalf("failure result = %#v", out)
		}
		if strings.Contains(res.Flatten(), "S3cretPass!") {
			t.Fatalf("secret leaked in auth failure result: %s", res.Flatten())
		}
		svc.mu.Lock()
		defer svc.mu.Unlock()
		if len(svc.settlements) != 1 || svc.settlements[0].status != db.AttemptFail ||
			svc.settlements[0].errorKind != db.AttemptErrorAuthRejected || !svc.settlements[0].consume {
			t.Fatalf("settlements = %+v", svc.settlements)
		}
		if len(svc.results) != 0 {
			t.Fatalf("adapter bypassed reservation settlement: %v", svc.results)
		}
	})

	t.Run("unknown nonzero exit is conservative", func(t *testing.T) {
		ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
		stubADAdapter(t, adAdapterRunResult{ExitCode: 2, Started: true}, "unexpected local failure")
		res, out := callADAdapter(t, ts, map[string]any{
			"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID,
		})
		if !res.IsError || out["success"] != false || out["status"] != db.AttemptUnknown {
			t.Fatalf("nonzero result = %s %#v", res.Flatten(), out)
		}
		svc.mu.Lock()
		defer svc.mu.Unlock()
		if len(svc.settlements) != 1 || svc.settlements[0].status != db.AttemptUnknown ||
			svc.settlements[0].errorKind != db.AttemptErrorUnknown || !svc.settlements[0].consume {
			t.Fatalf("settlements = %+v", svc.settlements)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
		stubADAdapter(t, adAdapterRunResult{ExitCode: -1, Started: true, TimedOut: true}, "partial S3cretPass! output")
		res, out := callADAdapter(t, ts, map[string]any{
			"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID, "timeout_ms": 1000,
		})
		if !res.IsError || out["success"] != false || out["timed_out"] != true ||
			out["status"] != db.AttemptNetErr || out["error_kind"] != db.AttemptErrorTransport {
			t.Fatalf("timeout result = %s %#v", res.Flatten(), out)
		}
		if strings.Contains(res.Flatten(), "S3cretPass!") {
			t.Fatalf("secret leaked in timeout result: %s", res.Flatten())
		}
		svc.mu.Lock()
		defer svc.mu.Unlock()
		if len(svc.settlements) != 1 || svc.settlements[0].status != db.AttemptNetErr ||
			svc.settlements[0].errorKind != db.AttemptErrorTransport || !svc.settlements[0].consume {
			t.Fatalf("timeout settlements = %+v", svc.settlements)
		}
	})

	t.Run("truncation", func(t *testing.T) {
		ts, _, cred := newADAdapterTestToolSet(t, "10.1.2.3")
		stubADAdapter(t, adSuccessResult(), strings.Repeat("A", adAdapterMaxOutputBytes+4096))
		res, out := callADAdapter(t, ts, map[string]any{
			"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID,
		})
		if res.IsError || out["truncated"] != true {
			t.Fatalf("truncation result = %s %#v", res.Flatten(), out)
		}
		text, _ := out["output"].(string)
		if len(text) > adAdapterMaxOutputBytes {
			t.Fatalf("output %d bytes exceeds limit %d", len(text), adAdapterMaxOutputBytes)
		}
		if !strings.Contains(text, "输出已截断") {
			t.Fatalf("truncated output lacks marker: %q", text[len(text)-80:])
		}
	})

	t.Run("start failure refunds and redacts", func(t *testing.T) {
		ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
		stubADAdapter(t, adAdapterRunResult{ExitCode: -1, Started: false, Err: errors.New("exec failed for S3cretPass!")}, "")
		res, _ := callADAdapter(t, ts, map[string]any{
			"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID,
		})
		if !res.IsError || strings.Contains(res.Flatten(), "S3cretPass!") || !strings.Contains(res.Flatten(), "[REDACTED]") {
			t.Fatalf("start failure = %s", res.Flatten())
		}
		svc.mu.Lock()
		defer svc.mu.Unlock()
		if len(svc.settlements) != 0 || svc.released != 1 || svc.used != 0 {
			t.Fatalf("start failure budget: used=%d released=%d settlements=%+v", svc.used, svc.released, svc.settlements)
		}
		if len(svc.results) != 0 {
			t.Fatalf("start failure marked credential health: %v", svc.results)
		}
	})
}

func TestADAdapterEgressBreakerBudgetAndToolMissing(t *testing.T) {
	t.Run("egress refusal does not run or reserve", func(t *testing.T) {
		ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
		blocked := []db.AssetInterceptRule{{Action: "block", Enabled: true, Kind: "exact_ip", Pattern: "10.1.2.3"}}
		guard := egress.NewTaskGuard(func(int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
			return blocked, nil, nil
		})
		guard.SetResolver(func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("10.1.2.3")}, nil
		})
		ts.SetEgressGuard(guard)
		capture := stubADAdapter(t, adSuccessResult(), "ok")
		res, _ := callADAdapter(t, ts, map[string]any{
			"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID,
		})
		if !res.IsError || !strings.Contains(res.Flatten(), "出站") {
			t.Fatalf("egress refusal missing: %s", res.Flatten())
		}
		if capture.called {
			t.Fatal("runner executed despite egress refusal")
		}
		svc.mu.Lock()
		defer svc.mu.Unlock()
		if svc.used != 0 || len(svc.reservations) != 0 || len(svc.settlements) != 0 {
			t.Fatalf("egress refusal consumed budget: %+v", svc.reservations)
		}
	})

	t.Run("breaker blocks before reservation", func(t *testing.T) {
		ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
		svc.breakerAllowed = false
		svc.breakerReason = "冷却中"
		capture := stubADAdapter(t, adSuccessResult(), "ok")
		res, _ := callADAdapter(t, ts, map[string]any{
			"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID,
		})
		if !res.IsError || !strings.Contains(res.Flatten(), "熔断") {
			t.Fatalf("breaker refusal missing: %s", res.Flatten())
		}
		if capture.called {
			t.Fatal("runner executed while credential breaker blocked")
		}
		svc.mu.Lock()
		defer svc.mu.Unlock()
		if svc.used != 0 || len(svc.reservations) != 0 {
			t.Fatalf("breaker refusal consumed budget: %+v", svc.reservations)
		}
	})

	t.Run("attempt budget exhausted stops command", func(t *testing.T) {
		ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
		ts.SetCredentialAttemptLimit(1)
		svc.used = 1
		capture := stubADAdapter(t, adSuccessResult(), "ok")
		res, _ := callADAdapter(t, ts, map[string]any{
			"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID,
		})
		if !res.IsError || !strings.Contains(res.Flatten(), "单目标上限") {
			t.Fatalf("budget refusal missing: %s", res.Flatten())
		}
		if capture.called {
			t.Fatal("runner executed after attempt budget exhausted")
		}
		svc.mu.Lock()
		defer svc.mu.Unlock()
		if len(svc.reservations) != 0 || len(svc.settlements) != 0 || svc.used != 1 {
			t.Fatalf("budget refusal changed ledger: used=%d reservations=%+v settlements=%+v",
				svc.used, svc.reservations, svc.settlements)
		}
	})

	t.Run("second call stops at limit", func(t *testing.T) {
		ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
		ts.SetCredentialAttemptLimit(1)
		capture := stubADAdapter(t, adSuccessResult(), "ok")
		res, _ := callADAdapter(t, ts, map[string]any{
			"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID,
		})
		if res.IsError {
			t.Fatalf("first call failed: %s", res.Flatten())
		}
		res, _ = callADAdapter(t, ts, map[string]any{
			"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID,
		})
		if !res.IsError || !strings.Contains(res.Flatten(), "单目标上限") {
			t.Fatalf("second call did not stop at limit: %s", res.Flatten())
		}
		if !capture.called {
			t.Fatal("first call did not run")
		}
		svc.mu.Lock()
		defer svc.mu.Unlock()
		if len(svc.reservations) != 1 || len(svc.settlements) != 1 || svc.used != 1 {
			t.Fatalf("duplicate consumption: used=%d reservations=%d settlements=%d",
				svc.used, len(svc.reservations), len(svc.settlements))
		}
	})

	t.Run("missing tool does not consume or mark auth failure", func(t *testing.T) {
		ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
		prevLook := adAdapterLookPath
		t.Cleanup(func() { adAdapterLookPath = prevLook })
		adAdapterLookPath = func(string) (string, error) { return "", errors.New("not found") }
		res, _ := callADAdapter(t, ts, map[string]any{
			"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID,
		})
		if !res.IsError || !strings.Contains(res.Flatten(), "NetExec/Impacket/Certipy") ||
			!strings.Contains(res.Flatten(), "PATH") {
			t.Fatalf("missing tool error = %s", res.Flatten())
		}
		svc.mu.Lock()
		defer svc.mu.Unlock()
		if svc.used != 0 || len(svc.reservations) != 0 || len(svc.settlements) != 0 {
			t.Fatalf("missing tool consumed budget: used=%d reservations=%+v", svc.used, svc.reservations)
		}
		if len(svc.results) != 0 {
			t.Fatalf("missing tool marked credential health: %v", svc.results)
		}
	})

	t.Run("failed refund is reported", func(t *testing.T) {
		ts, svc, cred := newADAdapterTestToolSet(t, "10.1.2.3")
		svc.releaseErr = errors.New("ledger unavailable")
		stubADAdapter(t, adAdapterRunResult{ExitCode: -1, Started: false, Err: errors.New("start failed")}, "")
		res, _ := callADAdapter(t, ts, map[string]any{
			"action": "nxc_smb_users", "target": "10.1.2.3", "credential_id": cred.ID,
		})
		if !res.IsError || !strings.Contains(res.Flatten(), "ledger unavailable") {
			t.Fatalf("refund failure not reported: %s", res.Flatten())
		}
	})
}

func TestADAdapterNetExecFallbackAndCertipyReadOnly(t *testing.T) {
	ts, _, cred := newADAdapterTestToolSet(t, "10.1.2.3")
	prevLook := adAdapterLookPath
	prevCommand := adAdapterCommand
	t.Cleanup(func() {
		adAdapterLookPath = prevLook
		adAdapterCommand = prevCommand
	})
	adAdapterLookPath = func(name string) (string, error) {
		if name == "nxc" {
			return "", errors.New("not found")
		}
		return "/fake/bin/" + name, nil
	}
	var gotPath string
	var gotArgs []string
	adAdapterCommand = func(_ context.Context, path string, args []string, _ string, out io.Writer) adAdapterRunResult {
		gotPath = path
		gotArgs = append([]string(nil), args...)
		_, _ = io.WriteString(out, "ok")
		return adSuccessResult()
	}
	res, _ := callADAdapter(t, ts, map[string]any{
		"action": "nxc_ldap_users", "target": "10.1.2.3", "credential_id": cred.ID,
	})
	if res.IsError {
		t.Fatalf("netexec fallback failed: %s", res.Flatten())
	}
	if !strings.HasSuffix(gotPath, "netexec") {
		t.Fatalf("fallback path = %q, want netexec", gotPath)
	}
	if len(gotArgs) == 0 || gotArgs[0] != "ldap" {
		t.Fatalf("fallback argv = %#v", gotArgs)
	}

	res, _ = callADAdapter(t, ts, map[string]any{
		"action": "certipy_find", "target": "10.1.2.3", "credential_id": cred.ID, "domain": "corp.local",
	})
	if res.IsError {
		t.Fatalf("certipy failed: %s", res.Flatten())
	}
	if len(gotArgs) == 0 || gotArgs[0] != "find" {
		t.Fatalf("certipy argv = %#v", gotArgs)
	}
	for _, arg := range gotArgs {
		switch strings.TrimSpace(arg) {
		case "-save", "-request", "-json", "-output", "-bloodhound", "-text":
			t.Fatalf("certipy argv contains write/output flag %q: %#v", arg, gotArgs)
		}
	}
}

func TestADAdapterExposureBM25AndCatalog(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	foundIntranet, foundWorker := false, false
	for _, tool := range ts.IntranetTools() {
		if tool.Name() == "ad_adapter" {
			foundIntranet = true
			if _, wrapped := tool.(*untrustedTool); !wrapped {
				t.Fatal("ad_adapter is not wrapped as untrusted output in IntranetTools")
			}
		}
	}
	for _, tool := range ts.WorkerTools() {
		if tool.Name() == "ad_adapter" {
			foundWorker = true
		}
	}
	if !foundIntranet || !foundWorker {
		t.Fatalf("ad_adapter exposure: intranet=%v worker=%v", foundIntranet, foundWorker)
	}
	foundAll := false
	for _, tool := range ts.AllDomainTools() {
		if tool.Name() == "ad_adapter" {
			foundAll = true
			break
		}
	}
	if !foundAll {
		t.Fatal("ad_adapter missing from AllDomainTools")
	}
	if !deferredWorkerDomainTools["ad_adapter"] {
		t.Fatal("ad_adapter missing from deferredWorkerDomainTools")
	}
	if intranetWorkerTools["ad_adapter"] {
		t.Fatal("ad_adapter must not be mounted unconditionally with intranetWorkerTools")
	}

	webTools := append(ts.WorkerTools(), defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	webIntent := &db.Node{ID: 301, Kind: db.KindIntent, Payload: json.RawMessage(`{"summary":"检查评论区反射型 XSS"}`)}
	webDef := applyWorkerToolSelection(NewToolSet(nil, "worker"), webIntent, webTools, DeferredInfo{})
	if !containsString(webDef.Deferred, "ad_adapter") {
		t.Fatalf("pure web intent did not defer ad_adapter: %v", webDef.Deferred)
	}

	adIntent := &db.Node{ID: 302, Kind: db.KindIntent, Payload: json.RawMessage(
		`{"summary":"使用 NetExec 和 Impacket 对 AD 域控做只读枚举，查询域用户和域组"}`)}
	adDef := applyWorkerToolSelection(NewToolSet(nil, "worker"), adIntent, webTools, DeferredInfo{})
	if containsString(adDef.Deferred, "ad_adapter") {
		t.Fatalf("AD intent did not unlock ad_adapter: deferred=%v", adDef.Deferred)
	}
	for _, summary := range []string{"枚举域内用户与域组", "ADCS 证书模板只读发现", "查询域控 Kerberos SPN"} {
		intent := &db.Node{ID: 303, Kind: db.KindIntent, Payload: json.RawMessage(`{"summary":"` + summary + `"}`)}
		def := applyWorkerToolSelection(NewToolSet(nil, "worker"), intent, webTools, DeferredInfo{})
		if containsString(def.Deferred, "ad_adapter") {
			t.Fatalf("intent %q did not unlock ad_adapter: deferred=%v", summary, def.Deferred)
		}
	}
	intranetIntent := &db.Node{ID: 304, Kind: db.KindIntent, Payload: json.RawMessage(`{"summary":"经 SSH 跳板连接内网 MySQL 数据库检查凭据"}`)}
	intranetDef := applyWorkerToolSelection(NewToolSet(nil, "worker"), intranetIntent, webTools, DeferredInfo{})
	if !containsString(intranetDef.Deferred, "ad_adapter") {
		t.Fatalf("generic intranet intent unconditionally mounted ad_adapter: deferred=%v", intranetDef.Deferred)
	}

	var seed *ToolSeed
	for _, item := range BuiltinToolSeeds() {
		if item.Key == "ad_adapter" {
			copy := item
			seed = &copy
			break
		}
	}
	if seed == nil {
		t.Fatal("ad_adapter missing from BuiltinToolSeeds")
	}
	if seed.Desc == "" || !containsString(seed.Agents, "worker") {
		t.Fatalf("seed = %+v, want worker binding and description", seed)
	}
	props, _ := seed.Schema["properties"].(map[string]any)
	if _, ok := props["username"]; ok {
		t.Fatal("ad_adapter schema exposes plaintext username")
	}
	if _, ok := props["password"]; ok {
		t.Fatal("ad_adapter schema exposes plaintext password")
	}
	actionProp, _ := props["action"].(map[string]any)
	enum, _ := actionProp["enum"].([]string)
	if len(enum) != 6 {
		t.Fatalf("action enum = %v, want 6 read-only actions", enum)
	}
	timeoutProp, _ := props["timeout_ms"].(map[string]any)
	if timeoutProp["default"] != adAdapterDefaultTimeoutMS {
		t.Fatalf("timeout_ms default = %v", timeoutProp["default"])
	}
	required, _ := seed.Schema["required"].([]string)
	for _, want := range []string{"action", "target", "credential_id"} {
		if !containsString(required, want) {
			t.Fatalf("required fields = %v, missing %s", required, want)
		}
	}
}

func TestADAdapterHelperProcess(t *testing.T) {
	mode := os.Getenv("ARTEX_AD_ADAPTER_HELPER")
	if mode == "" {
		return
	}
	switch mode {
	case "ok":
		fmt.Fprintln(os.Stdout, "helper stdout")
		fmt.Fprintln(os.Stderr, "helper stderr")
		os.Exit(3)
	case "sleep":
		time.Sleep(10 * time.Second)
		os.Exit(0)
	}
}

func TestRunADAdapterProcessCapturesMergedOutputAndExit(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("test binary path unavailable: %v", err)
	}
	t.Setenv("ARTEX_AD_ADAPTER_HELPER", "ok")
	var out adAdapterOutputBuffer
	out.limit = adAdapterMaxOutputBytes
	res := runADAdapterProcess(context.Background(), exe, []string{"-test.run=^TestADAdapterHelperProcess$"}, "", &out)
	if !res.Started || res.TimedOut || res.ExitCode != 3 {
		t.Fatalf("run result = %+v", res)
	}
	text := out.string()
	if !strings.Contains(text, "helper stdout") || !strings.Contains(text, "helper stderr") {
		t.Fatalf("merged output = %q", text)
	}
}

func TestRunADAdapterProcessTimeout(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("test binary path unavailable: %v", err)
	}
	t.Setenv("ARTEX_AD_ADAPTER_HELPER", "sleep")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	var out adAdapterOutputBuffer
	out.limit = adAdapterMaxOutputBytes
	start := time.Now()
	res := runADAdapterProcess(ctx, exe, []string{"-test.run=^TestADAdapterHelperProcess$"}, "", &out)
	if !res.Started || !res.TimedOut || res.ExitCode == 0 {
		t.Fatalf("timeout result = %+v", res)
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}
}

func TestADAdapterOutputBufferTruncationAndSecretRedaction(t *testing.T) {
	var buf adAdapterOutputBuffer
	buf.limit = 256
	_, _ = buf.Write(bytes.Repeat([]byte("A"), 256))
	if buf.truncated() {
		t.Fatal("exact-limit output marked truncated")
	}
	_, _ = buf.Write([]byte("B"))
	text := buf.string()
	if !buf.truncated() || len(text) > 256 || !strings.Contains(text, "输出已截断") || buf.rawString() != strings.Repeat("A", 256) {
		t.Fatalf("truncated buffer = %q (%v)", text, buf.truncated())
	}
	if got := redactADAdapterText("token S3cretPass! end", "S3cretPass!"); strings.Contains(got, "S3cretPass!") {
		t.Fatalf("redaction failed: %q", got)
	}
}
