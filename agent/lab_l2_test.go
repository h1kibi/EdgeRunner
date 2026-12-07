//go:build l2lab

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
	actool "github.com/Autumn-27/norma/tool"
)

// TestL2DockerLab is the opt-in four-container acceptance test:
// buffered nginx+php-fpm, rate-limited sshd, mysql, and an independent app.
// It exercises the same pivot_open / net_probe / db_inspect / ssh_exec tool
// layer that a worker uses, then re-uploads the bridge with a new token to
// exercise the foothold supersede path.
func TestL2DockerLab(t *testing.T) {
	if os.Getenv("ARTEX_L2") != "1" {
		t.Skip("set ARTEX_L2=1 to run the Docker lab")
	}
	// lvh.me resolves to loopback, but a developer-wide HTTP_PROXY would otherwise
	// send the bridge health check through that proxy and return 502. The lab is a
	// local endpoint; keep it off the environment proxy for deterministic runs.
	t.Setenv("NO_PROXY", "lvh.me,127.0.0.1,localhost")
	t.Setenv("no_proxy", "lvh.me,127.0.0.1,localhost")
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	compose := filepath.Join(root, "docker-compose.lab.yml")
	runCompose(t, root, compose, "down", "-v", "--remove-orphans")
	t.Cleanup(func() { runCompose(t, root, compose, "down", "-v", "--remove-orphans") })
	runCompose(t, root, compose, "up", "-d", "--build")
	waitHTTP(t, "http://127.0.0.1:18081/health", 120*time.Second)

	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("l2 docker lab", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assetID, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{
		Domain: fmt.Sprintf("l2-%d.example", task.ID), TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	const (
		token1 = "l2-lab-token-2026-a"
		token2 = "l2-lab-token-2026-b"
	)
	writeLabBridge(t, root, token1, pivot.BridgeModeFull)
	taskID := int64(task.ID)
	guard := egress.NewGuard()
	guard.SetAuthorizedCIDRsLoader(func(int64) ([]*net.IPNet, error) {
		return []*net.IPNet{mustCIDR(t, "172.31.241.0/24")}, nil
	})
	mgr := pivot.NewManager(pivot.Config{
		TaskID: taskID, Guard: guard, HostKeys: pivot.NewHostKeyStore(""),
		IdleTimeout: time.Hour,
	})
	defer mgr.Shutdown()
	ts := NewToolSet(nil, "l2")
	ts.SetTaskID(taskID)
	ts.SetPivotManager(mgr)
	ts.SetFootholdStore(d)
	ts.SetEgressGuard(guard)

	openL2Pivot(t, ts, "lab-auto", assetID, token1, "app:80")

	probe := callL2(t, ts.netProbe(), map[string]any{
		"targets": []string{"172.31.241.20", "172.31.241.21"},
		"ports":   "80,3306",
		"pivot":   "lab-auto",
	})
	if !strings.Contains(probe, `"open_count":2`) {
		t.Fatalf("net_probe did not see both internal services: %s", probe)
	}

	dbOut := callL2(t, ts.dbInspect(), map[string]any{
		"kind": "mysql", "host": "172.31.241.21", "port": 3306,
		"database": "labdb", "username": "lab", "password": "LabPass123!",
		"pivot": "lab-auto", "mode": "ping",
	})
	if !strings.Contains(dbOut, `"ref":"db:`) {
		t.Fatalf("db_inspect through pivot returned: %s", dbOut)
	}

	cred, err := d.UpsertTaskCredential(db.TaskCredential{
		TaskID: taskID, Role: "db", Kind: "password", Username: "lab", Protocol: "mysql", Health: "unknown",
		SecretCipher: []byte("lab-l2-fixture"),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts.SetCredentialService(&labCredentialService{db: d, cred: cred, secret: "LabPass123!"})
	verifyOut := callL2(t, ts.credentialVerify(), map[string]any{
		"credential_id": cred.ID, "target": "172.31.241.21:3306", "protocol": "mysql", "pivot": "lab-auto",
	})
	if !strings.Contains(verifyOut, `"status":"auth_ok"`) {
		t.Fatalf("credential_verify MySQL through pivot returned: %s", verifyOut)
	}

	sshOut := callL2(t, ts.sshExec(), map[string]any{
		"host": "172.31.241.22", "port": 22, "username": "lab",
		"password": "LabPass123!", "command": "id", "pivot": "lab-auto",
	})
	if !strings.Contains(sshOut, "uid=") {
		t.Fatalf("ssh_exec through pivot returned: %s", sshOut)
	}

	// Recreate the business container and re-upload the bridge with a new token;
	// the new entry fingerprint must supersede the old active foothold.
	runCompose(t, root, compose, "up", "-d", "--force-recreate", "app")
	writeLabBridge(t, root, token2, pivot.BridgeModeFull)
	runCompose(t, root, compose, "restart", "php")
	openL2Pivot(t, ts, "lab-auto-rebuilt", assetID, token2, "app:80")
	rows, err := d.ListTaskFootholds(taskID)
	if err != nil {
		t.Fatal(err)
	}
	state := map[string]string{}
	for _, row := range rows {
		state[row.PivotName] = row.State
	}
	if state["lab-auto"] != "superseded" || state["lab-auto-rebuilt"] != "active" {
		t.Fatalf("foothold supersede failed: %+v rows=%+v", state, rows)
	}
}

func openL2Pivot(t *testing.T, ts *ToolSet, name string, assetID int64, token, verify string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	callL2Context(t, ctx, ts.pivotOpen(), map[string]any{
		"name": name, "mode": pivot.ModeHTTPBridge,
		"bridge_url":   "http://lvh.me:18081/bridge.php",
		"bridge_token": token, "bridge_lang": "php", "bridge_mode": pivot.BridgeModeAuto,
		"verify_target": verify, "asset_id": assetID, "target_hint": verify,
	})
}

func callL2(t *testing.T, tool actool.CoreTool, input map[string]any) string {
	t.Helper()
	return callL2Context(t, context.Background(), tool, input)
}

func callL2Context(t *testing.T, ctx context.Context, tool actool.CoreTool, input map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(ctx, raw, nil)
	if err != nil {
		t.Fatalf("%s: %v", tool.Name(), err)
	}
	if res.IsError {
		t.Fatalf("%s: %s", tool.Name(), res.Flatten())
	}
	return res.Flatten()
}

func writeLabBridge(t *testing.T, root, token, mode string) {
	t.Helper()
	res, err := pivot.GenerateBridge(pivot.BridgeOptions{
		Lang: "php", Mode: mode, Token: token, Expires: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lab", "www", "bridge.php"), res.Content, 0o644); err != nil {
		t.Fatal(err)
	}
}

func runCompose(t *testing.T, dir, file string, args ...string) {
	t.Helper()
	cmdArgs := append([]string{"compose", "-f", file}, args...)
	cmd := exec.Command("docker", cmdArgs...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, out)
	}
}

func waitHTTP(t *testing.T, url string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", url)
}

func mustCIDR(t *testing.T, value string) *net.IPNet {
	t.Helper()
	_, network, err := net.ParseCIDR(value)
	if err != nil {
		t.Fatal(err)
	}
	return network
}

// labCredentialService is the real database-backed ledger used by the L2 test.
// The secret is the lab fixture password, never derived from user input or
// written to a result.
type labCredentialService struct {
	db     *db.DB
	cred   db.TaskCredential
	secret string
}

func (s *labCredentialService) List(int64) ([]db.TaskCredential, error) {
	meta := s.cred
	meta.SecretCipher = nil
	return []db.TaskCredential{meta}, nil
}

func (s *labCredentialService) Get(_, _ int64) (*db.TaskCredential, error) {
	meta := s.cred
	meta.SecretCipher = nil
	return &meta, nil
}

func (s *labCredentialService) Decrypt(_, _ int64) (string, *db.TaskCredential, error) {
	meta := s.cred
	meta.SecretCipher = nil
	return s.secret, &meta, nil
}

func (s *labCredentialService) StoreCandidate(_ int64, _ db.TaskCredential, _ string) (db.TaskCredential, error) {
	return s.cred, nil
}

func (s *labCredentialService) AddReferenced(_ context.Context, _ int64, _ db.TaskCredential, _ int64) (db.TaskCredential, error) {
	return s.cred, nil
}

func (s *labCredentialService) CheckBreaker(taskID, credID int64, now time.Time) (bool, string, error) {
	return s.db.CheckCredentialBreaker(taskID, credID, now)
}

func (s *labCredentialService) RecordResult(taskID, credID int64, status string, now time.Time) error {
	return s.db.RecordCredentialResult(taskID, credID, status, now)
}

func (s *labCredentialService) CredentialAttemptCount(taskID, credID int64, host string, port int, protocol string) (int, error) {
	return s.db.CredentialAttemptCount(taskID, credID, host, port, protocol)
}

func (s *labCredentialService) RecordCredentialOutcome(taskID, credID int64, host string, port int, protocol, status, detail string, now time.Time) error {
	return s.db.RecordCredentialOutcome(taskID, credID, host, port, protocol, status, detail, now)
}
