//go:build l2lab

package agent

import (
	"context"
	"database/sql"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/netprobe"
	"github.com/Autumn-27/artex/internal/pivot"
	"github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/ssh"
)

// TestL2DockerLab is the opt-in four-container acceptance test:
// buffered nginx+php-fpm, rate-limited sshd, mysql, and an independent app.
// It is intentionally build-tagged and skipped unless ARTEX_L2=1 because it
// owns Docker Compose containers and host ports.
func TestL2DockerLab(t *testing.T) {
	if os.Getenv("ARTEX_L2") != "1" {
		t.Skip("set ARTEX_L2=1 to run the Docker lab")
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	compose := filepath.Join(root, "docker-compose.lab.yml")
	runCompose(t, root, compose, "down", "-v", "--remove-orphans")
	t.Cleanup(func() { runCompose(t, root, compose, "down", "-v", "--remove-orphans") })
	runCompose(t, root, compose, "up", "-d", "--build")
	waitHTTP(t, "http://127.0.0.1:18081/health", 120*time.Second)

	const token = "l2-lab-token-2026"
	bridge, err := pivot.GenerateBridge(pivot.BridgeOptions{
		Lang: "php", Mode: pivot.BridgeModeFull, Token: token, Expires: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	bridgePath := filepath.Join(root, "lab", "www", "bridge.php")
	if err := os.WriteFile(bridgePath, bridge.Content, 0o644); err != nil {
		t.Fatal(err)
	}

	mgr := pivot.NewManager(pivot.Config{
		TaskID:      1,
		Guard:       egress.NewGuard(),
		HostKeys:    pivot.NewHostKeyStore(""),
		IdleTimeout: time.Hour,
		AuthorizedCIDRs: []*net.IPNet{
			mustCIDR(t, "172.31.241.0/24"),
		},
	})
	defer mgr.Shutdown()
	ts := &ToolSet{pivots: mgr, taskID: 1}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if halfSess, halfErr := ts.openVerifiedBridge(ctx, pivot.Spec{
		Name: "lab-half-probe", BridgeURL: "http://127.0.0.1:18081/bridge.php",
		BridgeToken: token, BridgeLang: "php",
	}, "half", "app:80", pivot.Auth{}); halfErr != nil {
		t.Logf("half bridge probe failed: %v", halfErr)
	} else {
		t.Logf("half bridge probe transport=%s", halfSess.TransportMode)
		_, _ = mgr.Close(halfSess.Name)
	}
	sess, err := ts.openVerifiedBridge(ctx, pivot.Spec{
		Name: "lab-bridge", BridgeURL: "http://127.0.0.1:18081/bridge.php",
		BridgeToken: token, BridgeLang: "php",
	}, "auto", "app:80", pivot.Auth{})
	if err != nil {
		t.Fatalf("auto bridge failed: %v", err)
	}
	if !sess.Healthy || sess.SupportsStreaming == nil {
		t.Fatalf("bridge not verified: %+v", sess)
	}
	t.Logf("bridge auto-selected transport=%s streaming=%v health=%s", sess.TransportMode, *sess.SupportsStreaming, sess.HealthStatus)

	probeGuard := egress.NewGuard()
	probeGuard.SetAuthorizedCIDRsLoader(func(int64) ([]*net.IPNet, error) {
		return []*net.IPNet{mustCIDR(t, "172.31.241.0/24")}, nil
	})
	probe, err := netprobe.Probe(ctx, netprobe.Request{
		Targets:           []string{"172.31.241.20", "172.31.241.21"},
		Ports:             "80,3306",
		Driver:            sess.Driver(),
		Guard:             probeGuard,
		TaskID:            1,
		Timeout:           5 * time.Second,
		AllowBoundedProbe: true,
	})
	if err != nil {
		t.Fatalf("netprobe through bridge: %v", err)
	}
	open := map[string]bool{}
	for _, r := range probe {
		if r.Open {
			open[net.JoinHostPort(r.Target, strconv.Itoa(r.Port))] = true
		}
	}
	if !open[net.JoinHostPort("172.31.241.20", "80")] || !open[net.JoinHostPort("172.31.241.21", "3306")] {
		t.Fatalf("internal services not reachable through bridge: %+v", probe)
	}

	mysql.RegisterDialContext("artex_l2", func(ctx context.Context, addr string) (net.Conn, error) {
		return sess.Driver().DialContext(ctx, "tcp", addr)
	})
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName = "lab", "LabPass123!", "artex_l2", "mysql:3306", "labdb"
	cfg.Timeout, cfg.ReadTimeout = 5*time.Second, 5*time.Second
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB := sql.OpenDB(connector)
	defer sqlDB.Close()
	if err := sqlDB.PingContext(ctx); err != nil {
		t.Fatalf("mysql through bridge: %v", err)
	}
	var one int
	if err := sqlDB.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("mysql query = %d, err=%v", one, err)
	}

	sshConn, err := sess.Driver().DialContext(ctx, "tcp", "sshd:22")
	if err != nil {
		t.Fatalf("ssh dial through bridge: %v", err)
	}
	clientConn, chans, reqs, err := ssh.NewClientConn(sshConn, "sshd:22", &ssh.ClientConfig{
		User: "lab", Auth: []ssh.AuthMethod{ssh.Password("LabPass123!")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh handshake through bridge: %v", err)
	}
	client := ssh.NewClient(clientConn, chans, reqs)
	defer client.Close()
	sshSession, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sshSession.CombinedOutput("id")
	if err != nil || len(out) == 0 {
		t.Fatalf("ssh command through bridge: %q err=%v", out, err)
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
