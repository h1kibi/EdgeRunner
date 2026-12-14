package pivot

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A domain entry is mapped to the checked literal address. The health check and
// the data path must accept that same address while refusing every other one.
func TestPortForwardDomainTargetUsesResolvedDataPath(t *testing.T) {
	echo := startEchoServer(t)
	host, portText, err := net.SplitHostPort(echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	dialAddr := net.JoinHostPort(host, portText)
	manager := newTestManager(t)
	session, err := manager.OpenWithAuth(context.Background(), Spec{
		Name: "domain-forward", Mode: ModePortForward,
		Host: "entry.example", Port: port, DialAddr: dialAddr,
	}, Auth{})
	if err != nil {
		t.Fatalf("open domain port forward: %v", err)
	}
	conn, err := dialProxy(t, session, dialAddr)
	if err != nil {
		t.Fatalf("dial checked data address: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("domain")); err != nil {
		t.Fatalf("write through port forward: %v", err)
	}
	buf := make([]byte, 6)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read through port forward: %v", err)
	}
	if string(buf) != "domain" {
		t.Fatalf("echo = %q", buf)
	}
	other := net.JoinHostPort("203.0.113.9", portText)
	if _, err := session.Driver().DialContext(context.Background(), "tcp", other); err == nil ||
		!strings.Contains(err.Error(), "只映射") {
		t.Fatalf("unmapped address %s was not refused: %v", other, err)
	}
}

func TestSSHPrivateKeyParseFailureIsUncontactedLocalError(t *testing.T) {
	manager := NewManager(Config{})
	defer manager.Shutdown()
	_, err := manager.OpenWithAuth(context.Background(), Spec{
		Name: "bad-key", Mode: ModeSSH, Host: "203.0.113.10", Port: 22, User: "root",
	}, Auth{PrivateKey: []byte("not a private key")})
	var local *LocalError
	if !errors.As(err, &local) {
		t.Fatalf("private key parse failure = %T %v, want LocalError", err, err)
	}
	if local.TargetContacted() {
		t.Fatal("private key parse failure was reported as target-contacted")
	}
	if !strings.Contains(err.Error(), "私钥失败") {
		t.Fatalf("error text = %q", err.Error())
	}
}
