package pivot

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

type connectTestDriver struct {
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d *connectTestDriver) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.dial(ctx, network, addr)
}
func (d *connectTestDriver) Healthy(context.Context) error { return nil }
func (d *connectTestDriver) MaxConcurrency() int           { return 1 }
func (d *connectTestDriver) Close() error                  { return nil }

func connectTestSession(driver Driver) *Session {
	return &Session{rt: &sessionRuntime{driver: driver}}
}

func TestVerifyConnectReachableTarget(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()
	driver := &connectTestDriver{dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, addr)
	}}
	session := connectTestSession(driver)
	if err := VerifyConnect(context.Background(), session, listener.Addr().String(), time.Second); err != nil {
		t.Fatalf("reachable target failed: %v", err)
	}
}

func TestVerifyConnectTimesOut(t *testing.T) {
	driver := &connectTestDriver{dial: func(ctx context.Context, _ string, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	session := connectTestSession(driver)
	start := time.Now()
	err := VerifyConnect(context.Background(), session, "10.255.255.1:80", 80*time.Millisecond)
	if err == nil {
		t.Fatal("timed-out connection was accepted")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("verify connect exceeded timeout: %s", elapsed)
	}
}

func TestVerifyConnectRefused(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	driver := &connectTestDriver{dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, addr)
	}}
	session := connectTestSession(driver)
	if err := VerifyConnect(context.Background(), session, addr, time.Second); err == nil {
		t.Fatal("refused connection was accepted")
	}
}

func TestVerifyConnectRejectsMissingDriver(t *testing.T) {
	if err := VerifyConnect(context.Background(), &Session{}, "127.0.0.1:80", time.Second); err == nil {
		t.Fatal("session without driver was accepted")
	}
	if err := VerifyConnect(context.Background(), connectTestSession(&connectTestDriver{
		dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("unexpected dial")
		},
	}), " ", time.Second); err == nil {
		t.Fatal("empty target was accepted")
	}
}
