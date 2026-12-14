package pivot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// DefaultVerifyTimeout bounds the end-to-end tunnel verification.
const DefaultVerifyTimeout = 10 * time.Second

// VerifyConnect proves the session can carry one TCP connection to target. It
// does not assume the target speaks HTTP, so SSH/port_forward pivots can verify
// a service without sending request bytes.
func VerifyConnect(ctx context.Context, sess *Session, target string, timeout time.Duration) error {
	if sess == nil || sess.Driver() == nil {
		return errors.New("验证通道失败：会话没有可用通道")
	}
	if strings.TrimSpace(target) == "" {
		return errors.New("验证通道失败：缺少验证目标")
	}
	if timeout <= 0 {
		timeout = DefaultVerifyTimeout
	}
	verifyCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := sess.Driver().DialContext(verifyCtx, "tcp", strings.TrimSpace(target))
	if err != nil {
		return fmt.Errorf("验证通道失败：%w", err)
	}
	_ = conn.Close()
	return nil
}

// VerifyTunnel sends one HTTP HEAD through sess and requires at least one reply
// byte. Full bridges fail behind buffering proxies; oneshot bridges answer on
// the first read. On success the driver records the measured capability.
func VerifyTunnel(ctx context.Context, sess *Session, target string, timeout time.Duration) error {
	if sess == nil || sess.Driver() == nil {
		return errors.New("验证隧道失败：会话没有可用通道")
	}
	if target == "" {
		return errors.New("验证隧道失败：缺少验证目标")
	}
	if timeout <= 0 {
		timeout = DefaultVerifyTimeout
	}
	verifyCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	driver := sess.Driver()
	done := make(chan error, 1)
	go func() {
		conn, err := driver.DialContext(verifyCtx, "tcp", target)
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := io.WriteString(conn, "HEAD / HTTP/1.0\r\nHost: "+target+"\r\n\r\n"); err != nil {
			done <- err
			return
		}
		var one [1]byte
		_, err = conn.Read(one[:])
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("验证隧道失败：%w", err)
		}
	case <-verifyCtx.Done():
		return fmt.Errorf("验证隧道失败：%w", verifyCtx.Err())
	}
	if marker, ok := driver.(CapabilityMarker); ok && sess.Mode == ModeHTTPBridge {
		streaming := sess.TransportMode != BridgeModeOneshot
		marker.MarkVerified(streaming)
		sess.Healthy = true
		sess.HealthStatus = HealthAlive
		sess.SupportsStreaming = new(streaming)
		sess.HealthDetail = "隧道已通过端到端验证"
	}
	return nil
}
