package pivot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

const (
	halfChunkSize         = 64 * 1024
	halfDefaultWriteLimit = 30 * time.Second
)

var (
	errHalfQueueFull  = errors.New("桥接上行队列超出上限")
	errBridgeNotFound = errors.New("桥接端点拒绝认证或模板已过期")
)

// halfConn carries one TCP stream as a long half_down response plus short
// half_up POSTs. A connection id ties both directions together on the bridge.
type halfConn struct {
	driver *httpBridgeDriver
	target string
	connID string

	mu            sync.Mutex
	body          io.ReadCloser
	bodyReady     chan struct{}
	bodyErr       error
	downCancel    context.CancelFunc
	closed        bool
	readTimer     *time.Timer
	readTimedOut  bool
	writeClosed   bool
	writeDeadline time.Time
	writeTimer    *time.Timer
	writeTimedOut bool
	writeCancel   context.CancelFunc

	writeMu   sync.Mutex
	closeOnce sync.Once
	onClose   func()
	local     net.Addr
	remote    net.Addr
}

func (d *httpBridgeDriver) newHalfConn(ctx context.Context, addr string) (net.Conn, error) {
	connID, err := randomToken(24)
	if err != nil {
		return nil, err
	}
	downCtx, cancel := context.WithCancel(context.Background())
	conn := &halfConn{driver: d, target: addr, connID: connID, downCancel: cancel, bodyReady: make(chan struct{})}
	if host, portText, splitErr := net.SplitHostPort(addr); splitErr == nil {
		port, _ := strconv.Atoi(portText)
		conn.remote = &net.TCPAddr{IP: net.ParseIP(host), Port: port}
	}

	expiry := time.Now().Add(bridgeHeaderTTL)
	request, err := http.NewRequestWithContext(downCtx, http.MethodPost, d.url, http.NoBody)
	if err != nil {
		cancel()
		return nil, err
	}
	request.ContentLength = 0
	request.Header.Set(d.header, SignBridgeRequest(d.token, expiry, "half_down", addr+"\n"+connID))

	conn.onClose = func() {
		d.mu.Lock()
		delete(d.active, conn)
		d.mu.Unlock()
	}
	go func() {
		resp, err := d.client.Do(request)
		if err != nil {
			conn.mu.Lock()
			if !conn.closed {
				conn.bodyErr = fmt.Errorf("桥接 half_down 连接失败：%w", err)
			}
			conn.mu.Unlock()
			close(conn.bodyReady)
			return
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			conn.mu.Lock()
			if !conn.closed {
				conn.bodyErr = bridgeResponseError(resp.StatusCode)
			}
			conn.mu.Unlock()
			close(conn.bodyReady)
			return
		}
		conn.mu.Lock()
		if conn.closed {
			conn.mu.Unlock()
			_ = resp.Body.Close()
			close(conn.bodyReady)
			return
		}
		conn.body = resp.Body
		conn.mu.Unlock()
		d.mu.Lock()
		d.active[conn] = struct{}{}
		d.mu.Unlock()
		close(conn.bodyReady)
	}()
	return conn, nil
}

func bridgeResponseError(status int) error {
	switch status {
	case http.StatusNotFound:
		return errBridgeNotFound
	case http.StatusTooManyRequests:
		return errHalfQueueFull
	case http.StatusBadGateway:
		return &connectionRefusedError{err: errors.New("桥接目标拒绝连接")}
	default:
		return fmt.Errorf("桥接端点返回状态 %d", status)
	}
}

func (c *halfConn) send(ctx context.Context, action string, payload []byte) (int, error) {
	expiry := time.Now().Add(bridgeHeaderTTL)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.driver.url, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	request.ContentLength = int64(len(payload))
	request.Header.Set(c.driver.header,
		SignBridgeRequest(c.driver.token, expiry, action, c.target+"\n"+c.connID))
	response, err := c.driver.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return 0, bridgeResponseError(response.StatusCode)
	}
	if action != "half_up" {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return len(payload), nil
	}
	var ack struct {
		Accepted int `json:"accepted"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&ack); err != nil {
		return 0, fmt.Errorf("桥接 half_up 响应无效：%w", err)
	}
	if ack.Accepted < 0 || ack.Accepted > len(payload) {
		return 0, fmt.Errorf("桥接 half_up 接受字节数异常：%d/%d", ack.Accepted, len(payload))
	}
	return ack.Accepted, nil
}

func (c *halfConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if c.readTimedOut {
		c.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	body := c.body
	ready := c.bodyReady
	bodyErr := c.bodyErr
	c.mu.Unlock()
	if body == nil {
		if bodyErr != nil {
			return 0, bodyErr
		}
		<-ready
		c.mu.Lock()
		timedOut, closed := c.readTimedOut, c.closed
		body, bodyErr = c.body, c.bodyErr
		c.mu.Unlock()
		if body == nil {
			if closed {
				return 0, net.ErrClosed
			}
			if timedOut {
				return 0, os.ErrDeadlineExceeded
			}
			if bodyErr != nil {
				return 0, bodyErr
			}
			return 0, io.EOF
		}
	}
	n, err := body.Read(p)
	if err != nil {
		c.mu.Lock()
		timedOut, closed := c.readTimedOut, c.closed
		c.mu.Unlock()
		if closed {
			return n, net.ErrClosed
		}
		if timedOut {
			return n, os.ErrDeadlineExceeded
		}
	}
	return n, err
}

func (c *halfConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if c.writeClosed {
		c.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	if c.writeTimedOut {
		c.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	deadline := c.writeDeadline
	c.mu.Unlock()

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > halfChunkSize {
			chunk = chunk[:halfChunkSize]
		}
		var ctx context.Context
		var cancel context.CancelFunc
		if deadline.IsZero() {
			ctx, cancel = context.WithTimeout(context.Background(), halfDefaultWriteLimit)
		} else {
			if !time.Now().Before(deadline) {
				return total, os.ErrDeadlineExceeded
			}
			ctx, cancel = context.WithDeadline(context.Background(), deadline)
		}
		c.mu.Lock()
		c.writeCancel = cancel
		c.mu.Unlock()

		written, err := c.send(ctx, "half_up", chunk)
		// A stateful PHP bridge can accept half_up before its half_down request
		// has registered the connection; the reference loopback server does the
		// same. Retry that transient 404 briefly instead of tearing down a
		// working stream.
		for attempt := 0; (errors.Is(err, errHalfQueueFull) || errors.Is(err, errBridgeNotFound)) && attempt < 40; attempt++ {
			select {
			case <-time.After(50 * time.Millisecond):
			case <-ctx.Done():
			}
			if ctx.Err() != nil {
				break
			}
			written, err = c.send(ctx, "half_up", chunk)
		}
		cancel()
		c.mu.Lock()
		c.writeCancel = nil
		timedOut := c.writeTimedOut ||
			(!deadline.IsZero() && !time.Now().Before(deadline)) ||
			errors.Is(ctx.Err(), context.DeadlineExceeded)
		closed := c.closed
		c.mu.Unlock()
		if written > len(chunk) {
			written = len(chunk)
		}
		total += written
		if err != nil {
			if timedOut {
				return total, os.ErrDeadlineExceeded
			}
			if closed {
				return total, net.ErrClosed
			}
			return total, err
		}
		if written != len(chunk) {
			return total, io.ErrShortWrite
		}
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *halfConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	if c.writeClosed {
		c.mu.Unlock()
		return nil
	}
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.writeClosed = true
	deadline := c.writeDeadline
	c.mu.Unlock()

	var ctx context.Context
	var cancel context.CancelFunc
	if deadline.IsZero() {
		ctx, cancel = context.WithTimeout(context.Background(), halfDefaultWriteLimit)
	} else {
		ctx, cancel = context.WithDeadline(context.Background(), deadline)
	}
	c.mu.Lock()
	c.writeCancel = cancel
	c.mu.Unlock()
	_, err := c.send(ctx, "half_close", nil)
	cancel()
	c.mu.Lock()
	c.writeCancel = nil
	timedOut := c.writeTimedOut ||
		(!deadline.IsZero() && !time.Now().Before(deadline)) ||
		errors.Is(ctx.Err(), context.DeadlineExceeded)
	c.mu.Unlock()
	if err != nil {
		if timedOut {
			return os.ErrDeadlineExceeded
		}
		return err
	}
	return nil
}

func (c *halfConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		cancel := c.downCancel
		writeCancel := c.writeCancel
		body := c.body
		c.body = nil
		if c.readTimer != nil {
			c.readTimer.Stop()
		}
		if c.writeTimer != nil {
			c.writeTimer.Stop()
		}
		c.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if writeCancel != nil {
			writeCancel()
		}
		if body != nil {
			_ = body.Close()
		}
		if c.onClose != nil {
			c.onClose()
		}
	})
	return nil
}

func (c *halfConn) LocalAddr() net.Addr {
	if c.local != nil {
		return c.local
	}
	return &net.TCPAddr{}
}

func (c *halfConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return &net.TCPAddr{}
}

func (c *halfConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *halfConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	if c.readTimer != nil {
		c.readTimer.Stop()
		c.readTimer = nil
	}
	c.readTimedOut = false
	if !t.IsZero() {
		delay := time.Until(t)
		if delay <= 0 {
			c.readTimedOut = true
			cancel := c.downCancel
			c.mu.Unlock()
			if cancel != nil {
				cancel()
			}
			return nil
		}
		c.readTimer = time.AfterFunc(delay, func() {
			c.mu.Lock()
			c.readTimedOut = true
			cancel := c.downCancel
			c.mu.Unlock()
			if cancel != nil {
				cancel()
			}
		})
	}
	c.mu.Unlock()
	return nil
}

func (c *halfConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	if c.writeTimer != nil {
		c.writeTimer.Stop()
		c.writeTimer = nil
	}
	c.writeDeadline = t
	c.writeTimedOut = false
	if !t.IsZero() {
		delay := time.Until(t)
		if delay <= 0 {
			c.writeTimedOut = true
			cancel := c.writeCancel
			c.mu.Unlock()
			if cancel != nil {
				cancel()
			}
			return nil
		}
		c.writeTimer = time.AfterFunc(delay, func() {
			c.mu.Lock()
			c.writeTimedOut = true
			cancel := c.writeCancel
			c.mu.Unlock()
			if cancel != nil {
				cancel()
			}
		})
	}
	c.mu.Unlock()
	return nil
}

var _ net.Conn = (*halfConn)(nil)
