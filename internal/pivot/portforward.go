package pivot

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// portForwardDriver 封装已登记的单端口转发映射。
type portForwardDriver struct {
	target    string
	dialAddr  string
	parent    *Session
	mu        sync.Mutex
	active    map[net.Conn]struct{}
	closeOnce sync.Once
}

func newPortForwardDriver(spec Spec, parent *Session) (*portForwardDriver, error) {
	if spec.Host == "" || spec.Port <= 0 {
		return nil, fmt.Errorf("端口转发缺少 host 或 port")
	}
	target := net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
	dialAddr := strings.TrimSpace(spec.DialAddr)
	if dialAddr == "" {
		dialAddr = target
	} else {
		// The checked address is the mapped endpoint. Keeping the original
		// hostname in target would let the health check and the data path
		// validate different strings for the same socket.
		target = dialAddr
	}
	return &portForwardDriver{
		target:   target,
		dialAddr: dialAddr,
		parent:   parent,
		active:   make(map[net.Conn]struct{}),
	}, nil
}

func (d *portForwardDriver) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if addr != d.target && addr != d.dialAddr {
		return nil, fmt.Errorf("端口转发只映射 %s，拒绝拨向 %s", d.target, addr)
	}
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var conn net.Conn
	var err error
	if d.parent != nil && d.parent.Driver() != nil {
		conn, err = d.parent.Driver().DialContext(dialCtx, "tcp", d.dialAddr)
	} else {
		var dialer net.Dialer
		conn, err = dialer.DialContext(dialCtx, "tcp", d.dialAddr)
	}
	if err != nil {
		return nil, &connectionRefusedError{err: err}
	}
	tracked := &trackedConn{Conn: conn}
	tracked.onClose = func() {
		d.mu.Lock()
		delete(d.active, tracked)
		d.mu.Unlock()
	}
	d.mu.Lock()
	d.active[tracked] = struct{}{}
	d.mu.Unlock()
	return tracked, nil
}

func (d *portForwardDriver) Healthy(ctx context.Context) error {
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(dialCtx, "tcp", d.target)
	if err != nil {
		return fmt.Errorf("端口转发端点不可达：%w", err)
	}
	return conn.Close()
}

func (d *portForwardDriver) MaxConcurrency() int { return 32 }

func (d *portForwardDriver) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		conns := make([]net.Conn, 0, len(d.active))
		for conn := range d.active {
			conns = append(conns, conn)
		}
		d.active = make(map[net.Conn]struct{})
		d.mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})
	return nil
}

type trackedConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *trackedConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

func (c *trackedConn) CloseWrite() error {
	if closer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	return nil
}
