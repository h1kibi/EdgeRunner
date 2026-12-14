package pivot

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// HostKeyStore 按 (host,port) 首次记录并持续固定跳板主机公钥。
type HostKeyStore struct {
	mu   sync.Mutex
	path string
	keys map[string]ssh.PublicKey
}

// NewHostKeyStore 创建公钥存储。path 非空时从文件载入并在新增后写回。
func NewHostKeyStore(path string) *HostKeyStore {
	store := &HostKeyStore{path: path, keys: make(map[string]ssh.PublicKey)}
	if path != "" {
		_ = store.load()
	}
	return store
}

func (s *HostKeyStore) load() error {
	content, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.Join(fields[1:], " ")))
		if err != nil {
			continue
		}
		s.keys[fields[0]] = key
	}
	return nil
}

// Verify 固定首次见到的公钥，后续连接必须使用同一公钥。
func (s *HostKeyStore) Verify(hostPort string, key ssh.PublicKey) error {
	if key == nil {
		return errors.New("跳板未提供主机公钥")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pinned, exists := s.keys[hostPort]
	if !exists {
		s.keys[hostPort] = key
		if err := s.persistLocked(); err != nil {
			return fmt.Errorf("保存跳板公钥失败：%w", err)
		}
		return nil
	}
	if pinned.Type() != key.Type() || !bytesEqual(pinned.Marshal(), key.Marshal()) {
		return fmt.Errorf("跳板主机公钥与首次记录不一致：%s", hostPort)
	}
	return nil
}

// Pinned 返回已记录的公钥指纹。
func (s *HostKeyStore) Pinned(hostPort string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.keys[hostPort]
	if !ok {
		return ""
	}
	return ssh.FingerprintSHA256(key)
}

func (s *HostKeyStore) persistLocked() error {
	if s.path == "" {
		return nil
	}
	var builder strings.Builder
	for host, key := range s.keys {
		builder.WriteString(host)
		builder.WriteByte(' ')
		builder.WriteString(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))))
		builder.WriteByte('\n')
	}
	return os.WriteFile(s.path, []byte(builder.String()), 0o600)
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type sshDriver struct {
	client           *ssh.Client
	closeOnce        sync.Once
	entryFingerprint string
}

// DialError marks a failure before the SSH handshake, so no credential was
// sent and an authentication-attempt budget may be refunded.
type DialError struct{ err error }

func (e *DialError) Error() string { return fmt.Sprintf("连接 SSH 跳板失败：%v", e.err) }
func (e *DialError) Unwrap() error { return e.err }

func newSSHDriver(ctx context.Context, spec Spec, auth Auth, parent *Session, cfg Config) (*sshDriver, error) {
	var methods []ssh.AuthMethod
	if len(auth.PrivateKey) > 0 {
		signer, err := ssh.ParsePrivateKey(auth.PrivateKey)
		if err != nil {
			return nil, localErrorf("解析 SSH\u0020私钥失败：%w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if auth.Password != "" {
		methods = append(methods, ssh.Password(auth.Password))
	}
	if len(methods) == 0 {
		return nil, errors.New("SSH 跳板缺少可用认证方式")
	}
	hostPort := net.JoinHostPort(spec.Host, fmt.Sprint(spec.Port))
	dialAddr := strings.TrimSpace(spec.DialAddr)
	if dialAddr == "" {
		dialAddr = hostPort
	}
	var hostKeyCallback ssh.HostKeyCallback
	if cfg.InsecureHostKeys {
		hostKeyCallback = ssh.InsecureIgnoreHostKey()
	} else {
		hostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			return cfg.HostKeys.Verify(hostPort, key)
		}
	}
	clientCfg := &ssh.ClientConfig{
		User:            spec.User,
		Auth:            methods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         15 * time.Second,
	}
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var conn net.Conn
	var err error
	if parent != nil && parent.Driver() != nil {
		conn, err = parent.Driver().DialContext(dialCtx, "tcp", dialAddr)
	} else {
		conn, err = (&net.Dialer{}).DialContext(dialCtx, "tcp", dialAddr)
	}
	if err != nil {
		return nil, &DialError{err: err}
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, hostPort, clientCfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SSH 握手失败：%w", err)
	}
	fingerprint := ""
	if pinned := cfg.HostKeys.Pinned(hostPort); pinned != "" {
		fingerprint = hashFingerprint(hostPort, pinned)
	}
	return &sshDriver{client: ssh.NewClient(sshConn, chans, reqs), entryFingerprint: fingerprint}, nil
}

func (d *sshDriver) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := d.client.DialContext(ctx, network, addr)
	if err != nil {
		if strings.Contains(err.Error(), "connection refused") {
			return nil, &connectionRefusedError{err: err}
		}
		return nil, err
	}
	return conn, nil
}

func (d *sshDriver) Healthy(ctx context.Context) error {
	if d.client == nil {
		return errors.New("SSH 客户端未建立")
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := d.client.SendRequest("keepalive@openssh.com", true, nil)
		done <- err
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		return err
	}
}

func (d *sshDriver) MaxConcurrency() int { return 64 }

func (d *sshDriver) Capabilities() DriverCapabilities {
	return DriverCapabilities{
		HealthStatus:      HealthAlive,
		TransportMode:     ModeSSH,
		SupportsStreaming: new(true),
		HealthDetail:      "SSH 动态转发",
		EntryFingerprint:  d.entryFingerprint,
	}
}

func (d *sshDriver) Close() error {
	var err error
	d.closeOnce.Do(func() {
		if d.client != nil {
			err = d.client.Close()
		}
	})
	return err
}

// isTunnelFailure 区分通道传输故障与远端目标明确拒绝。
func isTunnelFailure(err error) bool {
	if err == nil {
		return false
	}
	var refusal *connectionRefusedError
	if errors.As(err, &refusal) {
		return false
	}
	var openErr *ssh.OpenChannelError
	if errors.As(err, &openErr) {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	return true
}
