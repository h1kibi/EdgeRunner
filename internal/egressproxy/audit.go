package egressproxy

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	OperationHTTPConnect  = "http_connect"
	OperationHTTPRequest  = "http_request"
	OperationSOCKSConnect = "socks_connect"
)

// AuditEvent is one JSONL audit record. It deliberately excludes request URLs,
// query strings, bodies, headers and credentials.
type AuditEvent struct {
	Time       time.Time `json:"time"`
	Operation  string    `json:"operation"`
	Host       string    `json:"host"`
	Port       int       `json:"port"`
	Decision   string    `json:"decision"`
	Reason     string    `json:"reason"`
	Rule       string    `json:"rule,omitempty"`
	Match      string    `json:"match,omitempty"`
	ResolvedIP string    `json:"resolved_ip,omitempty"`
}

// AuditWriter serializes JSONL records under a mutex. Writes are unbuffered so
// a process exit cannot lose already-decided audit lines.
type AuditWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// NewAuditWriter wraps w for concurrent JSONL appends.
func NewAuditWriter(w io.Writer) *AuditWriter {
	return &AuditWriter{w: w}
}

// Write appends one newline-terminated JSON object.
func (a *AuditWriter) Write(ev AuditEvent) error {
	if a == nil || a.w == nil {
		return nil
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	a.mu.Lock()
	defer a.mu.Unlock()
	n, err := a.w.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	return err
}

var errNoAuditWriter = errors.New("审计写入器为空")

func eventFromDecision(clock func() time.Time, op string, dec Decision) AuditEvent {
	if clock == nil {
		clock = time.Now
	}
	decision := "deny"
	if dec.Allowed {
		decision = "allow"
	}
	resolved := ""
	if ip := dec.PinnedIP(); ip != nil {
		resolved = ip.String()
	}
	return AuditEvent{
		Time:       clock().UTC(),
		Operation:  op,
		Host:       dec.Host,
		Port:       dec.Port,
		Decision:   decision,
		Reason:     dec.Reason,
		Rule:       dec.Rule,
		Match:      dec.Match,
		ResolvedIP: resolved,
	}
}

func resolvedIPString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}
