package server

import (
	"context"
	"net"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
)

// A reused tunnel's request gate only sees the name. The pin check must apply
// the task's current address rules to the literal address the tunnel reaches, so
// an excluded address is refused even when the hostname is still in scope.
func TestEgressPinChecksActualAddress(t *testing.T) {
	guard := egress.NewTaskGuard(nil)
	guard.SetProgramLoader(func(int64) (db.ProgramProfile, error) {
		return db.ProgramProfile{
			Scope:    []string{"pinned.test"},
			Excluded: []string{"192.0.2.10"},
		}, nil
	})
	m := &Manager{egressGuard: guard}
	ctx := context.Background()

	if allowed, reason := m.egressPin(ctx, 1, "pinned.test", 443, "https://pinned.test/x", net.ParseIP("10.1.2.3")); !allowed {
		t.Fatalf("任务范围内地址被拒绝：%s", reason)
	}
	if allowed, reason := m.egressPin(ctx, 1, "pinned.test", 443, "https://pinned.test/x", net.ParseIP("192.0.2.10")); allowed {
		t.Fatal("命中 excluded 的目标地址未被拒绝")
	} else if reason == "" {
		t.Fatal("拒绝原因未说明")
	}
}
