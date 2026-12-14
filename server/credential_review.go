package server

import (
	"context"
	"log"
	"time"
)

// runCredentialReviewSweep promotes untested credential targets whose
// registration is at least an hour old into the persisted needs_review state.
// The first pass runs immediately so a restart exposes the existing backlog.
func (s *Server) runCredentialReviewSweep(ctx context.Context) {
	sweep := func() {
		now := time.Now()
		// A reservation whose lease elapsed belongs to a process that exited or
		// never delivered its settlement. Its issued authentication is unknown,
		// so the reservation turns into an unsettled blocker for every process
		// and restart; an operator resolves it through the reservation review API.
		if n, err := s.m.pg.ExpireStaleCredentialAttemptReservations(now); err != nil {
			log.Printf("[credential] reservation lease sweep: %v", err)
		} else if n > 0 {
			log.Printf("[credential] 已将 %d 个超过租期未结算的认证预留转为未结算复核", n)
		}
		n, err := s.m.pg.PromoteOverdueCredentialReviews(now)
		if err != nil {
			log.Printf("[credential] overdue review sweep: %v", err)
			return
		}
		if n > 0 {
			log.Printf("[credential] 已将 %d 个超过一小时仍未验证的凭据单元转为人工资格复核", n)
		}
	}
	sweep()
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweep()
		}
	}
}
