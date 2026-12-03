package agent

import (
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// CredentialAttemptRecorder is the optional validation-matrix capability of the
// credential service. Test fakes may implement only CredentialService.
type CredentialAttemptRecorder interface {
	RecordCredentialOutcome(taskID, credID int64, host string, port int, protocol, status, detail string, now time.Time) error
}

// recordCredentialOutcome mirrors one authentication attempt. Transport errors
// are recorded for visibility but never touch the breaker; only definite auth
// results escalate credential health.
func (t *ToolSet) recordCredentialOutcome(credID int64, host string, port int, protocol, status, detail string) {
	if credID <= 0 || t.creds == nil || t.taskID <= 0 || status == "" {
		return
	}
	if recorder, ok := t.creds.(CredentialAttemptRecorder); ok {
		if err := recorder.RecordCredentialOutcome(t.taskID, credID, host, port, protocol, status, detail, time.Now()); err != nil {
			log.Printf("[credential] attempt writeback failed task_id=%d credential_id=%d", t.taskID, credID)
		}
		return
	}
	switch status {
	case db.AttemptOK:
		_ = t.creds.RecordResult(t.taskID, credID, "ok", time.Now())
	case db.AttemptFail:
		_ = t.creds.RecordResult(t.taskID, credID, "auth_failed", time.Now())
	case db.AttemptLocked:
		_ = t.creds.RecordResult(t.taskID, credID, "locked", time.Now())
	}
}

// classifySSHFailure separates definite authentication rejections from transport
// failures without echoing server banners or credential material.
func classifySSHFailure(err error) (status, detail string) {
	return classifySSHFailureWithMethods(err, nil, false, false)
}

// classifySSHFailureWithMethods uses the server methods captured by
// ClientAuthCallback to distinguish "this credential was rejected" from "this
// server offers no authentication method the caller can use".
func classifySSHFailureWithMethods(err error, allowed []string, passwordAttempt, keyAttempt bool) (status, detail string) {
	if len(allowed) > 0 {
		canPassword := containsAuthMethod(allowed, "password") || containsAuthMethod(allowed, "keyboard-interactive")
		canKey := containsAuthMethod(allowed, "publickey")
		if passwordAttempt && !keyAttempt && !canPassword {
			return db.AttemptMethodUnsupported, "SSH 服务端不接受口令/键盘交互认证"
		}
		if keyAttempt && !passwordAttempt && !canKey {
			return db.AttemptMethodUnsupported, "SSH 服务端不接受公钥认证"
		}
	}
	lower := strings.ToLower(err.Error())
	switch {
	// x/crypto/ssh emits "no supported methods remain" for ANY failed auth
	// attempt, including a wrong password. Only a server that rejected the
	// attempt without accepting any configured method is a real method issue.
	case strings.Contains(lower, "no supported methods remain") && strings.Contains(lower, "attempted methods [none]"):
		return db.AttemptMethodUnsupported, "SSH 服务未提供可用认证方式"
	case strings.Contains(lower, "unable to authenticate"), strings.Contains(lower, "permission denied"):
		return db.AttemptFail, "SSH 认证失败"
	case strings.Contains(lower, "timeout"), strings.Contains(lower, "deadline exceeded"):
		return db.AttemptNetErr, "连接或认证超时"
	default:
		return db.AttemptNetErr, "SSH 连接失败"
	}
}

type credentialAttemptLister interface {
	ListCredentialAttempts(taskID int64, limit int) ([]db.CredentialAttempt, error)
}

// credentialMatrixPending lists matrix cells that still need action: verified
// successes and transport failures to retest. Known auth failures stay out as
// noise.
func (t *ToolSet) credentialMatrixPending(limit int) []map[string]any {
	if t.creds == nil || t.taskID <= 0 || limit <= 0 {
		return nil
	}
	lister, ok := t.creds.(credentialAttemptLister)
	if !ok {
		return nil
	}
	rows, err := lister.ListCredentialAttempts(t.taskID, 50)
	if err != nil {
		return nil
	}
	out := make([]map[string]any, 0, limit)
	for _, a := range rows {
		if a.Status == db.AttemptFail || a.Status == db.AttemptLocked {
			continue
		}
		out = append(out, map[string]any{
			"credential_id": a.CredentialID,
			"target":        net.JoinHostPort(a.TargetHost, strconv.Itoa(a.TargetPort)),
			"protocol":      a.Protocol,
			"status":        a.Status,
			"attempts":      a.AttemptCount,
			"last_error":    a.LastError,
		})
		if len(out) >= limit {
			break
		}
	}
	return out
}

// targetHealthOverview projects the per-target worker-time aggregation into the
// planner snapshot. Shares stay as measured; no threshold is applied here.
func (t *ToolSet) targetHealthOverview(limit int) []map[string]any {
	if t.ts == nil || limit <= 0 {
		return nil
	}
	targets, err := t.ts.TargetHealthAll()
	if err != nil {
		return nil
	}
	out := make([]map[string]any, 0, limit)
	for _, target := range targets {
		item := map[string]any{
			"target":                               target.TargetKey,
			"worker_seconds":                       target.WorkerSeconds,
			"worker_seconds_since_last_productive": target.WorkerSecondsSinceLastProductive,
			"worker_share":                         target.WorkerShare,
			"finished_intents":                     target.FinishedIntents,
			"routes":                               target.Routes,
			"runs_since_last_productive":           target.RunsSinceLastProductive,
			"human_involved":                       target.HumanInvolved,
			"state":                                target.State,
			"reason":                               target.Reason,
		}
		if target.InstanceKey != "" {
			item["instance"] = target.InstanceKey
		}
		out = append(out, item)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func containsAuthMethod(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(value, want) {
			return true
		}
	}
	return false
}
