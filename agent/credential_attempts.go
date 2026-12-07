package agent

import (
	"fmt"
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

// CredentialUntestedRecorder is the optional capability that inserts an
// untested matrix cell for a target inferred from a sibling asset. It does not
// count an attempt; the real verification updates the same cell through the
// normal outcome path.
type CredentialUntestedRecorder interface {
	SeedCredentialUntested(taskID, credID int64, host string, port int, protocol string) error
}

// seedCredentialUntested records the pre-verification cell when the credential
// service supports it. Services without the capability keep the matrix outcome
// only from the real attempt, so verification still proceeds.
func (t *ToolSet) seedCredentialUntested(credID int64, host string, port int, protocol string) {
	if t == nil || t.creds == nil || t.taskID <= 0 || credID <= 0 {
		return
	}
	recorder, ok := t.creds.(CredentialUntestedRecorder)
	if !ok {
		log.Printf("[credential] service cannot seed untested cell task_id=%d credential_id=%d", t.taskID, credID)
		return
	}
	if err := recorder.SeedCredentialUntested(t.taskID, credID, host, port, protocol); err != nil {
		log.Printf("[credential] untested cell writeback failed task_id=%d credential_id=%d: %v", t.taskID, credID, err)
	}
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
	} else {
		switch status {
		case db.AttemptOK:
			_ = t.creds.RecordResult(t.taskID, credID, "ok", time.Now())
		case db.AttemptFail:
			_ = t.creds.RecordResult(t.taskID, credID, "auth_failed", time.Now())
		case db.AttemptLocked:
			_ = t.creds.RecordResult(t.taskID, credID, "locked", time.Now())
		}
	}
	if status == db.AttemptOK {
		t.recordAuthProgress(credID, host, port, protocol)
	}
}

// recordAuthProgress writes one target-level auth_ok fact so TargetHealth sees
// a successful authentication as progress even when no new secret was captured.
// The in-memory key prevents repeated successful probes in one run from
// flooding the graph; a failed fact write is retried by the next auth success.
func (t *ToolSet) recordAuthProgress(credID int64, host string, port int, protocol string) {
	if t == nil || t.ts == nil || t.taskID <= 0 || t.ownerNode <= 0 || credID <= 0 {
		return
	}
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	host = strings.TrimSpace(host)
	if protocol == "" || host == "" || port <= 0 {
		return
	}
	key := fmt.Sprintf("%d|%s|%d|%s", credID, strings.ToLower(host), port, protocol)
	if _, loaded := t.authProgress.LoadOrStore(key, true); loaded {
		return
	}
	payload := map[string]any{
		"fact_type":      db.FactTypeClaim,
		"summary":        fmt.Sprintf("认证成功：凭据 #%d 通过 %s 登录 %s:%d", credID, protocol, host, port),
		"detail":         "受控认证核验返回成功；未新增明文秘密。",
		"confidence":     "observed",
		"progress_event": "auth_ok",
		"target_host":    host,
	}
	if _, err := t.ts.AddNodeLinked(db.KindFact, payload, 5, "confirmed", t.worker, t.assetIDsForHost(host), t.ownerNode, db.RelYields); err != nil {
		t.authProgress.Delete(key)
		log.Printf("[credential] auth_ok fact writeback failed task_id=%d credential_id=%d target=%s:%d: %v", t.taskID, credID, host, port, err)
	}
}

func (t *ToolSet) assetIDsForHost(host string) []int64 {
	if t == nil || t.as == nil || t.taskID <= 0 {
		return nil
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" {
		return nil
	}
	assets, err := t.as.QueryByTask(t.taskID, "", 500, 0)
	if err != nil {
		return nil
	}
	hosts := map[string]bool{host: true}
	out := make([]int64, 0, 4)
	for _, asset := range assets {
		if asset != nil && assetMatchesHosts(asset, hosts) {
			out = append(out, asset.ID)
		}
	}
	return out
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

// credentialAttemptCounter reports one credential × target cell's attempts.
// The server credential service implements it; test fakes may not.
type credentialAttemptCounter interface {
	CredentialAttemptCount(taskID, credID int64, host string, port int, protocol string) (int, error)
}

// credentialAttemptsUsed returns the recorded attempts for the cell. A service
// that cannot report a count is a configuration error, not zero attempts.
func (t *ToolSet) credentialAttemptsUsed(credID int64, host string, port int, protocol string) (int, error) {
	if t == nil || t.creds == nil || t.taskID <= 0 || credID <= 0 {
		return 0, fmt.Errorf("读取尝试次数需要任务、凭据与凭据服务")
	}
	counter, ok := t.creds.(credentialAttemptCounter)
	if !ok {
		return 0, fmt.Errorf("凭据服务未提供尝试次数统计")
	}
	return counter.CredentialAttemptCount(t.taskID, credID, host, port, protocol)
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
