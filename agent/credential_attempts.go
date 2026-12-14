package agent

import (
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// CredentialAttemptRecorder is the optional validation-matrix capability of the
// credential service. Test fakes may implement only CredentialService.
type CredentialAttemptRecorder interface {
	RecordCredentialOutcome(taskID, credID int64, host string, port int, protocol, status, detail string, now time.Time) error
}

// CredentialZoneAttemptRecorder lets a caller pin the matrix cell to the trust
// zone it actually executed in. Services that only implement the older
// interface keep working; the zone then falls back to the task asset.
type CredentialZoneAttemptRecorder interface {
	RecordCredentialOutcomeInZone(taskID, credID int64, host string, port int, protocol, zone, status, detail string, now time.Time) error
}

// CredentialUntestedRecorder is the optional capability that inserts an
// untested matrix cell for a target inferred from a sibling asset. It does not
// count an attempt; the real verification updates the same cell through the
// normal outcome path.
type CredentialUntestedRecorder interface {
	SeedCredentialUntested(taskID, credID int64, host string, port int, protocol string) error
}

// CredentialZoneUntestedRecorder seeds a pending cell in an explicit zone.
type CredentialZoneUntestedRecorder interface {
	SeedCredentialUntestedInZone(taskID, credID int64, host string, port int, protocol, zone string) error
}

// CredentialCellRecorder is the identity- and zone-aware matrix capability.
// Services that only implement the zone interface keep working, but the cell
// then falls back to the credential's registered identity.
type CredentialCellRecorder interface {
	RecordCredentialOutcomeDetail(taskID, credID int64, host string, port int, protocol string, key db.CredentialCellKey, status, errorKind, detail string, now time.Time) error
}

// CredentialCellUntestedRecorder seeds a pending identity × zone cell.
type CredentialCellUntestedRecorder interface {
	SeedCredentialUntestedDetail(taskID, credID int64, host string, port int, protocol string, key db.CredentialCellKey) error
}

// seedCredentialUntested records the pre-verification cell when the credential
// service supports it. Services without the capability keep the matrix outcome
// only from the real attempt, so verification still proceeds.
func (t *ToolSet) seedCredentialUntested(credID int64, host string, port int, protocol string) {
	t.seedCredentialUntestedDetail(credID, "", host, port, protocol, "")
}

func (t *ToolSet) seedCredentialUntestedInZone(credID int64, host string, port int, protocol, zone string) {
	t.seedCredentialUntestedDetail(credID, "", host, port, protocol, zone)
}

func (t *ToolSet) seedCredentialUntestedDetail(credID int64, identity, host string, port int, protocol, zone string) {
	if t == nil || t.creds == nil || t.taskID <= 0 || credID <= 0 {
		return
	}
	key := db.CredentialCellKey{Identity: identity, Zone: zone}
	var err error
	if recorder, ok := t.creds.(CredentialCellUntestedRecorder); ok {
		err = recorder.SeedCredentialUntestedDetail(t.taskID, credID, host, port, protocol, key)
	} else if recorder, ok := t.creds.(CredentialZoneUntestedRecorder); ok {
		err = recorder.SeedCredentialUntestedInZone(t.taskID, credID, host, port, protocol, zone)
	} else if recorder, ok := t.creds.(CredentialUntestedRecorder); ok {
		err = recorder.SeedCredentialUntested(t.taskID, credID, host, port, protocol)
	} else {
		log.Printf("[credential] service cannot seed untested cell task_id=%d credential_id=%d", t.taskID, credID)
		return
	}
	if err != nil {
		log.Printf("[credential] untested cell writeback failed task_id=%d credential_id=%d: %v", t.taskID, credID, err)
	}
}

// recordCredentialOutcome mirrors one authentication attempt. Transport errors
// and unknown results are recorded for visibility but never touch the breaker;
// only definite auth results escalate credential health.
func (t *ToolSet) recordCredentialOutcome(credID int64, host string, port int, protocol, status, detail string) {
	t.recordCredentialOutcomeDetail(credID, "", host, port, protocol, "", status, "", detail)
}

func (t *ToolSet) recordCredentialOutcomeInZone(credID int64, host string, port int, protocol, zone, status, detail string) {
	t.recordCredentialOutcomeDetail(credID, "", host, port, protocol, zone, status, "", detail)
}

func (t *ToolSet) recordCredentialOutcomeDetail(credID int64, identity, host string, port int, protocol, zone, status, errorKind, detail string) {
	if credID <= 0 || t.creds == nil || t.taskID <= 0 || status == "" {
		return
	}
	key := db.CredentialCellKey{Identity: identity, Zone: zone}
	if recorder, ok := t.creds.(CredentialCellRecorder); ok {
		if err := recorder.RecordCredentialOutcomeDetail(t.taskID, credID, host, port, protocol, key, status, errorKind, detail, time.Now()); err != nil {
			log.Printf("[credential] attempt writeback failed task_id=%d credential_id=%d: %v", t.taskID, credID, err)
		}
	} else if recorder, ok := t.creds.(CredentialZoneAttemptRecorder); ok {
		if err := recorder.RecordCredentialOutcomeInZone(t.taskID, credID, host, port, protocol, zone, status, detail, time.Now()); err != nil {
			log.Printf("[credential] attempt writeback failed task_id=%d credential_id=%d: %v", t.taskID, credID, err)
		}
	} else if recorder, ok := t.creds.(CredentialAttemptRecorder); ok {
		if err := recorder.RecordCredentialOutcome(t.taskID, credID, host, port, protocol, status, detail, time.Now()); err != nil {
			log.Printf("[credential] attempt writeback failed task_id=%d credential_id=%d: %v", t.taskID, credID, err)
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
		"observation_context": db.ObservationContext{
			Target:   db.NormalizeObservationTarget(net.JoinHostPort(host, strconv.Itoa(port))),
			Identity: "credential:" + strconv.FormatInt(credID, 10),
			Channel:  protocol,
			Action:   "authenticate",
			Result:   "success", ResultKind: db.ObservationResultSuccess,
		},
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
	case strings.Contains(lower, "主机公钥"), strings.Contains(lower, "host key"):
		// A host-identity failure says nothing about the credential.
		return db.AttemptUnknown, "SSH 主机身份校验失败"
	case strings.Contains(lower, "timeout"), strings.Contains(lower, "deadline exceeded"):
		return db.AttemptNetErr, "连接或认证超时"
	default:
		return db.AttemptNetErr, "SSH 连接失败"
	}
}

type credentialAttemptLister interface {
	ListCredentialAttempts(taskID int64, limit int) ([]db.CredentialAttempt, error)
}

// CredentialAttemptReserver is the atomic-budget capability required before a
// credential is sent. ReserveCredentialAttempt claims one independent attempt
// before it is launched; RecordReservedCredentialOutcomeDetail settles that
// reservation; failures that never reached authentication refund it through
// the consume flag. Settling or refunding addresses the reservation id, never
// the cell, so one caller cannot rewrite another in-flight attempt. A service
// without this capability is refused instead of falling back to a read-then-
// write count that concurrent callers can overshoot.
type CredentialAttemptReserver interface {
	ReserveCredentialAttempt(taskID, credID int64, host string, port int, protocol string, key db.CredentialCellKey, limit int) (db.CredentialAttemptReservation, error)
	ReleaseCredentialAttempt(taskID, credID, reservationID int64) error
	RecordReservedCredentialOutcomeDetail(taskID, credID, reservationID int64, status, errorKind, detail string, now time.Time, consume bool) error
}

// CredentialSettlementBlocker persists an unrecorded authentication outcome for
// one reservation. Reservation then refuses the credential until review, so a
// failed writeback cannot silently skip the circuit breaker. An already settled
// reservation returns db.ErrCredentialReservationSettled and needs no marker.
type CredentialSettlementBlocker interface {
	MarkCredentialAttemptUnsettled(taskID, credID, reservationID int64, detail string) error
}

// credentialAttemptBudget holds one attempt claim until it is settled. The
// attempt is counted atomically before the credential is sent.
type credentialAttemptBudget struct {
	t             *ToolSet
	credID        int64
	reservationID int64
	host          string
	port          int
	protocol      string
	done          bool
}

// reserveCredentialAttempt claims one attempt for the cell through the
// service's atomic reservation. A service that cannot reserve atomically is
// refused: reading a count and writing it back later lets concurrent callers
// spend the same remaining budget.
func (t *ToolSet) reserveCredentialAttempt(credID int64, identity, host string, port int, protocol, zone string) (*credentialAttemptBudget, error) {
	if t == nil || t.creds == nil || t.taskID <= 0 || credID <= 0 {
		return nil, fmt.Errorf("读取尝试次数需要任务、凭据与凭据服务")
	}
	reserver, ok := t.creds.(CredentialAttemptReserver)
	if !ok {
		return nil, fmt.Errorf("凭据服务未提供原子尝试次数预留能力，拒绝发起认证")
	}
	limit := t.credentialAttemptLimit
	if limit <= 0 {
		limit = db.DefaultCredentialPolicy.MaxAttemptsPerTarget
	}
	key := db.CredentialCellKey{Identity: identity, Zone: zone}
	res, err := reserver.ReserveCredentialAttempt(t.taskID, credID, host, port, protocol, key, limit)
	if err != nil {
		return nil, fmt.Errorf("预留尝试次数失败：%w", err)
	}
	if !res.Allowed {
		switch {
		case res.SettlementFailed:
			return nil, credentialUnsettledRefused(credID, res.BlockedReservationID)
		case res.BreakerReason != "":
			return nil, credentialBreakerRefused(credID, res.BreakerReason)
		}
		return nil, credentialBudgetRefused(credID, host, port, identity, res.Used, res.Limit)
	}
	if res.ReservationID <= 0 {
		return nil, fmt.Errorf("凭据服务未返回预留标识，拒绝发起认证")
	}
	return &credentialAttemptBudget{
		t: t, credID: credID, reservationID: res.ReservationID,
		host: host, port: port, protocol: protocol,
	}, nil
}

func credentialBudgetRefused(credID int64, host string, port int, identity string, used, limit int) error {
	return fmt.Errorf("凭据 #%d 对 %s 以身份 %s 已尝试 %d 次，达到单目标上限 %d",
		credID, net.JoinHostPort(host, strconv.Itoa(port)), identity, used, limit)
}

// credentialUnsettledRefused reports a credential whose issued authentication
// has no recorded outcome. The breaker state is unknown, so authentication
// stops until a human reviews that reservation or an elapsed lease confirms
// the process that issued it is gone.
func credentialUnsettledRefused(credID, reservationID int64) error {
	if reservationID > 0 {
		return fmt.Errorf("凭据 #%d 的预留 %d 尚未结算或复核，认证结果未记录，后续认证被保守阻断并等待人工处理",
			credID, reservationID)
	}
	return fmt.Errorf("凭据 #%d 已有认证发出但结果未记录，后续认证被阻断并等待人工复核", credID)
}

// credentialBreakerRefused reports the credential state that the reservation
// re-read under the credential lock: an operator lock or an active cooldown.
func credentialBreakerRefused(credID int64, reason string) error {
	return fmt.Errorf("凭据 #%d 当前不可用：%s", credID, reason)
}

// settle writes this reservation's outcome and reports a failed writeback.
// consume=false refunds the reservation for a failure that never issued
// authentication; unknown outcomes are kept, so a service that cannot prove the
// credential was not sent stays counted. A failed writeback blocks only this
// reservation: a concurrent success must not clear another attempt's failure.
func (b *credentialAttemptBudget) settle(status, errorKind, detail string, consume bool) error {
	if b == nil || b.t == nil || b.done || status == "" {
		return nil
	}
	b.done = true
	reserver, ok := b.t.creds.(CredentialAttemptReserver)
	if !ok {
		log.Printf("[credential] reservation service disappeared task_id=%d credential_id=%d", b.t.taskID, b.credID)
		blocked, _, blockErr := b.blockUnsettled("凭据服务不再支持结算")
		switch {
		case blocked && blockErr != nil:
			return fmt.Errorf("认证结果未能记录：凭据服务不再支持结算；未结算标记也写入失败：%v；后续认证被保守阻断", blockErr)
		case blocked:
			return fmt.Errorf("认证结果未能记录：凭据服务不再支持结算；已阻断该凭据后续认证并等待人工复核")
		default:
			return fmt.Errorf("认证结果未能记录：凭据服务不再支持结算；该凭据暂时无法发起新认证")
		}
	}
	if err := reserver.RecordReservedCredentialOutcomeDetail(b.t.taskID, b.credID, b.reservationID,
		status, errorKind, detail, time.Now(), consume); err != nil {
		log.Printf("[credential] reserved attempt writeback failed task_id=%d credential_id=%d reservation=%d: %v",
			b.t.taskID, b.credID, b.reservationID, err)
		blocked, settled, blockErr := b.blockUnsettled(detail)
		switch {
		case blocked && blockErr != nil:
			return fmt.Errorf("认证结果写入失败：%v；未结算标记也写入失败：%v；预留 %d 保持未结算，后续认证被保守阻断",
				err, blockErr, b.reservationID)
		case blocked:
			return fmt.Errorf("认证结果写入失败：%v；预留 %d 已标记未结算并阻断后续认证，等待人工复核",
				err, b.reservationID)
		case settled:
			return fmt.Errorf("认证结果写入失败：%v；预留 %d 的结算实际已生效", err, b.reservationID)
		default:
			return fmt.Errorf("认证结果写入失败：%v；无法确认预留 %d 的结算状态，需人工核对",
				err, b.reservationID)
		}
	}
	if status == db.AttemptOK {
		b.t.recordAuthProgress(b.credID, b.host, b.port, b.protocol)
	}
	return nil
}

// blockUnsettled persists the unresolved marker for this reservation so other
// ToolSets, other processes and restarts see it. The database already treats a
// reservation whose settlement was attempted as unresolved even when this
// marker cannot be written, so a database outage cannot reopen authentication.
// settled is true when the reservation already reached a terminal state, which
// needs no marker because its outcome is recorded.
func (b *credentialAttemptBudget) blockUnsettled(detail string) (blocked, settled bool, err error) {
	blocker, ok := b.t.creds.(CredentialSettlementBlocker)
	if !ok {
		log.Printf("[credential] settlement marker unsupported task_id=%d credential_id=%d reservation=%d",
			b.t.taskID, b.credID, b.reservationID)
		return false, false, nil
	}
	err = blocker.MarkCredentialAttemptUnsettled(b.t.taskID, b.credID, b.reservationID, detail)
	if errors.Is(err, db.ErrCredentialReservationSettled) {
		return false, true, nil
	}
	if err != nil {
		log.Printf("[credential] settlement marker failed task_id=%d credential_id=%d reservation=%d: %v",
			b.t.taskID, b.credID, b.reservationID, err)
		return true, false, err
	}
	return true, false, nil
}

// release refunds this reservation without writing a result. The error is
// returned so the caller reports a failed refund; the still-pending reservation
// remains in the database as the auditable recovery state and blocks the
// credential, because a refund the database did not confirm cannot prove the
// attempt is gone.
func (b *credentialAttemptBudget) release() error {
	if b == nil || b.t == nil || b.done {
		return nil
	}
	b.done = true
	reserver, ok := b.t.creds.(CredentialAttemptReserver)
	if !ok {
		log.Printf("[credential] reservation service disappeared task_id=%d credential_id=%d", b.t.taskID, b.credID)
		return errors.New("凭据服务不再支持预留结算，退回尝试失败")
	}
	if err := reserver.ReleaseCredentialAttempt(b.t.taskID, b.credID, b.reservationID); err != nil {
		log.Printf("[credential] reservation release failed task_id=%d credential_id=%d reservation=%d: %v",
			b.t.taskID, b.credID, b.reservationID, err)
		return fmt.Errorf("退回预留 %d 失败：%w", b.reservationID, err)
	}
	return nil
}

// abandon refunds the reservation when the caller returns without settling it,
// for example on a local validation or egress failure.
func (b *credentialAttemptBudget) abandon() error {
	if b == nil || b.done {
		return nil
	}
	return b.release()
}

// abandonResult folds a failed refund into the tool result. A caller that
// returns before settling must use this wrapper so the operator learns that the
// attempt is still reserved and may block after its lease.
func (b *credentialAttemptBudget) abandonResult(result actool.Result) actool.Result {
	if b == nil || b.done {
		return result
	}
	if err := b.release(); err != nil {
		if result.IsError {
			return actool.Errorf(result.Flatten() + "；" + err.Error())
		}
		return actool.Errorf(err.Error())
	}
	return result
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
