package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// CredentialMatrixCell is one discovered credential × target validation state.
type CredentialMatrixCell struct {
	CredentialID    int64      `json:"credential_id"`
	Role            string     `json:"role,omitempty"`
	Kind            string     `json:"kind,omitempty"`
	Username        string     `json:"username,omitempty"`
	Endpoint        string     `json:"endpoint,omitempty"`
	Protocol        string     `json:"protocol,omitempty"`
	Health          string     `json:"health,omitempty"`
	TargetHost      string     `json:"target_host,omitempty"`
	TargetPort      int        `json:"target_port,omitempty"`
	Target          string     `json:"target"`
	NetworkZone     string     `json:"network_zone,omitempty"`
	Identity        string     `json:"identity,omitempty"`
	Status          string     `json:"status"`
	ErrorKind       string     `json:"error_kind,omitempty"`
	AttemptCount    int        `json:"attempt_count"`
	AttemptLimit    int        `json:"attempt_limit"`
	RemainingTries  int        `json:"remaining_tries"`
	CooldownUntil   *time.Time `json:"cooldown_until,omitempty"`
	LastVerifiedAt  *time.Time `json:"last_verified_at,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	NeedsReview     bool       `json:"needs_review"`
	ReviewReason    string     `json:"review_reason,omitempty"`
	UntestedAgeSecs int64      `json:"untested_age_secs"`
}

// CredentialMatrix is the full task credential validation state.
type CredentialMatrix struct {
	Counts      map[string]int `json:"counts"`
	Total       int            `json:"total"`
	Returned    int            `json:"returned"`
	Truncated   bool           `json:"truncated"`
	AuthOK      int            `json:"auth_ok"`
	Untested    int            `json:"untested"`
	Failed      int            `json:"failed"`
	Locked      int            `json:"locked"`
	NetErr      int            `json:"net_err"`
	Unknown     int            `json:"auth_unknown"`
	NeedsReview int            `json:"needs_review"`
	// ErrorKinds counts current cells by their recorded failure class so target
	// denials, permission errors, unreachable services, parameter mistakes and
	// tool defects stay distinguishable.
	ErrorKinds map[string]int `json:"error_kinds"`
	// SourceTruncated states that the attempt source hit its row limit. The
	// matrix cells then describe only the nested window, not the whole ledger.
	SourceTruncated bool                   `json:"source_truncated"`
	SourceLimit     int                    `json:"source_limit"`
	Cells           []CredentialMatrixCell `json:"cells"`
	// queryErr records a failed ledger read. Such a matrix must not be read as
	// "no credentials/nothing tested"; QueryError exposes it to the tool layer.
	queryErr error
}

// QueryError reports the ledger read that prevented building the matrix.
func (m CredentialMatrix) QueryError() error { return m.queryErr }

const credentialMatrixAttemptSourceLimit = 200

var credentialMatrixStatuses = []string{
	db.AttemptUntested, db.AttemptNeedsReview, db.AttemptOK, db.AttemptFail, db.AttemptUnknown,
	db.AttemptNetErr, db.AttemptMethodUnsupported, db.AttemptLocked,
}

var credentialMatrixPriority = map[string]int{
	db.AttemptUntested: 0, db.AttemptNeedsReview: 1, db.AttemptUnknown: 2, db.AttemptNetErr: 3,
	db.AttemptOK: 4, db.AttemptLocked: 5, db.AttemptFail: 6, db.AttemptMethodUnsupported: 7,
}

func emptyCredentialMatrix() CredentialMatrix {
	counts := make(map[string]int, len(credentialMatrixStatuses))
	for _, status := range credentialMatrixStatuses {
		counts[status] = 0
	}
	return CredentialMatrix{
		Counts: counts, ErrorKinds: map[string]int{}, Cells: []CredentialMatrixCell{},
		SourceLimit: credentialMatrixAttemptSourceLimit,
	}
}

// credentialMatrix builds the full discovered-credential × target state. It
// never exposes secrets and never performs a verification attempt.
func (t *ToolSet) credentialMatrix(limit int) CredentialMatrix {
	matrix := emptyCredentialMatrix()
	if t == nil || t.creds == nil || t.taskID <= 0 {
		return matrix
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	creds, err := t.creds.List(t.taskID)
	if err != nil {
		matrix.queryErr = fmt.Errorf("读取凭据台账失败：%w", err)
		return matrix
	}
	var attempts []db.CredentialAttempt
	matrix.SourceLimit = credentialMatrixAttemptSourceLimit
	if lister, ok := t.creds.(credentialAttemptLister); ok {
		rows, err := lister.ListCredentialAttempts(t.taskID, credentialMatrixAttemptSourceLimit)
		if err != nil {
			matrix.queryErr = fmt.Errorf("读取凭据尝试记录失败：%w", err)
			return matrix
		}
		attempts = rows
		matrix.SourceTruncated = len(rows) >= credentialMatrixAttemptSourceLimit
	}
	byCredential := make(map[int64][]db.CredentialAttempt, len(creds))
	// Enforcement sums attempts across trust zones for the same credential,
	// target and identity. The matrix must use the same denominator or a cell can
	// claim tries that the reservation layer already consumed in another zone.
	usedByKey := make(map[string]int, len(attempts))
	for _, attempt := range attempts {
		byCredential[attempt.CredentialID] = append(byCredential[attempt.CredentialID], attempt)
		key := credentialBudgetKey(attempt.CredentialID, attempt.TargetHost, attempt.TargetPort, attempt.Protocol, attempt.Identity)
		usedByKey[key] += attempt.AttemptCount
	}
	attemptLimit := t.credentialAttemptLimit
	if attemptLimit <= 0 {
		attemptLimit = db.DefaultCredentialPolicy.MaxAttemptsPerTarget
	}
	zones := t.credentialMatrixZones()
	now := time.Now().UTC()
	type orderedCell struct {
		cell    CredentialMatrixCell
		updated time.Time
	}
	ordered := make([]orderedCell, 0, len(attempts)+len(creds))
	for _, cred := range creds {
		rows := byCredential[cred.ID]
		if len(rows) == 0 {
			ordered = append(ordered, orderedCell{
				cell:    t.synthedCredentialCell(cred, attemptLimit, usedByKey, zones, now),
				updated: cred.UpdatedAt,
			})
			continue
		}
		for _, attempt := range rows {
			used := usedByKey[credentialBudgetKey(attempt.CredentialID, attempt.TargetHost, attempt.TargetPort, attempt.Protocol, attempt.Identity)]
			ordered = append(ordered, orderedCell{
				cell:    matrixCellFromAttempt(cred, attempt, attemptLimit, used, zones, now),
				updated: attempt.UpdatedAt,
			})
		}
	}
	for i := range ordered {
		cell := ordered[i].cell
		matrix.Counts[cell.Status]++
		matrix.Total++
		switch cell.Status {
		case db.AttemptOK:
			matrix.AuthOK++
		case db.AttemptUntested:
			matrix.Untested++
		case db.AttemptFail:
			matrix.Failed++
		case db.AttemptLocked:
			matrix.Locked++
		case db.AttemptNetErr:
			matrix.NetErr++
		case db.AttemptUnknown:
			matrix.Unknown++
		}
		if cell.ErrorKind != "" {
			matrix.ErrorKinds[cell.ErrorKind]++
		}
		if cell.NeedsReview {
			matrix.NeedsReview++
		}
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		left, right := ordered[i], ordered[j]
		lp, rp := credentialMatrixPriority[left.cell.Status], credentialMatrixPriority[right.cell.Status]
		if lp != rp {
			return lp < rp
		}
		if left.cell.RemainingTries != right.cell.RemainingTries {
			return left.cell.RemainingTries < right.cell.RemainingTries
		}
		if !left.updated.Equal(right.updated) {
			return left.updated.After(right.updated)
		}
		if left.cell.CredentialID != right.cell.CredentialID {
			return left.cell.CredentialID < right.cell.CredentialID
		}
		return left.cell.Target < right.cell.Target
	})
	cells := make([]CredentialMatrixCell, 0, min(limit, len(ordered)))
	for i := 0; i < len(ordered) && i < limit; i++ {
		cells = append(cells, ordered[i].cell)
	}
	matrix.Cells = cells
	matrix.Returned = len(cells)
	matrix.Truncated = len(ordered) > len(cells)
	return matrix
}

func (t *ToolSet) synthedCredentialCell(cred db.TaskCredential, attemptLimit int, usedByKey map[string]int, zones map[string]string, now time.Time) CredentialMatrixCell {
	status := effectiveCredentialStatus(cred, db.AttemptUntested, now)
	identity := strings.ToLower(strings.TrimSpace(cred.Username))
	remaining := attemptLimit
	if status == db.AttemptLocked {
		remaining = 0
	}
	cell := CredentialMatrixCell{
		CredentialID: cred.ID, Role: cred.Role, Kind: cred.Kind, Username: cred.Username,
		Endpoint: cred.Endpoint, Protocol: cred.Protocol, Health: cred.Health,
		Identity: identity, Status: status, AttemptLimit: attemptLimit, RemainingTries: remaining,
		CooldownUntil: cred.CooldownUntil, LastVerifiedAt: cred.LastVerifiedAt,
		UntestedAgeSecs: untestedAgeSeconds(cred.CreatedAt, now),
	}
	target, err := t.matrixCredentialTarget(cred)
	if err != nil {
		cell.NeedsReview = true
		cell.ReviewReason = "缺少可验证目标"
		return cell
	}
	cell.TargetHost, cell.TargetPort, cell.Protocol = target.host, target.port, target.protocol
	cell.Target = matrixTargetString(target.host, target.port)
	cell.NetworkZone = zones[strings.ToLower(strings.TrimSpace(target.host))]
	// The reservation layer sums attempts across trust zones for this credential,
	// target, protocol and identity. Use that same denominator so a synthetic
	// cell cannot advertise tries already consumed in another zone.
	used := usedByKey[credentialBudgetKey(cred.ID, target.host, target.port, target.protocol, identity)]
	cell.RemainingTries = max(0, attemptLimit-used)
	if status == db.AttemptLocked {
		cell.RemainingTries = 0
	}
	cell.NeedsReview, cell.ReviewReason = credentialNeedsReview(cred, status, now)
	return cell
}

func credentialBudgetKey(credentialID int64, host string, port int, protocol, identity string) string {
	return fmt.Sprintf("%d|%s|%d|%s|%s", credentialID, strings.TrimSpace(strings.ToLower(host)), port,
		strings.TrimSpace(strings.ToLower(protocol)), strings.TrimSpace(identity))
}

func matrixCellFromAttempt(cred db.TaskCredential, attempt db.CredentialAttempt, attemptLimit, used int, zones map[string]string, now time.Time) CredentialMatrixCell {
	status := effectiveCredentialStatus(cred, attempt.Status, now)
	attemptZone := strings.TrimSpace(attempt.NetworkZone)
	if attemptZone == "" {
		attemptZone = zones[strings.ToLower(strings.TrimSpace(attempt.TargetHost))]
	}
	identity := strings.TrimSpace(attempt.Identity)
	if identity == "" {
		identity = strings.TrimSpace(cred.Username)
	}
	cell := CredentialMatrixCell{
		CredentialID: cred.ID, Role: cred.Role, Kind: cred.Kind, Username: cred.Username,
		Endpoint: cred.Endpoint, Protocol: attempt.Protocol, Health: cred.Health,
		TargetHost: attempt.TargetHost, TargetPort: attempt.TargetPort,
		Target:      matrixTargetString(attempt.TargetHost, attempt.TargetPort),
		NetworkZone: attemptZone, Identity: identity, ErrorKind: attempt.ErrorKind,
		Status: status, AttemptCount: attempt.AttemptCount, AttemptLimit: attemptLimit,
		RemainingTries: max(0, attemptLimit-used),
		CooldownUntil:  cred.CooldownUntil, LastVerifiedAt: cred.LastVerifiedAt,
		LastError: attempt.LastError,
	}
	if status == db.AttemptLocked {
		cell.RemainingTries = 0
	}
	if status == db.AttemptUntested || status == db.AttemptNeedsReview {
		cell.UntestedAgeSecs = untestedAgeSeconds(cred.CreatedAt, now)
	}
	cell.NeedsReview, cell.ReviewReason = credentialNeedsReview(cred, status, now)
	if attempt.SettlementFailed {
		cell.NeedsReview = true
		cell.ReviewReason = "认证已发出但结果未写入，后续认证被阻断；在凭据预留复核中填写操作者与原因后方可恢复"
	}
	return cell
}

func effectiveCredentialStatus(cred db.TaskCredential, attemptStatus string, now time.Time) string {
	if strings.EqualFold(strings.TrimSpace(cred.Health), "locked") ||
		(cred.CooldownUntil != nil && now.Before(*cred.CooldownUntil)) {
		return db.AttemptLocked
	}
	status := strings.ToLower(strings.TrimSpace(attemptStatus))
	if status == "" || status == db.AttemptUntested {
		if !cred.CreatedAt.IsZero() && now.Sub(cred.CreatedAt) >= time.Hour {
			return db.AttemptNeedsReview
		}
		return db.AttemptUntested
	}
	if _, ok := credentialMatrixPriority[status]; !ok {
		return db.AttemptUntested
	}
	return status
}

func credentialNeedsReview(cred db.TaskCredential, status string, now time.Time) (bool, string) {
	health := strings.ToLower(strings.TrimSpace(cred.Health))
	switch {
	case status == db.AttemptLocked:
		return true, "凭据已锁定或处于冷却期，禁止重试"
	case status == db.AttemptUnknown:
		return true, "最近一次认证结果未知，需人工复核；未计入认证失败"
	case health == "locked":
		return true, "凭据状态为 locked，禁止重试"
	case health == "failed":
		return true, "凭据健康状态为 failed，需要复核"
	case cred.CooldownUntil != nil && !now.Before(*cred.CooldownUntil) && health != "ok":
		return true, "冷却已过期但凭据仍未恢复，需要复核"
	case (status == db.AttemptUntested || status == db.AttemptNeedsReview) && !cred.CreatedAt.IsZero() && now.Sub(cred.CreatedAt) >= time.Hour:
		return true, "凭据登记已满 1 小时，仍无认证结果，需要人工复核"
	}
	return false, ""
}

func matrixTargetString(host string, port int) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if port > 0 {
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	return host
}

func untestedAgeSeconds(created, now time.Time) int64 {
	if created.IsZero() {
		return 0
	}
	age := int64(now.Sub(created).Seconds())
	if age < 0 {
		return 0
	}
	return age
}

// matrixCredentialTarget resolves a synthetic cell's target from the recorded
// endpoint first, then from the same-family asset inference used by
// credential_verify.
func (t *ToolSet) matrixCredentialTarget(cred db.TaskCredential) (inferredCredentialTarget, error) {
	endpoint := strings.TrimSpace(cred.Endpoint)
	protocol := normalizeVerifyProtocol(cred.Protocol)
	if endpoint == "" {
		target, err := t.inferCredentialTarget(&cred)
		if err != nil {
			return inferredCredentialTarget{}, fmt.Errorf("缺少可验证目标")
		}
		return target, nil
	}
	target := inferredCredentialTarget{protocol: protocol}
	if strings.Contains(endpoint, "://") {
		u, err := url.Parse(endpoint)
		if err != nil || u.Hostname() == "" {
			return inferredCredentialTarget{}, fmt.Errorf("endpoint 无法解析")
		}
		target.host = u.Hostname()
		if protocol == "" {
			protocol = normalizeVerifyProtocol(u.Scheme)
		}
		if rawPort := u.Port(); rawPort != "" {
			port, err := strconv.Atoi(rawPort)
			if err != nil || port < 1 || port > 65535 {
				return inferredCredentialTarget{}, fmt.Errorf("endpoint 端口无效")
			}
			target.port = port
		}
	} else if strings.Contains(endpoint, ":") {
		host, rawPort, err := net.SplitHostPort(endpoint)
		if err != nil {
			return inferredCredentialTarget{}, fmt.Errorf("endpoint 端口无效")
		}
		port, err := strconv.Atoi(rawPort)
		if err != nil || port < 1 || port > 65535 {
			return inferredCredentialTarget{}, fmt.Errorf("endpoint 端口无效")
		}
		target.host, target.port = host, port
	} else {
		target.host = endpoint
	}
	if protocol == "" {
		protocol = inferProtocolFromTarget(endpoint)
	}
	target.protocol = protocol
	if target.port == 0 {
		target.port = defaultPortForProtocol(protocol)
	}
	if target.host == "" || target.port <= 0 || target.protocol == "" {
		return inferredCredentialTarget{}, fmt.Errorf("缺少可验证目标")
	}
	return target, nil
}

// credentialMatrixZones builds one host→network_zone map for the task so the
// matrix does not query the asset store per cell.
func (t *ToolSet) credentialMatrixZones() map[string]string {
	if t == nil || t.as == nil || t.taskID <= 0 {
		return nil
	}
	assets, err := t.as.QueryByTask(t.taskID, "", 500, 0)
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(assets))
	for _, asset := range assets {
		if asset == nil {
			continue
		}
		zone := strings.TrimSpace(asset.NetworkZone)
		if zone == "" {
			continue
		}
		for _, host := range []string{asset.IP, asset.Domain} {
			key := strings.ToLower(strings.TrimSpace(host))
			if key != "" && out[key] == "" {
				out[key] = zone
			}
		}
	}
	return out
}

// compactCredentialMatrix is the small planner/overview projection.
func (t *ToolSet) compactCredentialMatrix(m CredentialMatrix, limit int) map[string]any {
	if err := m.QueryError(); err != nil {
		return ledgerQueryFailure("credential_matrix", err)
	}
	counts := m.Counts
	if counts == nil {
		counts = map[string]int{}
	}
	pendingLimit := 6
	if limit > 0 && limit < pendingLimit {
		pendingLimit = limit
	}
	pending := make([]map[string]any, 0, pendingLimit)
	for _, cell := range m.Cells {
		if len(pending) >= pendingLimit {
			break
		}
		if !(cell.NeedsReview || cell.Status == db.AttemptUntested ||
			cell.Status == db.AttemptNetErr || cell.Status == db.AttemptLocked ||
			cell.Status == db.AttemptMethodUnsupported) {
			continue
		}
		pending = append(pending, map[string]any{
			"credential_id": cell.CredentialID, "target": cell.Target, "protocol": cell.Protocol,
			"status": cell.Status, "attempts": cell.AttemptCount, "remaining": cell.RemainingTries,
			"needs_review": cell.NeedsReview, "review_reason": cell.ReviewReason,
		})
	}
	errorKinds := m.ErrorKinds
	if errorKinds == nil {
		errorKinds = map[string]int{}
	}
	out := map[string]any{
		"counts": counts, "total": m.Total, "auth_ok": m.AuthOK, "untested": m.Untested,
		"failed": m.Failed, "locked": m.Locked, "net_err": m.NetErr,
		"auth_unknown": m.Unknown, "error_kinds": errorKinds,
		"needs_review": m.NeedsReview, "pending": pending,
		"source_truncated": m.SourceTruncated, "source_limit": m.SourceLimit,
	}
	for overviewJSONSize(out) > 4096 && len(pending) > 0 {
		pending = pending[:len(pending)-1]
		out["pending"] = pending
	}
	return out
}

func (t *ToolSet) credentialMatrixTool() actool.CoreTool {
	return readTool("credential_matrix",
		"查看“发现凭据 × 目标”的完整验证矩阵：登录身份、信任区、状态、错误类别、尝试次数/上限、剩余次数、冷却、最近成功时间和需复核原因。尝试预算按凭据、身份、目标与协议合并计算；network_zone 只记录来源，不拆分预算。登记满一小时仍无认证结果的单元显示为 needs_review。矩阵不返回明文秘密；untested 不等于可用，auth_fail 是明确拒绝，auth_unknown 表示结果未知（目标拒绝、歧义响应等），net_err 只是传输失败；后两类不计入认证失败，但都需要人工复核；locked/冷却期间禁止重试。",
		obj(map[string]any{"limit": intp("返回 cell 上限，默认 30，最大 100")}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.creds == nil || t.taskID <= 0 {
				return actool.Errorf("credential_matrix 需要任务上下文和凭据服务；当前运行未配置"), nil
			}
			var a struct {
				Limit int `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("credential_matrix 参数不是合法 JSON：" + err.Error()), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 30
			}
			if limit > 100 {
				limit = 100
			}
			matrix := t.credentialMatrix(limit)
			if err := matrix.QueryError(); err != nil {
				return jsonResult(ledgerQueryFailure("credential_matrix", err))
			}
			return jsonResult(map[string]any{
				"summary":          t.compactCredentialMatrix(matrix, limit),
				"source_truncated": matrix.SourceTruncated,
				"source_limit":     matrix.SourceLimit,
				"cells":            matrix.Cells,
			})
		})
}
