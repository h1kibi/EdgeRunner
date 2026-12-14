package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	pgdb "github.com/Autumn-27/artex/db"
)

func (m *Manager) footholdStore() agent.FootholdStore {
	if m == nil || m.pg == nil {
		return nil
	}
	return m.pg
}

type serverCredentialService struct {
	m *Manager
}

// The agent-side matrix writer is an optional capability; a compile-time
// assertion keeps the server service from silently losing it again.
var _ agent.CredentialAttemptRecorder = (*serverCredentialService)(nil)
var _ agent.CredentialZoneAttemptRecorder = (*serverCredentialService)(nil)
var _ agent.CredentialUntestedRecorder = (*serverCredentialService)(nil)
var _ agent.CredentialZoneUntestedRecorder = (*serverCredentialService)(nil)
var _ agent.CredentialAttemptReserver = (*serverCredentialService)(nil)
var _ agent.CredentialSettlementBlocker = (*serverCredentialService)(nil)

func (m *Manager) credService() agent.CredentialService {
	if m == nil || m.pg == nil || m.vault == nil {
		return nil
	}
	return &serverCredentialService{m: m}
}

func (s *serverCredentialService) List(taskID int64) ([]pgdb.TaskCredential, error) {
	return s.m.pg.ListTaskCredentials(taskID)
}

func (s *serverCredentialService) Get(taskID, credID int64) (*pgdb.TaskCredential, error) {
	c, err := s.m.pg.GetTaskCredential(taskID, credID)
	if err != nil || c == nil {
		return nil, err
	}
	meta := *c
	meta.SecretCipher = nil
	return &meta, nil
}

func (s *serverCredentialService) Decrypt(taskID, credID int64) (string, *pgdb.TaskCredential, error) {
	c, err := s.m.pg.GetTaskCredential(taskID, credID)
	if err != nil {
		return "", nil, err
	}
	if c == nil {
		return "", nil, fmt.Errorf("凭据 #%d 不存在", credID)
	}
	plain, err := s.m.vault.Decrypt(taskID, c.SecretCipher)
	if err != nil {
		return "", nil, err
	}
	meta := *c
	meta.SecretCipher = nil
	s.m.rememberTaskSecret(taskID, credID, string(plain))
	return string(plain), &meta, nil
}

func (s *serverCredentialService) StoreCandidate(taskID int64, in pgdb.TaskCredential, plaintext string) (pgdb.TaskCredential, error) {
	secret := strings.TrimSpace(plaintext)
	if secret == "" {
		return pgdb.TaskCredential{}, errors.New("凭据内容不能为空")
	}
	cipherBytes, hint, hash, err := s.m.vault.Encrypt(taskID, []byte(secret))
	if err != nil {
		return pgdb.TaskCredential{}, err
	}
	in.TaskID = taskID
	in.SecretCipher = cipherBytes
	in.SecretHint = hint
	in.SecretHash = hash
	if strings.TrimSpace(in.Health) == "" {
		in.Health = "unknown"
	}
	saved, err := s.m.pg.UpsertTaskCredential(in)
	if err != nil {
		return pgdb.TaskCredential{}, err
	}
	saved.SecretCipher = nil
	s.m.rememberTaskSecret(taskID, saved.ID, secret)
	return saved, nil
}

var refKeyValueRe = regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token)\s*[=:]\s*("[^"\r\n]+"|'[^'\r\n]+'|[^\s"',;\r\n]+)`)

func extractSecretFromSourceText(text string) string {
	m := refKeyValueRe.FindStringSubmatch(text)
	if len(m) == 2 {
		val := strings.TrimSpace(m[1])
		val = strings.Trim(val, `"'`)
		if val != "" && pgdb.VerifyCredentialInSourceText(text, val) {
			return val
		}
	}
	return ""
}

func (s *serverCredentialService) AddReferenced(_ context.Context, taskID int64, in pgdb.TaskCredential, sourceActivityID int64) (pgdb.TaskCredential, error) {
	if taskID <= 0 || sourceActivityID <= 0 {
		return pgdb.TaskCredential{}, errors.New("缺少任务或来源步骤编号")
	}
	var store *pgdb.ExplorationStore
	if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && t != nil {
		store = t.Store
	} else if pt, err := s.m.pg.GetTask(taskID); err == nil && pt != nil {
		store = s.m.pg.Exploration(pt.ExplorationID)
	}
	if store == nil {
		return pgdb.TaskCredential{}, errors.New("任务存储不存在")
	}
	acts, err := store.ActivitiesByIDs([]int64{sourceActivityID})
	if err != nil {
		return pgdb.TaskCredential{}, err
	}
	if len(acts) == 0 {
		return pgdb.TaskCredential{}, fmt.Errorf("来源步骤 #%d 不存在或不属于当前任务", sourceActivityID)
	}
	sourceText := acts[0].Summary + "\n" + acts[0].Detail
	if u := strings.TrimSpace(in.Username); u != "" && !pgdb.VerifyCredentialInSourceText(sourceText, u) {
		return pgdb.TaskCredential{}, errors.New("用户名未逐字出现在来源步骤中")
	}
	secret := extractSecretFromSourceText(sourceText)
	if secret == "" {
		return pgdb.TaskCredential{}, errors.New("未能从来源步骤定位逐字凭据，请使用 record_fact 的 credential_candidates 提交")
	}
	aid := sourceActivityID
	in.SourceActivityID = &aid
	if acts[0].NodeID != nil && *acts[0].NodeID > 0 {
		if byNode, err := store.AssetIDsForNodes([]int64{*acts[0].NodeID}); err == nil {
			if ids := byNode[*acts[0].NodeID]; len(ids) > 0 {
				in.SourceAssetID = &ids[0]
			}
		}
	}
	return s.StoreCandidate(taskID, in, secret)
}

func (s *serverCredentialService) CheckBreaker(taskID, credID int64, now time.Time) (bool, string, error) {
	return s.m.pg.CheckCredentialBreaker(taskID, credID, now)
}

func (s *serverCredentialService) RecordResult(taskID, credID int64, status string, now time.Time) error {
	return s.m.pg.RecordCredentialResultWithPolicy(taskID, credID, status, now, s.m.credentialPolicy)
}

// RecordCredentialOutcome writes the credential × target cell immediately. The
// agent package treats this as an optional capability; without it the matrix
// never leaves "untested", which was the original silent failure.
func (s *serverCredentialService) RecordCredentialOutcome(taskID, credID int64, host string, port int, protocol, status, detail string, now time.Time) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("凭据服务未初始化")
	}
	return s.m.pg.RecordCredentialOutcomeWithPolicy(taskID, credID, host, port, protocol, status, detail, now, s.m.credentialPolicy)
}

// RecordCredentialOutcomeInZone writes the cell into the caller's trust zone.
func (s *serverCredentialService) RecordCredentialOutcomeInZone(taskID, credID int64, host string, port int, protocol, zone, status, detail string, now time.Time) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("凭据服务未初始化")
	}
	return s.m.pg.RecordCredentialOutcomeWithPolicyInZone(taskID, credID, host, port, protocol, zone, status, detail, now, s.m.credentialPolicy)
}

// RecordCredentialOutcomeDetail writes the identity × trust-zone cell and
// applies the matrix policy. Unknown and transport results never open the
// breaker.
func (s *serverCredentialService) RecordCredentialOutcomeDetail(taskID, credID int64, host string, port int, protocol string, key pgdb.CredentialCellKey, status, errorKind, detail string, now time.Time) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("凭据服务未初始化")
	}
	return s.m.pg.RecordCredentialOutcomeDetail(taskID, credID, host, port, protocol, key, status, errorKind, detail, now, s.m.credentialPolicy)
}

func (s *serverCredentialService) CredentialAttemptCount(taskID, credID int64, host string, port int, protocol string) (int, error) {
	return s.m.pg.CredentialAttemptCount(taskID, credID, host, port, protocol)
}

// CredentialAttemptCountCell reports the budget of one identity × trust-zone
// cell.
func (s *serverCredentialService) CredentialAttemptCountCell(taskID, credID int64, host string, port int, protocol string, key pgdb.CredentialCellKey) (int, error) {
	return s.m.pg.CredentialAttemptCountCell(taskID, credID, host, port, protocol, key)
}

// ReserveCredentialAttempt atomically claims one attempt from the identity ×
// trust-zone cell before the credential is sent.
func (s *serverCredentialService) ReserveCredentialAttempt(taskID, credID int64, host string, port int, protocol string, key pgdb.CredentialCellKey, limit int) (pgdb.CredentialAttemptReservation, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return pgdb.CredentialAttemptReservation{}, errors.New("凭据服务未初始化")
	}
	return s.m.pg.ReserveCredentialAttempt(taskID, credID, host, port, protocol, key, limit)
}

// ReleaseCredentialAttempt refunds a reservation that produced no outcome.
func (s *serverCredentialService) ReleaseCredentialAttempt(taskID, credID, reservationID int64) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("凭据服务未初始化")
	}
	return s.m.pg.ReleaseCredentialAttempt(taskID, credID, reservationID)
}

// RecordReservedCredentialOutcomeDetail settles one reservation. consume=false
// refunds attempts that never reached authentication.
func (s *serverCredentialService) RecordReservedCredentialOutcomeDetail(taskID, credID, reservationID int64, status, errorKind, detail string, now time.Time, consume bool) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("凭据服务未初始化")
	}
	return s.m.pg.RecordReservedCredentialOutcomeDetail(taskID, credID, reservationID, status, errorKind, detail, now, consume, s.m.credentialPolicy)
}

// MarkCredentialAttemptUnsettled persists one issued authentication whose
// result could not be written. Other in-flight reservations keep their state.
func (s *serverCredentialService) MarkCredentialAttemptUnsettled(taskID, credID, reservationID int64, detail string) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("凭据服务未初始化")
	}
	return s.m.pg.MarkCredentialAttemptUnsettled(taskID, credID, reservationID, detail)
}

// ListCredentialAttempts exposes the persisted matrix to the agent-side reader.
func (s *serverCredentialService) ListCredentialAttempts(taskID int64, limit int) ([]pgdb.CredentialAttempt, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, errors.New("凭据服务未初始化")
	}
	return s.m.pg.ListCredentialAttempts(taskID, limit)
}

// SeedCredentialUntested persists a pending cell before an inferred-target
// verification, so the planner can see the target even if the attempt fails.
func (s *serverCredentialService) SeedCredentialUntested(taskID, credID int64, host string, port int, protocol string) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("凭据服务未初始化")
	}
	return s.m.pg.SeedCredentialUntested(taskID, credID, host, port, protocol)
}

// SeedCredentialUntestedInZone persists a pending cell in an explicit zone.
func (s *serverCredentialService) SeedCredentialUntestedInZone(taskID, credID int64, host string, port int, protocol, zone string) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("凭据服务未初始化")
	}
	return s.m.pg.SeedCredentialUntestedInZone(taskID, credID, host, port, protocol, zone)
}

// SeedCredentialUntestedDetail persists a pending identity × zone cell.
func (s *serverCredentialService) SeedCredentialUntestedDetail(taskID, credID int64, host string, port int, protocol string, key pgdb.CredentialCellKey) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("凭据服务未初始化")
	}
	return s.m.pg.SeedCredentialUntestedDetail(taskID, credID, host, port, protocol, key)
}

func credentialPolicyFromConfig(p config.CredentialPolicy) pgdb.CredentialPolicy {
	return pgdb.CredentialPolicy{
		LockoutThreshold:     p.LockoutThreshold,
		Cooldown:             p.Cooldown,
		MaxAttemptsPerTarget: p.MaxAttemptsPerTarget,
	}
}

func (m *Manager) UpdateTaskPivotSettings(taskID string, autoPivotScope, pivotCloudMetadata *bool) (*Task, error) {
	m.taskStateMu.Lock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		m.taskStateMu.Unlock()
		return nil, nil
	}
	updated, err := m.pg.UpdateTaskPivotSettings(id, autoPivotScope, pivotCloudMetadata)
	if err != nil || updated == nil {
		m.taskStateMu.Unlock()
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task == nil {
		m.taskStateMu.Unlock()
		return nil, nil
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.AutoPivotScope = updated.AutoPivotScope
		state.PivotCloudMetadata = updated.PivotCloudMetadata
	})
	m.taskStateMu.Unlock()
	m.refreshTaskPivotPolicy(id)
	return task, nil
}

func (s *Server) patchTask(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	task, ok := s.m.Task(taskID)
	if !ok || task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var request struct {
		Name               *string `json:"name"`
		Pinned             *bool   `json:"pinned"`
		AutoPivotScope     *bool   `json:"auto_pivot_scope"`
		PivotCloudMetadata *bool   `json:"pivot_cloud_metadata"`
	}
	if err := decode(r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if request.Name == nil && request.Pinned == nil && request.AutoPivotScope == nil && request.PivotCloudMetadata == nil {
		writeErr(w, http.StatusBadRequest, "至少需要提供一个待更新字段")
		return
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "任务名称不能为空")
			return
		}
		if utf8.RuneCountInString(name) > maxTaskNameRunes {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("任务名称最多 %d 个字符", maxTaskNameRunes))
			return
		}
		request.Name = &name
	}
	var err error
	if request.Name != nil || request.Pinned != nil {
		task, err = s.m.UpdateTaskMetadata(taskID, pgdb.TaskPatch{Name: request.Name, Pinned: request.Pinned})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if task == nil {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
	}
	if request.AutoPivotScope != nil || request.PivotCloudMetadata != nil {
		task, err = s.m.UpdateTaskPivotSettings(taskID, request.AutoPivotScope, request.PivotCloudMetadata)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if task == nil {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
	}
	writeJSON(w, http.StatusOK, taskDTO(task, s.resolvedTaskStatus(task)))
}

func (s *Server) stopTaskByUser(t *Task) (taskControlResult, error) {
	return s.stopTaskByUserWithOptions(t, taskStopOptions{})
}

// stopTaskByUserWithOptions is the shared stop path for a user stop and an
// emergency stop. An emergency stop additionally latches the task so the guard
// refuses every later tool call, records an auditable policy change, and keeps a
// cleanup checklist. A terminal task may still be emergency-stopped: its main
// Agent conversation can otherwise keep issuing tools after the task ended.
func (s *Server) stopTaskByUserWithOptions(t *Task, opts taskStopOptions) (taskControlResult, error) {
	if t == nil {
		return taskControlResult{}, errors.New("task not found")
	}
	out := taskControlResult{ID: t.ID}
	if opts.Emergency && strings.TrimSpace(opts.Reason) == "" {
		return out, errors.New("紧急停止必须填写原因")
	}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return out, errors.New("任务正在删除，无法停止")
	}
	if !s.engine.beginTaskOperation(t.ID) {
		return out, errors.New("任务正在删除，无法停止")
	}
	defer s.engine.decInflight(t.ID)
	lifecycle := t.lifecycleSnapshot()
	terminal := isTerminalStatus(lifecycle.Status)
	if terminal && !opts.AllowTerminal {
		return out, errors.New("终态任务无需重复停止")
	}
	cause := agent.AbortPausedByUser
	finishReason := "user_stopped"
	chatCause := agent.AbortChatStoppedByUser
	if opts.Emergency {
		cause = agent.AbortEmergencyStopped
		finishReason = "emergency_stopped"
		chatCause = agent.AbortChatEmergencyStop
		// Install the latch and cancel immediately. Cleanup inventory reads can
		// block or fail, and they must never delay the stop taking effect: a model
		// turn may be generating its next tool call right now, and the guard reads
		// this snapshot on every PreToolUse.
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.EmergencyStopped = true
			state.EmergencyReason = strings.TrimSpace(opts.Reason)
			state.EmergencyOperator = strings.TrimSpace(opts.Operator)
			state.EmergencyAt = time.Now().Unix()
		})
		// PauseExecution blocks new planning rounds and cancels the running turn
		// without reclaiming runtime resources, so the snapshot below can still
		// name the pivots before they are closed.
		s.engine.PauseExecution(t.ID, cause)
		s.cancelTaskChat(t.ID, chatCause)
		if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil && id > 0 {
			mcpPoolInstance().CloseTaskSession(id)
			s.cancelTaskConversations(id, chatCause)
		}
	}
	var stopErr error
	var inventoryErr error
	var beforeItems []taskCleanupItem
	if opts.Emergency {
		// Snapshot and close the local resources first. The database inventory
		// below can block on a lock or a slow backend; pivots, callback listeners,
		// and background processes must already be gone when it does.
		localItems := s.localCleanupSnapshot(t)
		t.SuspendRuntime(s.m.listeners)
		if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil && id > 0 {
			// Persist the latch before reading the inventory. Without this row the
			// caller gets an explicit error: the stop holds in this process but a
			// restart cannot be claimed to stay stopped.
			if persistErr := s.m.pg.PersistEmergencyStop(id, opts.Operator, opts.Reason); persistErr != nil {
				out.RestartProtected = false
				stopErr = errors.Join(stopErr, fmt.Errorf(
					"执行锁已在当前进程生效，但持久状态写入失败，重启后无法保证仍处于停止状态：%w", persistErr))
				log.Printf("[task] #%s 紧急停止持久状态写入失败: %v", t.ID, persistErr)
			} else {
				out.RestartProtected = true
			}
		}
		dbItems, inventoryReadErr := s.taskCleanupInventory(t)
		// Keep a closed pivot in the checklist: the local session is gone, but the
		// target-side entry still needs an operator's confirmation.
		beforeItems = mergeCleanupInventory(localItems, dbItems)
		inventoryErr = inventoryReadErr
	}
	s.m.pauseMu.Lock()
	s.engine.Pause(t.ID, cause)
	if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil && id > 0 {
		_ = s.m.pg.SetPaused(id, false)
		_ = s.m.pg.Dequeue(id, true)
	}
	var statusErr error
	if !terminal {
		statusErr = s.m.SetTaskStatusWithReason(t.ID, "done", finishReason)
		// Clear the in-memory queue/pause mirror even when the database write
		// failed: the operator already stopped this task, and leaving it queued
		// would let the scheduler admit it again in this process.
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = false
			state.Queued = false
			state.QueuedAt = 0
			state.QueueMode = ""
		})
	}
	s.m.pauseMu.Unlock()
	// Cancellation, channel cleanup and the policy audit are independent of the
	// status write. Returning early here used to leave the main Agent turn alive
	// and an emergency stop unaudited exactly when the database was unwell.
	if !opts.Emergency {
		s.cancelTaskChat(t.ID, chatCause)
	}
	if terminal {
		out.Status = lifecycle.Status
		out.FinishReason = lifecycle.FinishReason
	} else {
		out.Status = "done"
		out.FinishReason = finishReason
	}
	if statusErr != nil {
		stopErr = errors.Join(stopErr, fmt.Errorf("停止已在当前进程生效，但任务状态写入数据库失败：%w", statusErr))
	}
	if opts.Emergency {
		out.EmergencyStopped = true
		if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil && id > 0 {
			// Every live channel is moved into the cleanup queue. A local pivot or
			// listener was closed by SuspendRuntime above; a target-side bridge,
			// account, or process still needs a person to confirm removal.
			if _, markErr := s.m.pg.MarkOpenTaskChannelsCleanupRequired(id,
				"紧急停止后待清理："+strings.TrimSpace(opts.Reason)); markErr != nil {
				log.Printf("[task] #%s 渠道清理状态写入失败: %v", t.ID, markErr)
				stopErr = errors.Join(stopErr, fmt.Errorf("渠道清理状态写入失败：%w", markErr))
			}
			afterItems, afterErr := s.taskCleanupInventory(t)
			if afterErr != nil {
				inventoryErr = errors.Join(inventoryErr, afterErr)
			}
			out.Cleanup = mergeCleanupInventory(beforeItems, afterItems)
			auditAfter := cleanupItemsToStrings(out.Cleanup)
			if inventoryErr != nil {
				// A partial list is not a successful audit. Report it to the caller
				// and mark the stored record so nobody reads it as complete.
				out.CleanupIncomplete = true
				out.CleanupError = inventoryErr.Error()
				auditAfter = append(auditAfter, "清理清单读取不完整："+inventoryErr.Error())
				stopErr = errors.Join(stopErr, fmt.Errorf("停止已生效，但清理清单读取不完整：%w", inventoryErr))
			}
			if _, changeErr := s.m.pg.RecordTaskPolicyChange(id, "emergency_stop",
				opts.Operator, opts.Reason, cleanupItemsToStrings(beforeItems), auditAfter); changeErr != nil {
				stopErr = errors.Join(stopErr, fmt.Errorf("紧急停止已生效，但审计记录写入失败：%w", changeErr))
			}
		}
	}
	log.Printf("[task] #%s 已由人工停止 (%s)", t.ID, finishReason)
	go s.reconcileConcurrency()
	if stopErr != nil {
		return out, stopErr
	}
	return out, nil
}

type taskPivotDTO struct {
	ID                int64  `json:"id"`
	Index             int    `json:"index"`
	Name              string `json:"name"`
	Mode              string `json:"mode"`
	ViaPivot          string `json:"via_pivot"`
	Healthy           bool   `json:"healthy"`
	RTTMs             int64  `json:"rtt_ms"`
	StartedAt         string `json:"started_at"`
	ActiveConnections int    `json:"active_connections"`
	TotalConnections  uint64 `json:"total_connections"`
	BytesUp           uint64 `json:"bytes_up"`
	BytesDown         uint64 `json:"bytes_down"`
	Degraded          bool   `json:"degraded"`
}

func (s *Server) getTaskPivots(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	pivotsOut := []taskPivotDTO{}
	if pm := t.PeekPivotManager(); pm != nil {
		sessions := pm.List()
		pivotsOut = make([]taskPivotDTO, 0, len(sessions))
		for _, sess := range sessions {
			st := sess.Stats()
			pivotsOut = append(pivotsOut, taskPivotDTO{
				ID:                sess.ID,
				Index:             sess.Index,
				Name:              sess.Name,
				Mode:              sess.Mode,
				ViaPivot:          sess.ViaPivot,
				Healthy:           sess.Healthy,
				RTTMs:             sess.RTT.Milliseconds(),
				StartedAt:         rfc3339(sess.StartedAt),
				ActiveConnections: st.ActiveConnections,
				TotalConnections:  st.TotalConnections,
				BytesUp:           st.BytesUp,
				BytesDown:         st.BytesDown,
				Degraded:          st.Degraded,
			})
		}
	}
	footholds, err := s.m.pg.ListTaskFootholds(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if footholds == nil {
		footholds = []pgdb.TaskFoothold{}
	}
	for i := range footholds {
		if footholds[i].InternalNICs == nil {
			footholds[i].InternalNICs = []pgdb.InternalNIC{}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pivots":    pivotsOut,
		"footholds": footholds,
	})
}

func (s *Server) getTaskCredentials(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	creds, err := s.m.pg.ListTaskCredentials(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if creds == nil {
		creds = []pgdb.TaskCredential{}
	}
	reservations, err := s.m.pg.ListOpenCredentialAttemptReservations(taskID, 200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if reservations == nil {
		reservations = []pgdb.CredentialAttemptReservationRecord{}
	}
	matches := []map[string]any{}
	if as := s.m.Assets(); as != nil {
		ts := agent.NewToolSet(t.Store, "")
		ts.SetTaskID(taskID)
		ts.SetAssetStore(as, as.Companies())
		ts.SetCredentialService(s.m.credService())
		matches = ts.CredentialMatches()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"credentials":  creds,
		"matches":      matches,
		"reservations": reservations,
	})
}

// resolveCredentialAttemptReservation records a human review of an unresolved
// authentication reservation. It never invents an outcome and never removes the
// spent attempt: the operator confirms that the unknown authentication was
// reviewed so later attempts may proceed.
func (s *Server) resolveCredentialAttemptReservation(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	cid, err := strconv.ParseInt(r.PathValue("cid"), 10, 64)
	if err != nil || cid <= 0 {
		writeErr(w, http.StatusBadRequest, "bad credential id")
		return
	}
	rid, err := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	if err != nil || rid <= 0 {
		writeErr(w, http.StatusBadRequest, "bad reservation id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		Operator string `json:"operator"`
		Reason   string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	err = s.m.pg.ResolveCredentialAttemptReservation(taskID, cid, rid, auditOperator(r, req.Operator), req.Reason, time.Now())
	switch {
	case errors.Is(err, pgdb.ErrCredentialReservationNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, pgdb.ErrCredentialReservationSettled):
		writeErr(w, http.StatusConflict, err.Error())
	case err != nil:
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		writeJSON(w, http.StatusOK, map[string]any{"resolved": rid})
	}
}

func (s *Server) createTaskCredential(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		Role          string `json:"role"`
		HeaderName    string `json:"header_name"`
		Kind          string `json:"kind"`
		Username      string `json:"username"`
		Secret        string `json:"secret"`
		Endpoint      string `json:"endpoint"`
		Protocol      string `json:"protocol"`
		SourceAssetID *int64 `json:"source_asset_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	role := strings.TrimSpace(req.Role)
	kind := strings.TrimSpace(req.Kind)
	secret := strings.TrimSpace(req.Secret)
	if role == "" || kind == "" || secret == "" {
		writeErr(w, http.StatusBadRequest, "role, kind, secret 均为必填项")
		return
	}
	svc := s.m.credService()
	if svc == nil {
		writeErr(w, http.StatusServiceUnavailable, "凭据服务不可用")
		return
	}
	saved, err := svc.StoreCandidate(taskID, pgdb.TaskCredential{
		Role:          role,
		HeaderName:    strings.TrimSpace(req.HeaderName),
		Kind:          kind,
		Username:      strings.TrimSpace(req.Username),
		Endpoint:      strings.TrimSpace(req.Endpoint),
		Protocol:      strings.TrimSpace(req.Protocol),
		SourceAssetID: req.SourceAssetID,
		Health:        "unknown",
	}, secret)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"credential": saved})
}

func (s *Server) deleteTaskCredential(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	cid, err := strconv.ParseInt(r.PathValue("cid"), 10, 64)
	if err != nil || cid <= 0 {
		writeErr(w, http.StatusBadRequest, "bad credential id")
		return
	}
	deleted, err := s.m.pg.DeleteTaskCredential(taskID, cid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "credential not found")
		return
	}
	s.m.forgetTaskSecret(taskID, cid)
	response := map[string]any{"deleted": cid}
	switch {
	case t.Store == nil:
		response["review_error"] = "探索图存储不可用"
	default:
		marked, reviewErr := t.Store.ReviewCredentialObservations(cid,
			"凭据 #"+strconv.FormatInt(cid, 10)+" 已删除")
		if reviewErr != nil {
			response["review_error"] = s.reviewErrorText(reviewErr)
			break
		}
		response["review_marked"] = len(marked)
	}
	writeJSON(w, http.StatusOK, response)
}

// reviewErrorText reports a failed post-delete review without exposing known
// secrets or an unbounded driver message.
func (s *Server) reviewErrorText(err error) string {
	text := strings.TrimSpace(s.m.redactKnownSecrets(err.Error()))
	if runes := []rune(text); len(runes) > 300 {
		return string(runes[:300])
	}
	return text
}
