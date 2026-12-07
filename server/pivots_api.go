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

func (s *serverCredentialService) CredentialAttemptCount(taskID, credID int64, host string, port int, protocol string) (int, error) {
	return s.m.pg.CredentialAttemptCount(taskID, credID, host, port, protocol)
}

// SeedCredentialUntested persists a pending cell before an inferred-target
// verification, so the planner can see the target even if the attempt fails.
func (s *serverCredentialService) SeedCredentialUntested(taskID, credID int64, host string, port int, protocol string) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("凭据服务未初始化")
	}
	return s.m.pg.SeedCredentialUntested(taskID, credID, host, port, protocol)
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
	if t == nil {
		return taskControlResult{}, errors.New("task not found")
	}
	out := taskControlResult{ID: t.ID}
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
	if isTerminalStatus(lifecycle.Status) {
		return out, errors.New("终态任务无需重复停止")
	}
	s.m.pauseMu.Lock()
	s.engine.Pause(t.ID, agent.AbortPausedByUser)
	if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil && id > 0 {
		_ = s.m.pg.SetPaused(id, false)
		_ = s.m.pg.Dequeue(id, true)
	}
	statusErr := s.m.SetTaskStatusWithReason(t.ID, "done", "user_stopped")
	if statusErr == nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = false
			state.Queued = false
			state.QueuedAt = 0
			state.QueueMode = ""
		})
	}
	s.m.pauseMu.Unlock()
	if statusErr != nil {
		return out, statusErr
	}
	s.cancelTaskChat(t.ID, agent.AbortChatStoppedByUser)
	out.Status = "done"
	log.Printf("[task] #%s 已由人工停止 (user_stopped)", t.ID)
	go s.reconcileConcurrency()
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
	matches := []map[string]any{}
	if as := s.m.Assets(); as != nil {
		ts := agent.NewToolSet(t.Store, "")
		ts.SetTaskID(taskID)
		ts.SetAssetStore(as, as.Companies())
		ts.SetCredentialService(s.m.credService())
		matches = ts.CredentialMatches()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"credentials": creds,
		"matches":     matches,
	})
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
	writeJSON(w, http.StatusOK, map[string]any{"deleted": cid})
}
