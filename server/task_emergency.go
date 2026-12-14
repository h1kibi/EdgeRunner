package server

import (
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"
)

// taskStopOptions distinguishes an ordinary user stop from an emergency stop.
// Only the emergency path latches future tool calls and requires an audit reason.
type taskStopOptions struct {
	Operator      string
	Reason        string
	Emergency     bool
	AllowTerminal bool
}

const (
	taskPolicyEmergencyStop        = "emergency_stop"
	taskPolicyEmergencyStopCleared = "emergency_stop_cleared"
)

func (s *Server) emergencyStopTask(t *Task, operator, reason string) (taskControlResult, error) {
	operator = strings.TrimSpace(operator)
	if operator == "" {
		operator = "console"
	}
	return s.stopTaskByUserWithOptions(t, taskStopOptions{
		Operator:      operator,
		Reason:        strings.TrimSpace(reason),
		Emergency:     true,
		AllowTerminal: true,
	})
}

// clearEmergencyStop removes the tool-call latch without reviving the task. The
// task keeps its terminal status; an operator who wants work to continue must
// still use the normal re-run/admission path, which re-checks authorization.
func (s *Server) clearEmergencyStop(t *Task, operator, reason string) (taskControlResult, error) {
	if t == nil {
		return taskControlResult{}, errors.New("task not found")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return taskControlResult{}, errors.New("清除紧急停止必须填写原因")
	}
	operator = strings.TrimSpace(operator)
	if operator == "" {
		operator = "console"
	}
	// Sharing concMu with the stop/admission paths keeps the audit record order
	// and the in-memory latch in agreement: a concurrent stop cannot append its
	// record after this clear while the clear's memory update wins, or vice versa.
	s.concMu.Lock()
	defer s.concMu.Unlock()
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return taskControlResult{ID: t.ID}, errors.New("任务正在删除，无法清除紧急停止")
	}
	lifecycle := t.lifecycleSnapshot()
	if !lifecycle.EmergencyStopped {
		return taskControlResult{ID: t.ID}, errors.New("任务未处于紧急停止状态")
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return taskControlResult{ID: t.ID}, errors.New("任务编号无效")
	}
	// The durable delete and the clear audit commit as one transaction. If either
	// fails, nothing is committed: the latch stays installed, a restart reads the
	// older stop record (or its latch row) and remains stopped, and no clear
	// record claims a deletion that did not happen.
	if _, err := s.m.pg.ClearEmergencyStop(taskID, taskPolicyEmergencyStopCleared,
		operator, reason,
		[]string{"emergency_stopped=true", "reason=" + lifecycle.EmergencyReason},
		[]string{"emergency_stopped=false"}); err != nil {
		return taskControlResult{ID: t.ID}, fmt.Errorf("紧急停止未清除，持久状态删除与清除审计未提交：%w", err)
	}
	t.updateLifecycle(func(state *taskLifecycleState) {
		state.EmergencyStopped = false
		state.EmergencyReason = ""
		state.EmergencyOperator = ""
		state.EmergencyAt = 0
	})
	log.Printf("[task] #%s 紧急停止已清除（操作者 %s）", t.ID, operator)
	return taskControlResult{ID: t.ID, Status: lifecycle.Status}, nil
}

// applyPersistedEmergencyStop restores the latch after a backend restart or task
// reload. The durable latch table is authoritative; the audit trail is only a
// fallback for stops recorded before that table existed or whose durable write
// failed. An unreadable source fails closed instead of allowing work.
func (m *Manager) applyPersistedEmergencyStop(t *Task) {
	if m == nil || m.pg == nil || t == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	stop, err := m.pg.GetEmergencyStop(taskID)
	if err != nil {
		log.Printf("[task] #%s 读取紧急停止持久状态失败，按已停止处理: %v", t.ID, err)
		latchEmergencyStop(t, "", "紧急停止持久状态读取失败，按已停止处理", time.Now().Unix())
		return
	}
	if stop != nil {
		operator := strings.TrimSpace(stop.Operator)
		reason := strings.TrimSpace(stop.Reason)
		if reason == "" {
			reason = "紧急停止记录未填写原因"
		}
		latchEmergencyStop(t, operator, reason, stop.StoppedAt.Unix())
		return
	}
	// No durable row. The stop may predate the durable table, or its durable write
	// may have failed while the audit append succeeded. The newest audit record
	// decides, and a read failure still latches.
	latestStop, err := m.pg.LatestTaskPolicyChange(taskID, taskPolicyEmergencyStop)
	if err != nil {
		log.Printf("[task] #%s 读取紧急停止记录失败，按已停止处理: %v", t.ID, err)
		latchEmergencyStop(t, "", "紧急停止状态读取失败，按已停止处理", time.Now().Unix())
		return
	}
	if latestStop == nil {
		return
	}
	clear, err := m.pg.LatestTaskPolicyChange(taskID, taskPolicyEmergencyStopCleared)
	if err != nil {
		log.Printf("[task] #%s 读取紧急停止清除记录失败，保持停止状态: %v", t.ID, err)
		latchEmergencyStop(t, "", "紧急停止清除记录读取失败，按已停止处理", time.Now().Unix())
		return
	}
	if clear != nil && clear.ID > latestStop.ID {
		return
	}
	operator := strings.TrimSpace(latestStop.Operator)
	reason := strings.TrimSpace(latestStop.Reason)
	if reason == "" {
		reason = "历史紧急停止记录未填写原因"
	}
	log.Printf("[task] #%s 持久执行锁缺失，按审计记录恢复停止状态", t.ID)
	latchEmergencyStop(t, operator, reason, latestStop.CreatedAt.Unix())
}

// latchEmergencyStop installs the latch without replacing a more specific live
// stop that is already in memory.
func latchEmergencyStop(t *Task, operator, reason string, at int64) {
	t.updateLifecycle(func(state *taskLifecycleState) {
		if state.EmergencyStopped {
			return
		}
		state.EmergencyStopped = true
		state.EmergencyReason = reason
		state.EmergencyOperator = operator
		state.EmergencyAt = at
	})
}

// emergencyStopBlock reports whether network egress for a task must be refused
// because an operator stopped it. The guard rejects tool calls; the proxy uses
// the same latch so a request already queued by a script cannot reach the target
// after the stop.
func (m *Manager) emergencyStopBlock(taskID int64) (bool, string) {
	if m == nil || taskID <= 0 {
		return false, ""
	}
	t, ok := m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil {
		return false, ""
	}
	snap := t.lifecycleSnapshot()
	if !snap.EmergencyStopped {
		return false, ""
	}
	reason := strings.TrimSpace(snap.EmergencyReason)
	if reason == "" {
		reason = "未填写原因"
	}
	return true, "任务已紧急停止：" + reason
}

// localCleanupSnapshot lists the task-owned resources that live in this process
// without touching the database. The emergency stop records and closes them
// before any inventory query, so a blocked database read cannot keep a pivot,
// listener, or background process alive.
func (s *Server) localCleanupSnapshot(t *Task) []taskCleanupItem {
	if s == nil || t == nil {
		return nil
	}
	pm := t.PeekPivotManager()
	if pm == nil {
		return nil
	}
	sessions := pm.List()
	items := make([]taskCleanupItem, 0, len(sessions))
	for _, session := range sessions {
		items = append(items, taskCleanupItem{
			Kind: "pivot", Name: session.Name, State: "live",
			Location: "local transport session",
			Note:     "本地传输会话由紧急停止关闭；目标侧入口需另行确认",
		})
	}
	return items
}

// taskCleanupInventory returns the task-owned resources that still need an
// operator's confirmation. Channel rows cover target-side deployments.
//
// A failed page read returns the items collected so far together with the error.
// The caller must report the list as incomplete: a partial checklist is not a
// successful audit of what the stop left behind.
func (s *Server) taskCleanupInventory(t *Task) ([]taskCleanupItem, error) {
	if t == nil || s == nil || s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return nil, errors.New("任务编号无效，无法读取清理清单")
	}
	items := make([]taskCleanupItem, 0, 8)
	seen := map[string]bool{}
	add := func(item taskCleanupItem) {
		key := item.Kind + "\x00" + item.Name
		if item.Name == "" || seen[key] {
			return
		}
		seen[key] = true
		items = append(items, item)
	}
	// Page through the whole channel ledger. A single 500-row read silently drops
	// pending target-side resources once the ledger grows past that cap, and those
	// are exactly the rows an operator must confirm after a stop.
	const cleanupPageSize = 500
	page := 1
	channels, err := s.m.pg.ListTaskChannels(taskID, cleanupPageSize)
	for {
		if err != nil {
			log.Printf("[task] #%s 清理清单第 %d 页读取失败: %v", t.ID, page, err)
			return items, fmt.Errorf("渠道清理清单第 %d 页读取失败：%w", page, err)
		}
		for _, channel := range channels {
			if !channel.CleanupRequired || channel.State == "cleaned" {
				continue
			}
			add(taskCleanupItem{
				Kind: channel.Kind, Name: channel.Name, State: channel.State,
				Location: channel.Location, Note: channel.CleanupNote,
				Owner: channel.Owner, CleanupBlockedReason: channel.CleanupBlockedReason,
			})
		}
		if len(channels) < cleanupPageSize {
			break
		}
		last := channels[len(channels)-1]
		channels, err = s.m.pg.ListTaskChannelsAfter(taskID, cleanupPageSize, last.UpdatedAt, last.ID)
		page++
	}
	return items, nil
}

func cleanupItemsToStrings(items []taskCleanupItem) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		line := fmt.Sprintf("%s/%s state=%s", item.Kind, item.Name, item.State)
		if item.Location != "" {
			line += " location=" + item.Location
		}
		if item.Note != "" {
			line += " note=" + item.Note
		}
		out = append(out, line)
	}
	return out
}

// mergeCleanupInventory keeps a resource that existed before the stop even when
// its local handle disappeared. Closing a local pivot says nothing about the
// target-side entry, so the operator still needs to confirm it.
func mergeCleanupInventory(before, after []taskCleanupItem) []taskCleanupItem {
	out := append([]taskCleanupItem(nil), after...)
	seen := make(map[string]bool, len(out))
	for _, item := range out {
		seen[item.Kind+"\x00"+item.Name] = true
	}
	for _, item := range before {
		key := item.Kind + "\x00" + item.Name
		if seen[key] {
			continue
		}
		item.State = "local_closed"
		if strings.TrimSpace(item.Note) == "" {
			item.Note = "本地会话已关闭；目标侧残留需人工确认"
		}
		out = append(out, item)
		seen[key] = true
	}
	return out
}
