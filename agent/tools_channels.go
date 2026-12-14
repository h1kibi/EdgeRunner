package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// ChannelStore persists the task's channel/cleanup ledger. *db.DB satisfies it.
type ChannelStore interface {
	UpsertTaskChannel(in db.TaskChannel) (db.TaskChannel, error)
	ListTaskChannels(taskID int64, limit int) ([]db.TaskChannel, error)
	SetTaskChannelState(taskID int64, kind, name, state, note string) (bool, error)
}

// ChannelPager is the optional store capability for complete paging and bounded
// status counts. Stores without it fall back to the 500-row window.
type ChannelPager interface {
	ListTaskChannelsPage(taskID int64, limit, offset int) ([]db.TaskChannel, error)
	SummarizeTaskChannels(taskID int64) (db.TaskChannelSummary, error)
}

// ChannelCursorPager is the keyset alternative for ledgers that change between
// requests. Stores without it keep offset paging.
type ChannelCursorPager interface {
	ListTaskChannelsAfter(taskID int64, limit int, afterUpdated time.Time, afterID int64) ([]db.TaskChannel, error)
}

// ChannelAuditStore is the operator-facing cleanup write path. Tool-driven
// registration and cleanup confirmation must leave the same audit trail as a
// manual edit; *db.DB satisfies it.
type ChannelAuditStore interface {
	UpsertTaskChannelWithAudit(in db.TaskChannel, operator, reason string) (db.TaskChannel, db.TaskPolicyChange, error)
	SetTaskChannelCleanupWithAudit(taskID int64, kind, name, state, note, owner, blockedReason, operator, reason string) (db.TaskChannel, db.TaskPolicyChange, error)
}

// channelFallbackWindow bounds stores that only expose ListTaskChannels. The
// response marks a full window as possibly truncated instead of treating it as
// the complete ledger.
const channelFallbackWindow = 500

// SetChannelStore wires the task channel/cleanup ledger.
func (t *ToolSet) SetChannelStore(s ChannelStore) { t.channels = s }

func (t *ToolSet) channelList() actool.CoreTool {
	return readTool("channel_list",
		"列出本任务通道与清理台账：桥文件、pivot、listener、临时进程和账号的状态、位置、到期时间、最近验证与清理要求。只读；不返回 token/明文。清理仍用 pivot_close、listener_stop 或人工执行。条目分页，summary.total 是本任务全部条目数。",
		obj(map[string]any{
			"limit":  intp("返回条目上限，默认 50，最大 200"),
			"offset": intp("跳过的条目数，默认 0；提供 cursor 时必须为 0"),
			"cursor": str("上一页返回的 next_cursor；提供后按 (updated_at,id) 继续翻页。台账不支持 keyset 分页时会返回错误，此时改用 offset"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.channels == nil || t.taskID <= 0 {
				return actool.Errorf("channel_list 需要任务上下文和通道台账；当前运行未配置"), nil
			}
			var a struct {
				Limit  int    `json:"limit"`
				Offset int    `json:"offset"`
				Cursor string `json:"cursor"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("channel_list 参数不是合法 JSON：" + err.Error()), nil
			}
			limit, offset := a.Limit, a.Offset
			if limit <= 0 {
				limit = 50
			}
			if limit > 200 {
				limit = 200
			}
			if offset < 0 {
				offset = 0
			}
			if strings.TrimSpace(a.Cursor) != "" && offset > 0 {
				return actool.Errorf("offset 与 cursor 不能同时使用：使用 cursor 时请把 offset 设为 0"), nil
			}
			summary, entries, total, nextOffset, nextCursor, err := t.channelPage(limit, offset, a.Cursor)
			if err != nil {
				return actool.Errorf("读取通道台账失败：" + err.Error()), nil
			}
			out := map[string]any{"summary": summary, "entries": entries, "total": total}
			if nextOffset >= 0 {
				out["next_offset"] = nextOffset
			}
			if nextCursor != "" {
				out["next_cursor"] = nextCursor
			}
			return jsonResult(out)
		})
}

// channelPage returns the status summary and one page. The store-backed path
// counts every row in SQL; the fallback keeps unit-test fakes working.
func (t *ToolSet) channelPage(limit, offset int, cursor string) (map[string]any, []map[string]any, int, int, string, error) {
	afterTime, afterID, hasCursor, err := parseChannelCursor(cursor)
	if err != nil {
		return nil, nil, 0, -1, "", err
	}
	if pager, ok := t.channels.(ChannelPager); ok {
		summary, err := pager.SummarizeTaskChannels(t.taskID)
		if err != nil {
			return nil, nil, 0, -1, "", err
		}
		var channels []db.TaskChannel
		hasMore := false
		if hasCursor {
			cursorPager, ok := t.channels.(ChannelCursorPager)
			if !ok {
				return nil, nil, 0, -1, "", fmt.Errorf("当前通道台账不支持 cursor 分页；请改用 offset")
			}
			channels, err = cursorPager.ListTaskChannelsAfter(t.taskID, limit+1, afterTime, afterID)
			if len(channels) > limit {
				channels = channels[:limit]
				hasMore = true
			}
		} else {
			channels, err = pager.ListTaskChannelsPage(t.taskID, limit, offset)
		}
		if err != nil {
			return nil, nil, 0, -1, "", err
		}
		block := map[string]any{
			"counts": map[string]int{
				"active": summary.Active, "verified": summary.Verified,
				"capability_unverified": summary.CapabilityUnverified,
				"expired":               summary.Expired, "cleanup_required": summary.CleanupRequired,
				"closed": summary.Closed, "cleaned": summary.Cleaned,
			},
			"total": summary.Total,
		}
		nextOffset := -1
		if !hasCursor {
			if next := offset + len(channels); next < summary.Total {
				nextOffset = next
			}
		}
		nextCursor := ""
		if _, ok := t.channels.(ChannelCursorPager); ok {
			switch {
			case hasCursor && hasMore:
				nextCursor = channelCursor(channels[len(channels)-1])
			case !hasCursor && nextOffset >= 0 && len(channels) > 0:
				nextCursor = channelCursor(channels[len(channels)-1])
			}
		}
		return block, compactChannelEntries(channels, limit), summary.Total, nextOffset, nextCursor, nil
	}
	channels, err := t.channels.ListTaskChannels(t.taskID, channelFallbackWindow)
	if err != nil {
		return nil, nil, 0, -1, "", err
	}
	allChannels := channels
	if hasCursor {
		// The fallback store has no keyset query, so apply the same
		// (updated_at,id) window in memory over the bounded recent set.
		filtered := make([]db.TaskChannel, 0, len(channels))
		for _, channel := range channels {
			if channel.UpdatedAt.Before(afterTime) ||
				(channel.UpdatedAt.Equal(afterTime) && channel.ID < afterID) {
				filtered = append(filtered, channel)
			}
		}
		channels = filtered
	}
	if offset >= len(channels) {
		return channelSummary(allChannels), nil, len(allChannels), -1, "", nil
	}
	end := min(offset+limit, len(channels))
	page := channels[offset:end]
	nextOffset := -1
	if !hasCursor && end < len(channels) {
		nextOffset = end
	}
	nextCursor := ""
	if end < len(channels) && len(page) > 0 {
		nextCursor = channelCursor(page[len(page)-1])
	}
	return channelSummary(allChannels), compactChannelEntries(page, limit), len(allChannels), nextOffset, nextCursor, nil
}

// parseChannelCursor decodes "<RFC3339Nano>|<id>".
func parseChannelCursor(raw string) (time.Time, int64, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, 0, false, nil
	}
	tsPart, idPart, ok := strings.Cut(raw, "|")
	if !ok {
		return time.Time{}, 0, false, fmt.Errorf("cursor 格式无效，应为 next_cursor 原值")
	}
	parsed, err := time.Parse(time.RFC3339Nano, tsPart)
	if err != nil {
		return time.Time{}, 0, false, fmt.Errorf("cursor 时间无效：%w", err)
	}
	id, err := strconv.ParseInt(idPart, 10, 64)
	if err != nil || id <= 0 {
		return time.Time{}, 0, false, fmt.Errorf("cursor 条目 id 无效")
	}
	return parsed, id, true, nil
}

func channelCursor(channel db.TaskChannel) string {
	return channel.UpdatedAt.UTC().Format(time.RFC3339Nano) + "|" + strconv.FormatInt(channel.ID, 10)
}

func (t *ToolSet) loadTaskChannels() []db.TaskChannel {
	if t == nil || t.channels == nil || t.taskID <= 0 {
		return nil
	}
	channels, err := t.channels.ListTaskChannels(t.taskID, 500)
	if err != nil {
		return nil
	}
	return channels
}

// channelOverviewSummary is the planner projection. A store with SQL counts
// reports the complete total and true cleanup head; the fallback keeps fakes
// working on the bounded window.
func (t *ToolSet) channelOverviewSummary() map[string]any {
	const cleanupPreview = 6
	pager, ok := t.channels.(ChannelPager)
	if !ok {
		// A failed list is not an empty ledger. The planner must see the query
		// failure instead of counts that read as "nothing to clean up".
		channels, err := t.channels.ListTaskChannels(t.taskID, channelFallbackWindow)
		if err != nil {
			return ledgerQueryFailure("channel_list", err)
		}
		return channelSummary(channels)
	}
	summary, err := pager.SummarizeTaskChannels(t.taskID)
	if err != nil {
		return ledgerQueryFailure("channel_list", err)
	}
	out := map[string]any{
		"counts": map[string]int{
			"active": summary.Active, "verified": summary.Verified,
			"capability_unverified": summary.CapabilityUnverified,
			"expired":               summary.Expired, "cleanup_required": summary.CleanupRequired,
			"closed": summary.Closed, "cleaned": summary.Cleaned,
		},
		"total":         summary.Total,
		"cleanup_total": summary.CleanupRequired,
		"query":         "channel_list",
		"returned":      map[string]int{"cleanup": 0},
	}
	if lister, ok := t.channels.(interface {
		ListCleanupChannels(taskID int64, limit int) ([]db.TaskChannel, error)
	}); ok {
		rows, err := lister.ListCleanupChannels(t.taskID, cleanupPreview)
		if err != nil {
			out["cleanup_error"] = truncRunesValue(err.Error(), 200)
			out["truncated"] = true
			out["omitted"] = map[string]int{"cleanup": summary.CleanupRequired}
			return out
		}
		entries := compactChannelEntries(rows, cleanupPreview)
		out["cleanup"] = entries
		out["returned"] = map[string]int{"cleanup": len(entries)}
		out["truncated"] = len(entries) < summary.CleanupRequired
		if omitted := summary.CleanupRequired - len(entries); omitted > 0 {
			out["omitted"] = map[string]int{"cleanup": omitted}
		}
		return out
	}
	out["truncated"] = summary.CleanupRequired > 0
	if summary.CleanupRequired > 0 {
		out["omitted"] = map[string]int{"cleanup": summary.CleanupRequired}
	}
	return out
}

// channelSummary is the planner/tool projection: state counts plus the entries
// most likely to need cleanup. No token or secret is ever copied here.
func channelSummary(channels []db.TaskChannel) map[string]any {
	counts := map[string]int{
		"active": 0, "verified": 0, "capability_unverified": 0,
		"expired": 0, "cleanup_required": 0, "closed": 0, "cleaned": 0,
	}
	now := time.Now().UTC()
	for _, channel := range channels {
		switch {
		case channelIsExpired(channel, now):
			counts["expired"]++
		case channel.State == "active":
			counts["active"]++
		case channel.State == "verified":
			counts["verified"]++
		case channel.State == "capability_unverified":
			counts["capability_unverified"]++
		case channel.State == "closed":
			counts["closed"]++
		case channel.State == "cleaned":
			counts["cleaned"]++
		}
		if channel.CleanupRequired && channel.State != "cleaned" {
			counts["cleanup_required"]++
		}
	}
	cleanup := make([]db.TaskChannel, 0, len(channels))
	for _, channel := range channels {
		if channel.CleanupRequired && channel.State != "cleaned" {
			cleanup = append(cleanup, channel)
		}
	}
	sort.SliceStable(cleanup, func(i, j int) bool {
		left, right := channelCleanupPriority(cleanup[i]), channelCleanupPriority(cleanup[j])
		if left != right {
			return left < right
		}
		return cleanup[i].UpdatedAt.After(cleanup[j].UpdatedAt)
	})
	out := map[string]any{
		"counts": counts, "total": len(channels), "cleanup_total": counts["cleanup_required"],
		"query": "channel_list", "truncated": false, "returned": map[string]int{"cleanup": 0},
	}
	if len(channels) >= channelFallbackWindow {
		// The store returned its whole window; older rows may exist beyond it.
		out["truncated"] = true
		out["total_is_partial"] = true
		out["window_limit"] = channelFallbackWindow
	}
	out["cleanup"] = compactChannelEntries(cleanup, 6)
	for overviewJSONSize(out) > 4096 {
		list, _ := out["cleanup"].([]map[string]any)
		if len(list) == 0 {
			break
		}
		out["cleanup"] = list[:len(list)-1]
		out["truncated"] = true
	}
	entries, _ := out["cleanup"].([]map[string]any)
	out["returned"] = map[string]int{"cleanup": len(entries)}
	if omitted := counts["cleanup_required"] - len(entries); omitted > 0 {
		out["truncated"] = true
		out["omitted"] = map[string]int{"cleanup": omitted}
	}
	return out
}

func channelIsExpired(channel db.TaskChannel, now time.Time) bool {
	if channel.State == "expired" {
		return true
	}
	if channel.State == "closed" || channel.State == "cleaned" {
		return false
	}
	return channel.ExpiresAt != nil && !now.Before(*channel.ExpiresAt)
}

func channelCleanupPriority(channel db.TaskChannel) int {
	switch channel.Kind {
	case "bridge_file":
		return 0
	case "listener":
		if channel.State == "active" || channel.State == "verified" || channel.State == "degraded" {
			return 1
		}
	case "pivot":
		if channel.State == "active" || channel.State == "verified" ||
			channel.State == "capability_unverified" || channel.State == "degraded" ||
			channel.State == "expired" {
			return 2
		}
	}
	return 3
}

func compactChannelEntries(channels []db.TaskChannel, limit int) []map[string]any {
	if limit <= 0 {
		limit = len(channels)
	}
	out := make([]map[string]any, 0, min(limit, len(channels)))
	now := time.Now().UTC()
	for _, channel := range channels {
		if len(out) >= limit {
			break
		}
		item := map[string]any{
			"id": channel.ID, "kind": channel.Kind, "name": channel.Name,
			"state": channel.State, "location": truncRunesValue(channel.Location, 160),
			"cleanup_required": channel.CleanupRequired,
			"cleanup_note":     truncRunesValue(channel.CleanupNote, 160),
			"capabilities":     channel.Capabilities,
		}
		if channelIsExpired(channel, now) {
			item["expired"] = true
		}
		if channel.ExpiresAt != nil {
			item["expires_at"] = channel.ExpiresAt.UTC().Format(time.RFC3339)
		}
		if channel.LastVerifiedAt != nil {
			item["last_verified_at"] = channel.LastVerifiedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, item)
	}
	return out
}

// channelCredentialRef keeps a zero credential id out of the channel row.
func channelCredentialRef(id int64) *int64 {
	if id <= 0 {
		return nil
	}
	return &id
}

func (t *ToolSet) recordChannel(in db.TaskChannel) (db.TaskChannel, error) {
	if t == nil || t.channels == nil || t.taskID <= 0 {
		return db.TaskChannel{}, fmt.Errorf("通道台账未配置")
	}
	in.TaskID = t.taskID
	return t.channels.UpsertTaskChannel(in)
}

// registerToolChannel records a target-side resource created by a structured
// tool (uploaded file, written file, started process). It uses the same audited
// write path as channel_register, tolerates a row that already exists, and
// returns deduplicated=true when the ledger kept the previous registration.
func (t *ToolSet) registerToolChannel(in db.TaskChannel, reason string) (db.TaskChannel, bool, error) {
	if t == nil || t.channels == nil || t.taskID <= 0 {
		return db.TaskChannel{}, false, fmt.Errorf("通道台账未配置")
	}
	in.TaskID = t.taskID
	if strings.TrimSpace(in.Owner) == "" {
		in.Owner = t.channelOperator()
	}
	if audited, ok := t.channels.(ChannelAuditStore); ok {
		row, _, err := audited.UpsertTaskChannelWithAudit(in, t.channelOperator(), reason)
		if err == nil {
			return row, false, nil
		}
		if errors.Is(err, db.ErrTaskChannelExists) {
			if existing := t.findChannel(in.Kind, in.Name); existing != nil {
				return *existing, true, nil
			}
		}
		return db.TaskChannel{}, false, err
	}
	if existing := t.findChannel(in.Kind, in.Name); existing != nil {
		return *existing, true, nil
	}
	row, err := t.recordChannel(in)
	return row, false, err
}

// setToolChannelState updates an existing ledger row through the same audited
// path as channel_state. Callers treat sql.ErrNoRows as "register it first".
func (t *ToolSet) setToolChannelState(kind, name, state, note, owner, blockedReason, reason string) (db.TaskChannel, error) {
	if t == nil || t.channels == nil || t.taskID <= 0 {
		return db.TaskChannel{}, fmt.Errorf("通道台账未配置")
	}
	if audited, ok := t.channels.(ChannelAuditStore); ok {
		row, _, err := audited.SetTaskChannelCleanupWithAudit(t.taskID, kind, name, state, note, owner, blockedReason, t.channelOperator(), reason)
		return row, err
	}
	updated, err := t.channels.SetTaskChannelState(t.taskID, kind, name, state, note)
	if err != nil {
		return db.TaskChannel{}, err
	}
	if !updated {
		return db.TaskChannel{}, sql.ErrNoRows
	}
	if row := t.findChannel(kind, name); row != nil {
		return *row, nil
	}
	return db.TaskChannel{}, nil
}

func (t *ToolSet) closeChannel(kind, name, note string) (bool, error) {
	if t == nil || t.channels == nil || t.taskID <= 0 {
		return false, nil
	}
	return t.channels.SetTaskChannelState(t.taskID, kind, name, "closed", note)
}

func (t *ToolSet) findChannel(kind, name string) *db.TaskChannel {
	if t == nil || t.channels == nil || t.taskID <= 0 {
		return nil
	}
	if lookup, ok := t.channels.(interface {
		GetTaskChannel(taskID int64, kind, name string) (*db.TaskChannel, error)
	}); ok {
		channel, err := lookup.GetTaskChannel(t.taskID, kind, name)
		if err != nil {
			return nil
		}
		return channel
	}
	channels, err := t.channels.ListTaskChannels(t.taskID, 500)
	if err != nil {
		return nil
	}
	for i := range channels {
		if channels[i].Kind == kind && channels[i].Name == name {
			return &channels[i]
		}
	}
	return nil
}

// channelLocationHostPort renders a non-secret bind/listener location.
func channelLocationHostPort(host string, port int) string {
	host = strings.TrimSpace(host)
	if host == "" || port <= 0 {
		return ""
	}
	return net.JoinHostPort(host, fmt.Sprint(port))
}

// channelOperator is the actor recorded on tool-driven cleanup changes. Worker
// names may be empty in the planner/main context; the fallback is still an
// auditable non-human actor, not an operator identity.
func (t *ToolSet) channelOperator() string {
	if t != nil && strings.TrimSpace(t.worker) != "" {
		return strings.TrimSpace(t.worker)
	}
	return "agent"
}

// channelRegister records one target-side resource created by the run: an
// account, uploaded file, listener, process or pivot. Registration is metadata
// only and never creates or touches the resource. The row is append-only for
// this identity; later state changes go through channel_state.
func (t *ToolSet) channelRegister() actool.CoreTool {
	return writeTool("channel_register",
		"登记本次执行在目标侧创建的受控资源（账号、上传文件、进程、监听器、跳板），写入清理台账并按操作者、原因审计。只记录元数据，不创建、不修改目标资源。同名同类别已存在时返回错误，后续状态用 channel_state 更新；不要在这里登记凭据明文或 token。",
		obj(map[string]any{
			"kind":             map[string]any{"type": "string", "enum": []string{"bridge_file", "pivot", "listener", "process", "account"}, "description": "受控资源类别"},
			"name":             str("任务内唯一名称，如上传文件名、账号名或进程标识"),
			"state":            map[string]any{"type": "string", "enum": []string{"pending", "active", "verified", "capability_unverified", "degraded"}, "description": "初始状态，默认 active"},
			"location":         str("目标侧位置：路径、主机:端口或账号域；不填 secret"),
			"expires_at":       str("可选到期时间，RFC3339"),
			"capabilities":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "该资源提供的短标签，如 command_exec、file_write、login"},
			"cleanup_required": boolp("是否必须在任务结束前确认清理，默认 true"),
			"cleanup_note":     str("清理方法：删除路径、注销账号或停止进程的具体步骤"),
			"owner":            str("清理责任人（可选，默认当前执行者）"),
			"credential_id":    idp("该资源关联的任务凭据 id（可选）"),
			"reason":           str("登记原因，必填，用于审计"),
		}, "kind", "name", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.channels == nil || t.taskID <= 0 {
				return actool.Errorf("channel_register 需要任务上下文和通道台账；当前运行未配置"), nil
			}
			var a struct {
				Kind            string   `json:"kind"`
				Name            string   `json:"name"`
				State           string   `json:"state"`
				Location        string   `json:"location"`
				ExpiresAt       string   `json:"expires_at"`
				Capabilities    []string `json:"capabilities"`
				CleanupRequired *bool    `json:"cleanup_required"`
				CleanupNote     string   `json:"cleanup_note"`
				Owner           string   `json:"owner"`
				CredentialID    int64    `json:"credential_id"`
				Reason          string   `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("channel_register 参数不是合法 JSON：" + err.Error()), nil
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				return actool.Errorf("channel_register 必须填写 reason（登记原因会写入审计）"), nil
			}
			state := strings.ToLower(strings.TrimSpace(a.State))
			if state == "" {
				state = "active"
			}
			switch state {
			case "pending", "active", "verified", "capability_unverified", "degraded":
			default:
				return actool.Errorf("登记状态只能是 pending、active、verified、capability_unverified 或 degraded；清理状态用 channel_state"), nil
			}
			var expires *time.Time
			if raw := strings.TrimSpace(a.ExpiresAt); raw != "" {
				parsed, err := time.Parse(time.RFC3339, raw)
				if err != nil {
					return actool.Errorf("expires_at 必须使用 RFC3339"), nil
				}
				expires = &parsed
			}
			cleanupRequired := true
			if a.CleanupRequired != nil {
				cleanupRequired = *a.CleanupRequired
			}
			owner := strings.TrimSpace(a.Owner)
			if owner == "" {
				owner = t.channelOperator()
			}
			channel := db.TaskChannel{
				TaskID: t.taskID, Kind: a.Kind, Name: a.Name, State: state,
				Location: a.Location, ExpiresAt: expires, Capabilities: a.Capabilities,
				CleanupRequired: cleanupRequired, CleanupNote: a.CleanupNote,
				Owner: owner, CredentialID: channelCredentialRef(a.CredentialID),
			}
			var saved db.TaskChannel
			if audited, ok := t.channels.(ChannelAuditStore); ok {
				row, change, err := audited.UpsertTaskChannelWithAudit(channel, t.channelOperator(), reason)
				if err != nil {
					if errors.Is(err, db.ErrTaskChannelExists) {
						return actool.Errorf("同名资源已存在，未覆盖：" + err.Error() + "；请用 channel_state 更新状态"), nil
					}
					return actool.Errorf("登记清理台账失败：" + err.Error()), nil
				}
				saved = row
				return jsonResult(map[string]any{"channel": saved, "change_id": change.ID})
			}
			if existing := t.findChannel(a.Kind, a.Name); existing != nil {
				return actool.Errorf(fmt.Sprintf("同名资源已存在（状态 %s），未覆盖；请用 channel_state 更新状态", existing.State)), nil
			}
			row, err := t.recordChannel(channel)
			if err != nil {
				return actool.Errorf("登记清理台账失败：" + err.Error()), nil
			}
			saved = row
			return jsonResult(map[string]any{"channel": saved})
		})
}

// channelState updates one cleanup ledger row. cleaned is a human-confirmed
// claim that the target-side resource is gone; the tool records who said so and
// why, but cannot verify the target side by itself.
func (t *ToolSet) channelState() actool.CoreTool {
	return writeTool("channel_state",
		"更新已登记资源的清理状态（closed/expired/cleanup_required/cleaned/degraded 等），记录操作者、原因、清理责任人与无法清理原因。cleaned 表示目标侧资源已确认不存在；本地关闭不等于 cleaned。",
		obj(map[string]any{
			"kind":                   str("资源类别，与 channel_register 一致"),
			"name":                   str("资源名称"),
			"state":                  map[string]any{"type": "string", "enum": []string{"pending", "active", "verified", "capability_unverified", "degraded", "expired", "closed", "cleanup_required", "cleaned"}, "description": "目标状态"},
			"note":                   str("状态说明，如停止了哪个进程、删除了哪个文件"),
			"owner":                  str("清理责任人（可选）"),
			"cleanup_blocked_reason": str("无法清理的具体原因（可选；cleaned 时清空）"),
			"reason":                 str("变更原因，必填，用于审计"),
		}, "kind", "name", "state", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.channels == nil || t.taskID <= 0 {
				return actool.Errorf("channel_state 需要任务上下文和通道台账；当前运行未配置"), nil
			}
			var a struct {
				Kind                 string `json:"kind"`
				Name                 string `json:"name"`
				State                string `json:"state"`
				Note                 string `json:"note"`
				Owner                string `json:"owner"`
				CleanupBlockedReason string `json:"cleanup_blocked_reason"`
				Reason               string `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("channel_state 参数不是合法 JSON：" + err.Error()), nil
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				return actool.Errorf("channel_state 必须填写 reason（变更原因会写入审计）"), nil
			}
			state := strings.ToLower(strings.TrimSpace(a.State))
			switch state {
			case "pending", "active", "verified", "capability_unverified", "degraded",
				"expired", "closed", "cleanup_required", "cleaned":
			default:
				return actool.Errorf(fmt.Sprintf("不支持的状态 %q", state)), nil
			}
			if audited, ok := t.channels.(ChannelAuditStore); ok {
				row, change, err := audited.SetTaskChannelCleanupWithAudit(
					t.taskID, a.Kind, a.Name, state, a.Note, a.Owner,
					a.CleanupBlockedReason, t.channelOperator(), reason)
				if errors.Is(err, sql.ErrNoRows) {
					return actool.Errorf("通道不存在；先 channel_register 或 channel_list 确认名称"), nil
				}
				if err != nil {
					return actool.Errorf("更新清理台账失败：" + err.Error()), nil
				}
				return jsonResult(map[string]any{"channel": row, "change_id": change.ID})
			}
			updated, err := t.channels.SetTaskChannelState(t.taskID, a.Kind, a.Name, state, a.Note)
			if err != nil {
				return actool.Errorf("更新清理台账失败：" + err.Error()), nil
			}
			if !updated {
				return actool.Errorf("通道不存在；先 channel_register 或 channel_list 确认名称"), nil
			}
			out := map[string]any{"updated": true}
			if row := t.findChannel(a.Kind, a.Name); row != nil {
				out["channel"] = row
			}
			return jsonResult(out)
		})
}
