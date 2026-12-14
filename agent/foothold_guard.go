package agent

import (
	"log"
	"net"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// footholdCurrent reports whether a ledger row still identifies the same live
// pivot session. Without a manager the session cannot be verified, so the row
// keeps its original behaviour. A reused name with a different instance epoch or
// entry fingerprint is an old row: it is superseded best-effort and never used
// as the current target.
func (t *ToolSet) footholdCurrent(row db.TaskFoothold) bool {
	if t == nil || t.pivots == nil {
		return true
	}
	name := strings.TrimSpace(row.PivotName)
	if name == "" {
		return false
	}
	session, ok := t.pivots.Get(name)
	if !ok || session == nil {
		return false
	}
	sessionEpoch := session.StartedAt.UnixNano()
	epochMismatch := row.InstanceEpoch != 0 && sessionEpoch != 0 && row.InstanceEpoch != sessionEpoch
	rowFingerprint := strings.TrimSpace(row.EntryFingerprint)
	sessionFingerprint := strings.TrimSpace(session.EntryFingerprint)
	fingerprintMismatch := rowFingerprint != "" && sessionFingerprint != "" && rowFingerprint != sessionFingerprint
	if !epochMismatch && !fingerprintMismatch {
		return true
	}
	if t.footholds != nil && t.taskID > 0 {
		if _, err := t.footholds.UpdateTaskFootholdState(t.taskID, name, row.InstanceEpoch, "superseded", "入口会话身份不一致"); err != nil {
			log.Printf("[egress] 立足点旧实例标记失败 task_id=%d pivot=%s epoch=%d: %v", t.taskID, name, row.InstanceEpoch, err)
		}
	}
	// The old session's observations were conditioned on the previous instance.
	// Keep them as history but require a re-check before they support a new plan.
	// The old source fact is part of that history, so it is marked too instead of
	// being excluded as the trigger. No single trigger node exists here: the new
	// session is a runtime object, not a graph node.
	if t.ts != nil {
		reason := db.FootholdInstanceReviewReason(name, row.InstanceEpoch)
		if row.SourceFactID != nil && *row.SourceFactID > 0 {
			if _, err := t.ts.MarkNodesNeedsReview([]int64{*row.SourceFactID}, reason, 0); err != nil {
				log.Printf("[egress] 立足点旧来源事实待复核标记失败 task_id=%d pivot=%s source_fact=%d: %v",
					t.taskID, name, *row.SourceFactID, err)
			}
		}
		if _, err := t.ts.MarkPivotObservationsNeedsReview(name, row.InstanceEpoch, reason, 0); err != nil {
			log.Printf("[egress] 立足点观察待复核标记失败 task_id=%d pivot=%s: %v", t.taskID, name, err)
		}
	}
	return false
}

// footholdSelfTargets returns the active footholds' own interface addresses and
// their asset ids so an intent never treats its own entry host interface as an
// external lateral target.
func (t *ToolSet) footholdSelfTargets() (map[string]bool, map[int64]bool) {
	self := map[string]bool{}
	assets := map[int64]bool{}
	if t == nil || t.footholds == nil || t.taskID <= 0 {
		return self, assets
	}
	rows, err := t.footholds.ListTaskFootholds(t.taskID)
	if err != nil {
		return self, assets
	}
	for _, row := range rows {
		if row.State != "active" || !t.footholdCurrent(row) {
			continue
		}
		if row.AssetID > 0 {
			assets[row.AssetID] = true
		}
		for _, raw := range row.SelfIPs {
			if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil {
				self[ip.String()] = true
			}
		}
	}
	return self, assets
}

func assetNetworkRole(a *db.Asset) string {
	if a == nil || a.Extra == nil {
		return ""
	}
	role, _ := a.Extra["network_role"].(string)
	return strings.ToLower(strings.TrimSpace(role))
}

// footholdFirstCheckBlock tells the worker the standard post-foothold read-only
// inventory. It is appended to the system prompt only when an active foothold
// exists, so external web runs are not taught intranet steps they cannot use.
func footholdFirstCheckBlock(t *ToolSet) string {
	if t == nil || t.footholds == nil || t.taskID <= 0 {
		return ""
	}
	rows, err := t.footholds.ListTaskFootholds(t.taskID)
	if err != nil {
		return ""
	}
	active := false
	for _, row := range rows {
		if row.State == "active" && t.footholdCurrent(row) {
			active = true
			break
		}
	}
	if !active {
		return ""
	}
	return "\n\n【立足点首检（建立或恢复立足点后的第一步，单轮只读）】\n" +
		"先用只读命令收集一次：`ip -4 addr`（或 `ifconfig`）、`ip route`、`/proc/net/arp`、`/etc/hosts`；" +
		"再看当前进程环境变量、Web 应用配置目录、`/entrypoint.sh`、`/docker-entrypoint-initdb.d/*`、用户 `.ssh/` 与本地数据库连接配置。\n" +
		"然后把结果用 `foothold_report` 写回，区分三类：\n" +
		"- `self_ips`：本机接口地址，禁止当作外部横向目标；\n" +
		"- `gateway_ips`：默认路由网关，规划中降权，没有独立凭据/证据不要分配 deep；\n" +
		"- `interface_cidrs` 与 `probed_cidrs` 仅用于记录报告，出站授权仍以任务范围和当前会话的运行时核验结果为准。\n" +
		"发现的有效凭据直接调用 `credential_add`（role/kind 必填，username/endpoint 尽量填，来源可省略，会自动检索最近步骤与产物）。"
}
