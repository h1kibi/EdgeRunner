package agent

import (
	"net"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// footholdAlive reports whether a foothold's pivot session still exists. Without
// a manager the session cannot be verified, so the ledger row keeps its original
// behaviour.
func (t *ToolSet) footholdAlive(name string) bool {
	if t == nil || t.pivots == nil {
		return true
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	_, ok := t.pivots.Get(name)
	return ok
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
		if row.State != "active" || !t.footholdAlive(row.PivotName) {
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
		if row.State == "active" && t.footholdAlive(row.PivotName) {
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
		"- `interface_cidrs`（接口配置）与 `probed_cidrs`（实际收到响应的地址，单地址按 /32）：文本里提到的地址不算观测。\n" +
		"发现的有效凭据直接调用 `credential_add`（role/kind 必填，username/endpoint 尽量填，来源可省略，会自动检索最近步骤与产物）。"
}
