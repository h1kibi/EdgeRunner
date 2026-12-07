package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// RawTrafficRecorder is the traffic store seen from the tool layer. Implemented
// by traffic.Traffic; kept as an interface so agent does not import traffic.
type RawTrafficRecorder interface {
	RecordRawExchange(taskID, intentID int64, targetURL string, rawReq, rawResp []byte) (string, error)
}

// TrafficEvidenceReader reads one captured exchange and its owning task. Kept as
// an interface so the agent package's diff tool is testable without a live
// recorder.
type TrafficEvidenceReader interface {
	ReadEvidence(ctx context.Context, ids []string, consume func(traffic.EvidenceExchange) error) error
	ExchangeTaskID(id string) (int64, error)
}

// FootholdStore persists task_footholds rows. *db.DB satisfies it.
type FootholdStore interface {
	UpsertTaskFoothold(in db.TaskFoothold) (db.TaskFoothold, error)
	ListTaskFootholds(taskID int64) ([]db.TaskFoothold, error)
	UpdateTaskFootholdState(taskID int64, pivotName string, epoch int64, state, healthNote string) (bool, error)
	SupersedeTaskFootholdsForAsset(taskID, assetID int64, exceptPivot, fingerprint string) (int64, error)
	AppendFootholdProbedCIDR(taskID int64, pivotName string, epoch int64, cidrStr string) error
}

// guardRef returns the wired outbound gate, falling back to the pivot manager's.
func (t *ToolSet) guardRef() *egress.Guard {
	if t.egress != nil {
		return t.egress
	}
	if t.pivots != nil {
		return t.pivots.Guard()
	}
	return nil
}

// checkEgress applies the outbound policy for the selected session.
func (t *ToolSet) checkEgress(pivotName, host string, port int, rawURL string) error {
	guard := t.guardRef()
	if guard == nil {
		return fmt.Errorf("出站保护未配置，已拒绝连接 %s:%d", host, port)
	}
	req := egress.CheckRequest{
		TaskID:             t.taskID,
		Host:               host,
		Port:               port,
		RawURL:             rawURL,
		AutoPivotScope:     t.autoPivotScope,
		PivotCloudMetadata: t.pivotCloudMetadata,
	}
	if pivotName != "" {
		req.Mode = egress.ModePivot
		req.PivotName = pivotName
		if t.pivots != nil {
			if s, ok := t.pivots.Get(pivotName); ok {
				req.PivotEpoch = s.StartedAt.UnixNano()
			}
		}
	} else {
		req.Mode = egress.ModeDirect
	}
	if decision := guard.Check(req); !decision.Allowed {
		return fmt.Errorf("出站检查拒绝 %s:%d：%s", host, port, decision.Reason)
	}
	return nil
}

// pivotInstanceEpoch returns the StartedAt epoch of the live named session, or
// zero when no session is open. Asset registration uses it to bind records to
// the exact foothold instance instead of a same-name older ledger row.
func (t *ToolSet) pivotInstanceEpoch(name string) int64 {
	name = strings.TrimSpace(name)
	if t.pivots == nil || name == "" {
		return 0
	}
	sess, ok := t.pivots.Get(name)
	if !ok || sess == nil {
		return 0
	}
	return sess.StartedAt.UnixNano()
}

// pivotSession returns a named session or a tool-facing error.
func (t *ToolSet) pivotSession(name string) (*pivot.Session, error) {
	if t.pivots == nil {
		return nil, fmt.Errorf("跳板管理器未配置（pivot 不可用）")
	}
	sess, ok := t.pivots.Get(strings.TrimSpace(name))
	if !ok || sess == nil {
		return nil, fmt.Errorf("跳板 %q 不存在（先用 pivot_open 或 pivot_list 查看）", name)
	}
	return sess, nil
}

// dialTarget dials through the named pivot when set, otherwise directly. The
// caller must have passed checkEgress first.
func (t *ToolSet) dialTarget(ctx context.Context, pivotName, network, addr string) (net.Conn, error) {
	pivotName = strings.TrimSpace(pivotName)
	if pivotName == "" {
		d := net.Dialer{Timeout: 10 * time.Second}
		return d.DialContext(ctx, network, addr)
	}
	sess, err := t.pivotSession(pivotName)
	if err != nil {
		return nil, err
	}
	driver := sess.Driver()
	if driver == nil {
		return nil, fmt.Errorf("跳板 %q 没有可用通道", pivotName)
	}
	return driver.DialContext(ctx, network, addr)
}

// hostPort validates and normalizes a host/port pair.
func hostPort(host string, port, fallback int) (string, int, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", 0, fmt.Errorf("host 不能为空")
	}
	if port == 0 {
		port = fallback
	}
	if port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("port 必须在 1-65535 之间")
	}
	return host, port, nil
}

// openVerifiedBridge opens one HTTP bridge mode and proves the tunnel carries
// bytes. A failed attempt is closed before returning so no session survives.
func (t *ToolSet) openVerifiedBridge(ctx context.Context, base pivot.Spec, bridgeMode, verifyTarget string, auth pivot.Auth) (*pivot.Session, error) {
	mode := strings.ToLower(strings.TrimSpace(bridgeMode))
	if mode == "" || mode == pivot.BridgeModeAuto {
		var failures []string
		for _, candidate := range []string{pivot.BridgeModeFull, pivot.BridgeModeHalf, pivot.BridgeModeOneshot} {
			sess, err := t.openVerifiedBridge(ctx, base, candidate, verifyTarget, auth)
			if err == nil {
				return sess, nil
			}
			failures = append(failures, err.Error())
		}
		return nil, fmt.Errorf("http_bridge 自动协商失败：%s", strings.Join(failures, "；"))
	}
	spec := base
	spec.Mode, spec.BridgeMode = pivot.ModeHTTPBridge, mode
	sess, err := t.pivots.OpenWithAuth(ctx, spec, auth)
	if err != nil {
		return nil, err
	}
	if err := pivot.VerifyTunnel(ctx, sess, verifyTarget, pivot.DefaultVerifyTimeout); err != nil {
		_, _ = t.pivots.Close(sess.Name)
		return nil, fmt.Errorf("%s 模式验证失败：%w", mode, err)
	}
	return sess, nil
}

// bridgeEgressTarget returns the host and port the host dials to reach the
// bridge endpoint. The bridge URL is the only destination named by an HTTP
// bridge, so it must be checked by the same outbound gate as every other dial.
func bridgeEgressTarget(bridgeURL string) (string, int, error) {
	u, err := url.Parse(strings.TrimSpace(bridgeURL))
	if err != nil || u.Hostname() == "" {
		return "", 0, fmt.Errorf("bridge_url 无效：%q", bridgeURL)
	}
	port := 0
	if raw := u.Port(); raw != "" {
		port, err = strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("bridge_url 端口无效：%q", raw)
		}
	} else if strings.EqualFold(u.Scheme, "https") {
		port = 443
	} else {
		port = 80
	}
	return u.Hostname(), port, nil
}

// defaultVerifyTarget picks the target-side loopback port that serves the bridge.
// The bridge URL path is reachable on the same web server, so verifying that
// port proves the tunnel without guessing an application port.
func defaultVerifyTarget(bridgeURL string) string {
	const fallback = "127.0.0.1:80"
	u, err := url.Parse(strings.TrimSpace(bridgeURL))
	if err != nil || u.Host == "" {
		return fallback
	}
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort("127.0.0.1", port)
}

func pivotSessionCapabilities(sess *pivot.Session) pivot.DriverCapabilities {
	if sess == nil {
		return pivot.DriverCapabilities{}
	}
	if reporter, ok := sess.Driver().(pivot.CapabilityReporter); ok {
		return reporter.Capabilities()
	}
	return pivot.DriverCapabilities{
		HealthStatus:      sess.HealthStatus,
		TransportMode:     sess.TransportMode,
		SupportsStreaming: sess.SupportsStreaming,
		HealthDetail:      sess.HealthDetail,
	}
}

// recordPivotFoothold persists the task_footholds row for an opened session.
func (t *ToolSet) recordPivotFoothold(sess *pivot.Session, assetID int64, privilege, targetHint string) error {
	if t.footholds == nil || t.taskID <= 0 || assetID <= 0 || sess == nil {
		return nil
	}
	if strings.TrimSpace(privilege) == "" {
		privilege = "user"
	}
	in := dbTaskFoothold(t.taskID, assetID, sess, privilege, targetHint)
	if in.EntryFingerprint != "" {
		if _, err := t.footholds.SupersedeTaskFootholdsForAsset(t.taskID, assetID, sess.Name, in.EntryFingerprint); err != nil {
			log.Printf("[egress] 立足点归档失败 task_id=%d asset_id=%d", t.taskID, assetID)
			return err
		}
	}
	if _, err := t.footholds.UpsertTaskFoothold(in); err != nil {
		log.Printf("[egress] 台账写入失败 task_id=%d session_id=%d", t.taskID, sess.ID)
		return err
	}
	return nil
}

func dbTaskFoothold(taskID, assetID int64, sess *pivot.Session, privilege, note string) db.TaskFoothold {
	kind := sess.Mode
	switch sess.Mode {
	case pivot.ModeHTTPBridge:
		kind = "webshell"
	case pivot.ModePortForward:
		kind = "rce_shell"
	}
	fingerprint := strings.TrimSpace(sess.EntryFingerprint)
	if fingerprint == "" {
		fingerprint = strings.TrimSpace(sess.Mode + "|" + sess.TransportMode + "|" + note)
	}
	return db.TaskFoothold{
		TaskID: taskID, AssetID: assetID, Kind: kind, Privilege: privilege,
		PivotName: sess.Name, State: "active", HealthNote: note,
		InstanceEpoch: sess.StartedAt.UnixNano(), EntryFingerprint: fingerprint,
	}
}

// sessionSummary is the model-facing session snapshot. The socks5 token is
// included only through pivot_env, never in listings.
func sessionSummary(s pivot.Session, footholds []db.TaskFoothold) map[string]any {
	m := map[string]any{
		"name":               s.Name,
		"mode":               s.Mode,
		"index":              s.Index,
		"healthy":            s.Healthy,
		"rtt_ms":             s.RTT.Milliseconds(),
		"started_at":         s.StartedAt.UTC().Format(time.RFC3339),
		"health_status":      s.HealthStatus,
		"transport_mode":     s.TransportMode,
		"supports_streaming": s.SupportsStreaming,
		"health_detail":      s.HealthDetail,
	}
	for _, f := range footholds {
		if f.PivotName == s.Name {
			m["foothold_id"] = f.ID
			m["asset_id"] = f.AssetID
			m["state"] = f.State
			m["health_note"] = f.HealthNote
			m["reachable_cidrs"] = internalNICCIDRs(f.InternalNICs)
			break
		}
	}
	return m
}

func internalNICCIDRs(nics []db.InternalNIC) []string {
	out := make([]string, 0, len(nics))
	for _, nic := range nics {
		if c := strings.TrimSpace(nic.CIDR); c != "" {
			out = append(out, c)
		}
	}
	return out
}

func (t *ToolSet) pivotOpen() actool.CoreTool {
	return writeTool("pivot_open",
		"建立一个任务级跳板会话（ssh / http_bridge / port_forward），随后 pivot_env 给出外部 CLI 的 socks5h 地址，net_probe / ssh_exec / db_inspect / tcp_send / http_request / python_exec 可传 pivot 复用同一出口。凭据只按 credential_id 从任务账本解密；指定 asset_id 时同步登记 task_footholds。",
		obj(map[string]any{
			"name":          str("跳板名称，任务内唯一"),
			"mode":          map[string]any{"type": "string", "enum": []string{pivot.ModeAuto, pivot.ModeSSH, pivot.ModeHTTPBridge, pivot.ModePortForward}, "description": "通道类型；auto 按可用输入依次尝试 ssh、http_bridge、port_forward"},
			"via_pivot":     str("上级跳板名称（多级内网时填写）"),
			"host":          str("跳板主机或端口转发目标"),
			"port":          intp("跳板端口"),
			"user":          str("SSH 用户名"),
			"credential_id": idp("任务账本中的凭据 id（密码或私钥）"),
			"asset_id":      idp("该跳板对应的资产 id；填写后登记 task_footholds"),
			"privilege":     str("立足点权限，默认 user"),
			"bridge_url":    str("HTTP 桥接地址（mode=http_bridge）"),
			"bridge_token":  str("桥接令牌（mode=http_bridge）"),
			"bridge_lang":   str("桥接语言：php/jsp/aspx/node/python"),
			"bridge_mode":   map[string]any{"type": "string", "enum": []string{pivot.BridgeModeAuto, pivot.BridgeModeFull, pivot.BridgeModeHalf, pivot.BridgeModeOneshot}, "description": "桥接传输模式；auto 按 full→half→oneshot 协商（未指定时同 auto），oneshot 仅 php 模板、HTTP 与短探测；half 为半双工有状态通道"},
			"verify_target": str("会话建立后的隧道验证目标 host:port，默认 127.0.0.1:80"),
			"target_hint":   str("目标侧提示，用于选择回连地址与登记说明"),
		}, "name", "mode"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.pivots == nil {
				return actool.Errorf("pivot_open 需要跳板管理器；当前运行未配置"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("pivot_open 需要任务上下文"), nil
			}
			var a struct {
				Name         string `json:"name"`
				Mode         string `json:"mode"`
				ViaPivot     string `json:"via_pivot"`
				Host         string `json:"host"`
				Port         int    `json:"port"`
				User         string `json:"user"`
				CredentialID int64  `json:"credential_id"`
				AssetID      int64  `json:"asset_id"`
				Privilege    string `json:"privilege"`
				BridgeURL    string `json:"bridge_url"`
				BridgeToken  string `json:"bridge_token"`
				BridgeLang   string `json:"bridge_lang"`
				BridgeMode   string `json:"bridge_mode"`
				VerifyTarget string `json:"verify_target"`
				TargetHint   string `json:"target_hint"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("pivot_open 参数不是合法 JSON：" + err.Error()), nil
			}
			name := strings.TrimSpace(a.Name)
			if name == "" {
				return actool.Errorf("name 不能为空"), nil
			}
			mode := strings.TrimSpace(a.Mode)
			host := strings.TrimSpace(a.Host)
			port := a.Port
			verifyTarget := strings.TrimSpace(a.VerifyTarget)
			if verifyTarget == "" {
				verifyTarget = defaultVerifyTarget(a.BridgeURL)
			}
			auth := pivot.Auth{}
			if a.CredentialID > 0 {
				if t.creds == nil {
					return actool.Errorf("读取凭据需要任务凭据服务；当前运行未配置"), nil
				}
				secret, _, err := t.creds.Decrypt(t.taskID, a.CredentialID)
				if err != nil {
					return actool.Errorf("解密凭据失败：" + err.Error()), nil
				}
				if strings.HasPrefix(strings.TrimSpace(secret), "-----BEGIN") {
					auth.PrivateKey = []byte(secret)
				} else {
					auth.Password = secret
				}
			}
			base := pivot.Spec{
				Name: name, ViaPivot: strings.TrimSpace(a.ViaPivot),
				User: strings.TrimSpace(a.User), BridgeURL: strings.TrimSpace(a.BridgeURL),
				BridgeToken: a.BridgeToken, BridgeLang: a.BridgeLang,
				TargetHint: a.TargetHint,
			}
			finish := func(sess *pivot.Session) (actool.Result, error) {
				if err := t.recordPivotFoothold(sess, a.AssetID, a.Privilege, a.TargetHint); err != nil {
					_, _ = t.pivots.Close(sess.Name)
					return actool.Errorf("台账写入失败，未保留会话"), nil
				}
				caps := pivotSessionCapabilities(sess)
				capabilities := []string{"http", "probe"}
				if caps.SupportsStreaming != nil && *caps.SupportsStreaming {
					capabilities = []string{"tcp_stream", "http", "probe"}
				}
				return jsonResult(map[string]any{
					"pivot_id":           sess.ID,
					"name":               sess.Name,
					"index":              sess.Index,
					"healthy":            sess.Healthy,
					"rtt_ms":             sess.RTT.Milliseconds(),
					"capabilities":       capabilities,
					"health_status":      caps.HealthStatus,
					"transport_mode":     caps.TransportMode,
					"supports_streaming": caps.SupportsStreaming,
					"health_detail":      caps.HealthDetail,
					"note":               "内部 Go 工具传 pivot=" + sess.Name + "；外部 CLI 用 pivot_env 取 socks5h 地址",
				})
			}
			open := func(spec pivot.Spec) (*pivot.Session, error) {
				return t.pivots.OpenWithAuth(ctx, spec, auth)
			}

			switch mode {
			case pivot.ModeAuto:
				var failures []string
				if a.CredentialID > 0 && host != "" {
					h, p, err := hostPort(host, port, 22)
					if err != nil {
						failures = append(failures, "ssh: "+err.Error())
					} else if checkErr := t.checkEgress(base.ViaPivot, h, p, ""); checkErr != nil {
						failures = append(failures, "ssh: "+checkErr.Error())
					} else {
						spec := base
						spec.Mode, spec.Host, spec.Port = pivot.ModeSSH, h, p
						sess, err := open(spec)
						if err == nil {
							return finish(sess)
						}
						failures = append(failures, "ssh: "+err.Error())
					}
				}
				if base.BridgeURL != "" {
					bh, bp, berr := bridgeEgressTarget(base.BridgeURL)
					if berr != nil {
						failures = append(failures, "http_bridge: "+berr.Error())
					} else if checkErr := t.checkEgress(base.ViaPivot, bh, bp, base.BridgeURL); checkErr != nil {
						failures = append(failures, "http_bridge: "+checkErr.Error())
					} else if sess, err := t.openVerifiedBridge(ctx, base, a.BridgeMode, verifyTarget, auth); err == nil {
						return finish(sess)
					} else {
						failures = append(failures, err.Error())
					}
				}
				if host != "" && port > 0 {
					h, p, err := hostPort(host, port, 0)
					if err != nil {
						failures = append(failures, "port_forward: "+err.Error())
					} else if checkErr := t.checkEgress(base.ViaPivot, h, p, ""); checkErr != nil {
						failures = append(failures, "port_forward: "+checkErr.Error())
					} else {
						spec := base
						spec.Mode, spec.Host, spec.Port = pivot.ModePortForward, h, p
						sess, err := open(spec)
						if err == nil {
							return finish(sess)
						}
						failures = append(failures, "port_forward: "+err.Error())
					}
				}
				if len(failures) == 0 {
					return actool.Errorf("auto 模式没有可用输入：需要 credential_id+host、bridge_url 或 host+port"), nil
				}
				return actool.Errorf("自动建立跳板失败：" + strings.Join(failures, "；")), nil
			case pivot.ModeSSH, pivot.ModePortForward:
				var err error
				host, port, err = hostPort(host, port, map[bool]int{true: 22}[mode == pivot.ModeSSH])
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := t.checkEgress(base.ViaPivot, host, port, ""); err != nil {
					return actool.Errorf("pivot_open 被出站检查拒绝：" + err.Error()), nil
				}
				spec := base
				spec.Mode, spec.Host, spec.Port = mode, host, port
				sess, err := open(spec)
				if err != nil {
					return actool.Errorf("建立跳板失败：" + err.Error()), nil
				}
				return finish(sess)
			case pivot.ModeHTTPBridge:
				bh, bp, err := bridgeEgressTarget(base.BridgeURL)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := t.checkEgress(base.ViaPivot, bh, bp, base.BridgeURL); err != nil {
					return actool.Errorf("pivot_open 被出站检查拒绝：" + err.Error()), nil
				}
				sess, err := t.openVerifiedBridge(ctx, base, a.BridgeMode, verifyTarget, auth)
				if err != nil {
					return actool.Errorf("建立跳板失败：" + err.Error()), nil
				}
				return finish(sess)
			default:
				if err := t.checkEgress(base.ViaPivot, host, port, ""); err != nil {
					return actool.Errorf("pivot_open 被出站检查拒绝：" + err.Error()), nil
				}
				spec := base
				spec.Mode, spec.Host, spec.Port = mode, host, port
				sess, err := open(spec)
				if err != nil {
					return actool.Errorf("建立跳板失败：" + err.Error()), nil
				}
				return finish(sess)
			}
		})
}

func (t *ToolSet) pivotList() actool.CoreTool {
	return readTool("pivot_list",
		"列出当前任务的跳板会话、模式、健康、RTT、创建时间，以及 task_footholds 中登记的立足点状态与可达网段。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if t.pivots == nil {
				return actool.Errorf("pivot_list 需要跳板管理器；当前运行未配置"), nil
			}
			var footholds []db.TaskFoothold
			if t.footholds != nil && t.taskID > 0 {
				footholds, _ = t.footholds.ListTaskFootholds(t.taskID)
			}
			sessions := t.pivots.List()
			out := make([]map[string]any, 0, len(sessions))
			for _, s := range sessions {
				out = append(out, sessionSummary(s, footholds))
			}
			return jsonResult(map[string]any{"pivots": out, "footholds": t.footholdSummariesWithCapabilities(footholds)})
		})
}

func (t *ToolSet) pivotClose() actool.CoreTool {
	return writeTool("pivot_close",
		"关闭指定跳板会话并返回连接统计；task_footholds 对应立足点标记为 lost，避免后续意图继续绑定失效通道。",
		obj(map[string]any{"name": str("要关闭的跳板名称")}, "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.pivots == nil {
				return actool.Errorf("pivot_close 需要跳板管理器；当前运行未配置"), nil
			}
			var a struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("pivot_close 参数不是合法 JSON：" + err.Error()), nil
			}
			name := strings.TrimSpace(a.Name)
			if name == "" {
				return actool.Errorf("name 不能为空"), nil
			}
			stats, err := t.pivots.Close(name)
			if err == nil {
				return jsonResult(map[string]any{"closed": name, "stats": stats})
			}
			if !errors.Is(err, pivot.ErrSessionNotFound) || t.footholds == nil || t.taskID <= 0 {
				return actool.Errorf(err.Error()), nil
			}
			rows, loadErr := t.footholds.ListTaskFootholds(t.taskID)
			if loadErr != nil {
				return actool.Errorf("读取立足点状态失败"), nil
			}
			// If the name was reopened while reading the ledger, leave its new
			// session alone. Subsequent writes can only touch epochs read above.
			if _, exists := t.pivots.Get(name); exists {
				return actool.Errorf("同名跳板已重新建立，未关闭新会话"), nil
			}
			found := false
			for _, row := range rows {
				if row.PivotName != name {
					continue
				}
				found = true
				if row.State == "active" || row.State == "degraded" {
					if _, err := t.footholds.UpdateTaskFootholdState(t.taskID, name, row.InstanceEpoch, "lost", "会话已回收"); err != nil {
						return actool.Errorf("转发会话已关闭，但立足点状态写入失败"), nil
					}
				}
			}
			if found {
				return jsonResult(map[string]any{"closed": name, "already_closed": true})
			}
			return actool.Errorf(err.Error()), nil
		})
}

func (t *ToolSet) pivotBridge() actool.CoreTool {
	return writeTool("pivot_bridge",
		"生成到期限定的 HTTP 桥接模板（php/jsp/aspx/node/python），写入任务共享 scripts 目录并返回部署说明。令牌只存在于生成文件中，不回显到工具输出与活动记录。",
		obj(map[string]any{
			"lang": str("桥接语言：php/jsp/aspx/node/python"),
			"mode": map[string]any{"type": "string", "enum": []string{pivot.BridgeModeFull, pivot.BridgeModeHalf, pivot.BridgeModeOneshot}, "description": "桥接模式：full、half 或 oneshot，默认 full"},
			"path": str("目标侧部署路径（可选）"),
		}, "lang"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Lang string `json:"lang"`
				Mode string `json:"mode"`
				Path string `json:"path"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("pivot_bridge 参数不是合法 JSON：" + err.Error()), nil
			}
			bridge, err := pivot.GenerateBridge(pivot.BridgeOptions{
				Lang: a.Lang, Mode: a.Mode, URLPath: a.Path,
				Expires: time.Now().Add(24 * time.Hour),
			})
			if err != nil {
				return actool.Errorf("生成桥接模板失败：" + err.Error()), nil
			}
			out := map[string]any{
				"lang":        bridge.Lang,
				"mode":        bridge.Mode,
				"file_name":   bridge.FileName,
				"path":        bridge.Path,
				"header_name": bridge.HeaderName,
				"expires_at":  bridge.ExpiresAt.UTC().Format(time.RFC3339),
				"deploy":      "把生成文件上传到目标可访问的 Web 目录，用 bridge_url=" + bridge.Path + " 建立 pivot_open。模板到期自动失效；任务结束后由操作员清理目标侧文件。",
			}
			if root := t.taskRoot(); root != "" {
				dir := filepath.Join(root, "shared", "scripts")
				if mkErr := os.MkdirAll(dir, 0o700); mkErr == nil {
					file := filepath.Join(dir, bridge.FileName)
					if writeErr := os.WriteFile(file, bridge.Content, 0o600); writeErr == nil {
						out["bridge_file"] = file
					} else {
						out["write_error"] = writeErr.Error()
					}
				}
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) pivotEnv() actool.CoreTool {
	return readTool("pivot_env",
		"返回外部 CLI 使用的 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY（socks5h，域名由跳板远端解析）与 NO_PROXY 保护集。",
		obj(map[string]any{"name": str("跳板名称")}, "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("pivot_env 参数不是合法 JSON：" + err.Error()), nil
			}
			sess, err := t.pivotSession(a.Name)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			proxy := sess.ExternalProxyURL()
			return jsonResult(map[string]any{
				"HTTP_PROXY":   proxy,
				"HTTPS_PROXY":  proxy,
				"ALL_PROXY":    proxy,
				"NO_PROXY":     "localhost,127.0.0.1,::1",
				"local_socks5": sess.InternalProxyURL(),
			})
		})
}

func (t *ToolSet) footholdReport() actool.CoreTool {
	return writeTool("foothold_report",
		"记录立足点接口、网关和报告中的地址观测。报告不改变任务授权，也不将观测标为运行时已核验。",
		obj(map[string]any{
			"pivot":             str("立足点名称（pivot_open 的 name）"),
			"self_ips":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "本机接口 IPv4/IPv6 地址"},
			"gateway_ips":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "默认路由网关地址"},
			"interface_cidrs":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "接口配置中的 CIDR（仅描述配置，不代表整段可达）"},
			"probed_cidrs":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "报告中的单个响应地址（IPv4 /32 或 IPv6 /128）；不用于授权判定"},
			"note":              str("可选说明，写入 health_note"),
			"entry_fingerprint": str("可选；用于核对报告与当前台账的入口身份是否一致"),
		}, "pivot"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.footholds == nil || t.taskID <= 0 {
				return actool.Errorf("foothold_report 需要任务立足点台账；当前运行未配置"), nil
			}
			var a struct {
				Pivot            string   `json:"pivot"`
				SelfIPs          []string `json:"self_ips"`
				GatewayIPs       []string `json:"gateway_ips"`
				InterfaceCIDRs   []string `json:"interface_cidrs"`
				ProbedCIDRs      []string `json:"probed_cidrs"`
				EntryFingerprint string   `json:"entry_fingerprint"`
				Note             string   `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("foothold_report 参数不是合法 JSON：" + err.Error()), nil
			}
			pivot := strings.TrimSpace(a.Pivot)
			if pivot == "" {
				return actool.Errorf("pivot 不能为空"), nil
			}
			rows, err := t.footholds.ListTaskFootholds(t.taskID)
			if err != nil {
				return actool.Errorf("读取立足点失败：" + err.Error()), nil
			}
			sessionEpoch := int64(0)
			if t.pivots != nil {
				session, ok := t.pivots.Get(pivot)
				if !ok || session == nil {
					return actool.Errorf("立足点实例已变更，未写入观测"), nil
				}
				sessionEpoch = session.StartedAt.UnixNano()
			}
			var existing *db.TaskFoothold
			for i := range rows {
				if rows[i].PivotName != pivot || rows[i].State != "active" {
					continue
				}
				if sessionEpoch > 0 && rows[i].InstanceEpoch != sessionEpoch {
					continue
				}
				existing = &rows[i]
			}
			if existing == nil {
				return actool.Errorf(fmt.Sprintf("立足点 %q 在当前任务中没有有效台账", pivot)), nil
			}
			if sessionEpoch > 0 && sessionEpoch != existing.InstanceEpoch {
				return actool.Errorf("立足点实例已变更，未写入观测"), nil
			}
			if fingerprint := strings.TrimSpace(a.EntryFingerprint); fingerprint != "" && fingerprint != existing.EntryFingerprint {
				return actool.Errorf("入口身份与当前台账不一致，未写入观测"), nil
			}
			nics := make([]db.InternalNIC, 0, len(a.InterfaceCIDRs)+len(a.ProbedCIDRs))
			for _, cidr := range a.InterfaceCIDRs {
				cidr = strings.TrimSpace(cidr)
				if cidr == "" {
					continue
				}
				nics = append(nics, db.InternalNIC{CIDR: cidr, Source: "interface"})
			}
			probed := 0
			for _, cidr := range a.ProbedCIDRs {
				cidr = strings.TrimSpace(cidr)
				if cidr == "" {
					continue
				}
				if ip := net.ParseIP(cidr); ip != nil {
					if ip.To4() != nil {
						cidr = ip.String() + "/32"
					} else {
						cidr = ip.String() + "/128"
					}
				}
				nics = append(nics, db.InternalNIC{CIDR: cidr, Source: "probed"})
				probed++
			}
			updated, err := t.footholds.UpsertTaskFoothold(db.TaskFoothold{
				ID: existing.ID, TaskID: t.taskID, AssetID: existing.AssetID, Kind: existing.Kind,
				Privilege: existing.Privilege, PivotName: pivot,
				HealthNote: strings.TrimSpace(a.Note), SelfIPs: a.SelfIPs,
				GatewayIPs: a.GatewayIPs, InternalNICs: nics,
				InstanceEpoch: existing.InstanceEpoch,
			})
			if err != nil {
				return actool.Errorf("写入立足点首检失败：" + err.Error()), nil
			}
			gateways := 0
			if t.as != nil && len(a.GatewayIPs) > 0 {
				epoch := sessionEpoch
				if epoch <= 0 {
					epoch = existing.InstanceEpoch
				}
				zone, via, viaFoothold := t.footholdZone(pivot, epoch)
				for _, gateway := range a.GatewayIPs {
					gateway = strings.TrimSpace(gateway)
					if gateway == "" {
						continue
					}
					if _, err := t.as.UpsertIP(db.UpsertIPReq{
						IP: gateway, TaskID: t.taskID, NetworkZone: zone,
						ViaAssetID: via, ViaFootholdID: viaFoothold,
					}); err != nil {
						return actool.Errorf("登记网关资产失败：" + err.Error()), nil
					}
				}
				n, err := t.as.MarkNetworkRole(t.taskID, a.GatewayIPs, "gateway")
				if err != nil {
					return actool.Errorf("标记网关资产失败：" + err.Error()), nil
				}
				gateways = int(n)
			}
			return jsonResult(map[string]any{
				"pivot": pivot, "self_ips": updated.SelfIPs, "gateway_ips": updated.GatewayIPs,
				"gateway_assets_tagged": gateways, "probed_cidrs": probed,
				"observed_cidrs": internalNICCIDRs(updated.InternalNICs),
				"note":           "报告中的地址不会改变出站授权。",
			})
		})
}

// IntranetTools returns the new single-round intranet capability set. None of
// these are bound by default outside worker/pentest; AllDomainTools includes them
// so the server registry and the nil-store invariant cover every one.
func (t *ToolSet) IntranetTools() []actool.CoreTool {
	tools := []actool.CoreTool{
		t.pivotOpen(), t.pivotList(), t.pivotClose(), t.pivotBridge(), t.pivotEnv(), t.footholdReport(),
		t.netContext(), t.netProbe(),
		t.sshExec(),
		t.dbInspect(),
		t.tcpSend(),
		t.listenerStart(), t.listenerSessions(), t.listenerStop(),
		t.credentialList(), t.credentialAdd(), t.sessionLogin(), t.credentialVerify(),
	}
	return tools
}
