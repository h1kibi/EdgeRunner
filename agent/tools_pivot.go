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
	RegisterTaskFoothold(in db.TaskFoothold) (db.TaskFoothold, error)
	ListTaskFootholds(taskID int64) ([]db.TaskFoothold, error)
	UpdateTaskFootholdState(taskID int64, pivotName string, epoch int64, state, healthNote string) (bool, error)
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

// applyEgress resolves the destination, checks every address, waits for the
// task's pacing slot, and re-checks the same addresses after a wait. It returns
// the addresses the caller may dial.
func (t *ToolSet) applyEgress(ctx context.Context, req egress.CheckRequest, host string, port int) ([]net.IP, error) {
	guard := t.guardRef()
	if guard == nil {
		return nil, fmt.Errorf("出站保护未配置，已拒绝连接 %s:%d", host, port)
	}
	req.TaskID = t.taskID
	req.AutoPivotScope = t.autoPivotScope
	req.PivotCloudMetadata = t.pivotCloudMetadata
	decision, resolved := guard.ResolveAndCheck(ctx, req)
	if !decision.Allowed {
		return nil, fmt.Errorf("出站检查拒绝 %s:%d：%s", host, port, decision.Reason)
	}
	// Re-check exactly the addresses this decision approved: a second DNS lookup
	// after the wait could return a different, unauthorized address.
	req.ResolvedIPs = resolved
	paced, err := guard.Wait(ctx, t.taskID)
	if err != nil {
		return nil, fmt.Errorf("任务执行速率等待失败：%w", err)
	}
	// The wait can span a policy or rule change; only then is the earlier
	// destination decision re-evaluated.
	if paced {
		if decision := guard.Check(req); !decision.Allowed {
			return nil, fmt.Errorf("限速等待后出站复核拒绝 %s:%d：%s", host, port, decision.Reason)
		}
	}
	return resolved, nil
}

// checkEgress applies the outbound policy for the selected session.
func (t *ToolSet) checkEgress(ctx context.Context, pivotName, host string, port int, rawURL string) error {
	req := egress.CheckRequest{Host: host, Port: port, RawURL: rawURL}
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
	_, err := t.applyEgress(ctx, req, host, port)
	return err
}

// checkedDialAddr resolves and authorizes an entry destination and returns the
// literal address the driver must dial. The session entry keeps its original
// host for identity and host-key checks, but the socket goes to this address.
func (t *ToolSet) checkedDialAddr(ctx context.Context, pivotName, host string, port int, rawURL string) (string, error) {
	req := egress.CheckRequest{Host: host, Port: port, RawURL: rawURL}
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
	ips, err := t.applyEgress(ctx, req, host, port)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("目标 %s:%d 没有可拨号地址", host, port)
	}
	return net.JoinHostPort(ips[0].String(), strconv.Itoa(port)), nil
}

// checkSessionEgress re-checks a tunnel destination with the live session's
// name and epoch. Verification runs after the session exists, so auto pivot
// scope can load the observations that belong to this instance instead of
// rejecting the target against a zero epoch that names no session.
func (t *ToolSet) checkSessionEgress(ctx context.Context, sess *pivot.Session, host string, port int, rawURL string, platformDefault bool) ([]net.IP, error) {
	if sess == nil {
		return nil, fmt.Errorf("验证通道失败：会话为空")
	}
	guard := t.guardRef()
	if guard == nil {
		return nil, fmt.Errorf("出站保护未配置，已拒绝连接 %s:%d", host, port)
	}
	ips, err := guard.ResolveHost(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("解析验证目标 %s 失败：%w", host, err)
	}
	req := egress.CheckRequest{
		Mode:               egress.ModePivot,
		TaskID:             t.taskID,
		Host:               host,
		Port:               port,
		RawURL:             rawURL,
		AutoPivotScope:     t.autoPivotScope,
		PivotCloudMetadata: t.pivotCloudMetadata,
		PivotName:          sess.Name,
		PivotEpoch:         sess.StartedAt.UnixNano(),
		ResolvedIPs:        ips,
		// Verification is one bounded handshake. The reachability observation
		// scope is what the handshake establishes, so requiring a prior
		// observation for this single dial would reject every fresh session;
		// the task envelope, rules, host protections and pacing still apply.
		AllowBoundedProbe: true,
	}
	// Only the default bridge verification target may use the platform's
	// loopback exception: it is the endpoint the platform opened. An explicit
	// verify_target, loopback included, still passes the task's rules. The
	// exception skips only the operator allow list: task block rules still load
	// and are enforced against the loopback address.
	if platformDefault && len(ips) == 1 && ips[0].IsLoopback() {
		req.SkipAllowRules = true
	}
	return t.applyEgress(ctx, req, host, port)
}

// checkedTunnelTargets authorizes the verification target with the live
// session and returns the single literal host:port the tunnel may dial.
// Hostnames are resolved locally so the tunnel never resolves them remotely.
// One address keeps the pacing slot and the verification dial one-to-one.
func (t *ToolSet) checkedTunnelTargets(ctx context.Context, sess *pivot.Session, target string, platformDefault bool) ([]string, error) {
	host, port, err := verifyTargetHostPort(target)
	if err != nil {
		return nil, err
	}
	ips, err := t.checkSessionEgress(ctx, sess, host, port, "", platformDefault)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("验证目标 %s 没有可拨号地址", target)
	}
	return []string{net.JoinHostPort(ips[0].String(), strconv.Itoa(port))}, nil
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

// targetDialError marks a dial failure inside dialTarget. No connection was
// established, so no credential was sent and the attempt budget is refundable.
type targetDialError struct{ err error }

func (e *targetDialError) Error() string { return e.err.Error() }
func (e *targetDialError) Unwrap() error { return e.err }

// failedBeforeAuth reports failures that happened before any credential could
// be sent: dial and DNS failures, local policy refusals and pre-handshake
// pivot/SSH transport errors. Anything else stays conservatively counted.
func failedBeforeAuth(err error) bool {
	if err == nil {
		return false
	}
	var op *net.OpError
	if errors.As(err, &op) && (op.Op == "dial" || op.Op == "lookup" || op.Op == "resolve") {
		return true
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return true
	}
	var target *targetDialError
	if errors.As(err, &target) {
		return true
	}
	var pivotDial *pivot.DialError
	if errors.As(err, &pivotDial) {
		return true
	}
	var sshDial *sshDialError
	return errors.As(err, &sshDial)
}

// dialTarget dials through the named pivot when set, otherwise directly. The
// caller must have passed checkEgress first. The destination is resolved once
// here, every address is checked against the current rules and policy, and the
// connection uses one of those checked addresses so a second DNS answer cannot
// redirect the dial. rawURL keeps exact_url/fuzzy_url rules effective at this
// final check; without it a URL-only allow list would reject every dial that the
// request check had just admitted.
func (t *ToolSet) dialTarget(ctx context.Context, pivotName, network, addr, rawURL string) (conn net.Conn, err error) {
	defer func() {
		if err != nil {
			err = &targetDialError{err: err}
		}
	}()
	pivotName = strings.TrimSpace(pivotName)
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("目标地址无效 %q：%w", addr, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("目标端口无效 %q", portText)
	}
	var sess *pivot.Session
	var driver pivot.Driver
	if pivotName != "" {
		sess, err = t.pivotSession(pivotName)
		if err != nil {
			return nil, err
		}
		driver = sess.Driver()
		if driver == nil {
			return nil, fmt.Errorf("跳板 %q 没有可用通道", pivotName)
		}
	}
	guard := t.guardRef()
	if guard == nil {
		// Fail closed for a task-bound connection: production wires the task guard
		// (server/manager wires m.egressGuard for per-task toolsets and for the
		// task-less domain toolsets), so a nil guard here means a ToolSet that was
		// never initialized. The only remaining caller without a guard is a
		// task-less helper handshake (taskID 0, tests), which carries no task to
		// enforce and is left to the caller.
		if t.taskID > 0 {
			return nil, fmt.Errorf("出站保护未配置，已拒绝连接 %s", addr)
		}
		if driver != nil {
			return driver.DialContext(ctx, network, addr)
		}
		dialer := net.Dialer{Timeout: 10 * time.Second}
		return dialer.DialContext(ctx, network, addr)
	}
	ips, err := guard.ResolveHost(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("解析目标 %s 失败：%w", host, err)
	}
	// The target's name and port were checked earlier. Resolve once here, then
	// reload the task rules so the exact addresses about to be dialed are
	// evaluated against the current block and allow set, not the set that was
	// current when the earlier check ran.
	req := egress.CheckRequest{
		Mode:               egress.ModeDirect,
		TaskID:             t.taskID,
		Host:               host,
		Port:               port,
		RawURL:             rawURL,
		AutoPivotScope:     t.autoPivotScope,
		PivotCloudMetadata: t.pivotCloudMetadata,
		ResolvedIPs:        ips,
	}
	if sess != nil {
		req.Mode = egress.ModePivot
		req.PivotName = sess.Name
		req.PivotEpoch = sess.StartedAt.UnixNano()
	}
	decision, checked := guard.ResolveAndCheck(ctx, req)
	if !decision.Allowed {
		return nil, fmt.Errorf("出站检查拒绝 %s：%s", addr, decision.Reason)
	}
	if len(checked) == 0 {
		checked = ips
	}
	var lastErr error
	for _, ip := range checked {
		target := net.JoinHostPort(ip.String(), portText)
		var conn net.Conn
		if driver != nil {
			conn, lastErr = driver.DialContext(ctx, network, target)
		} else {
			dialer := net.Dialer{Timeout: 10 * time.Second}
			conn, lastErr = dialer.DialContext(ctx, network, target)
		}
		if lastErr == nil {
			return conn, nil
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("目标 %s 没有可拨号地址", addr)
	}
	return nil, lastErr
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
func (t *ToolSet) openVerifiedBridge(ctx context.Context, base pivot.Spec, bridgeMode, verifyTarget string, platformDefault bool, auth pivot.Auth) (*pivot.Session, error) {
	mode := strings.ToLower(strings.TrimSpace(bridgeMode))
	if mode == "" || mode == pivot.BridgeModeAuto {
		var failures []string
		for _, candidate := range []string{pivot.BridgeModeFull, pivot.BridgeModeHalf, pivot.BridgeModeOneshot} {
			sess, err := t.openVerifiedBridge(ctx, base, candidate, verifyTarget, platformDefault, auth)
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
	// The verification dial itself is a new outbound destination. Check it with
	// the session that now exists and pace that dial before it happens.
	targets, err := t.checkedTunnelTargets(ctx, sess, verifyTarget, platformDefault)
	if err != nil {
		_, _ = t.pivots.Close(sess.Name)
		return nil, fmt.Errorf("%s 模式验证目标被拒绝：%w", mode, err)
	}
	if err := pivot.VerifyTunnel(ctx, sess, targets[0], pivot.DefaultVerifyTimeout); err != nil {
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

// verifyTargetHostPort splits the explicit tunnel verification target into the
// destination the policy check and the tunnel dial both use.
func verifyTargetHostPort(target string) (string, int, error) {
	host, port := egress.ExtractHostPort(strings.TrimSpace(target))
	if host == "" || port == 0 {
		return "", 0, fmt.Errorf("verify_target 必须是 host:port：%q", target)
	}
	return host, port, nil
}

// defaultVerifyTarget picks the target-side loopback port that serves the bridge.
// The bridge URL path is reachable on the same web server, so verifying that
// port proves the tunnel without guessing an application port. Verification is
// still checked and paced with the live session; loopback only skips the
// operator allow list because the platform opened that endpoint.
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

// pivotEntry carries the coordinates the session was opened from. asset_id is
// optional: when absent the entry asset is resolved from host or bridge_url.
type pivotEntry struct {
	Host         string
	Port         int
	BridgeURL    string
	ChiselServer string
}

// pivotFootholdOutcome reports whether an entry was bound to the ledger. An
// unresolved entry does not block session establishment; Reason explains it.
type pivotFootholdOutcome struct {
	Registered  bool
	Reason      string
	AssetID     int64
	FootholdID  int64
	NetworkZone string
}

// recordPivotFoothold persists the task_footholds row for an opened session.
// With an explicit asset_id it keeps the historical behavior. Without one it
// resolves and registers the entry host from host or bridge_url.
func (t *ToolSet) recordPivotFoothold(sess *pivot.Session, entry pivotEntry, assetID int64, privilege, targetHint string) (pivotFootholdOutcome, error) {
	var out pivotFootholdOutcome
	if sess == nil {
		return out, nil
	}
	if t.footholds == nil || t.taskID <= 0 {
		out.Reason = "立足点账本未配置"
		return out, nil
	}
	if strings.TrimSpace(privilege) == "" {
		privilege = "user"
	}
	if assetID <= 0 {
		resolved, zone, err := t.ensurePivotEntryAsset(sess, entry)
		if err != nil {
			out.Reason = err.Error()
			return out, nil
		}
		assetID = resolved
		out.NetworkZone = zone
	}
	out.AssetID = assetID
	in := dbTaskFoothold(t.taskID, assetID, sess, privilege, targetHint)
	row, err := t.footholds.RegisterTaskFoothold(in)
	if err != nil {
		log.Printf("[egress] 台账写入失败 task_id=%d session_id=%d", t.taskID, sess.ID)
		return out, err
	}
	out.Registered = true
	out.FootholdID = row.ID
	if out.NetworkZone == "" && t.as != nil {
		if rows, loadErr := t.as.GetByIDs([]int64{assetID}); loadErr == nil && len(rows) == 1 {
			out.NetworkZone = rows[0].NetworkZone
		}
	}
	return out, nil
}

// ensurePivotEntryAsset resolves the session entry to a task asset. A nested
// session binds through its parent's live foothold; a missing parent ledger is
// an explicit refusal instead of a direct-zone guess.
func (t *ToolSet) ensurePivotEntryAsset(sess *pivot.Session, entry pivotEntry) (int64, string, error) {
	if t.as == nil || t.taskID <= 0 {
		return 0, "", fmt.Errorf("资产账本未配置，无法登记跳板入口")
	}
	host := strings.TrimSpace(entry.Host)
	port := entry.Port
	service := ""
	switch sess.Mode {
	case pivot.ModeHTTPBridge, pivot.ModeNeoreg:
		raw := strings.TrimSpace(entry.BridgeURL)
		u, err := url.Parse(raw)
		if err != nil {
			return 0, "", fmt.Errorf("bridge_url 无法解析：%w", err)
		}
		if u.Hostname() == "" {
			return 0, "", fmt.Errorf("bridge_url 缺少主机名，无法登记跳板入口")
		}
		host = u.Hostname()
		if port <= 0 {
			if rawPort := u.Port(); rawPort != "" {
				parsed, perr := strconv.Atoi(rawPort)
				if perr != nil || parsed < 1 || parsed > 65535 {
					return 0, "", fmt.Errorf("bridge_url 端口无效：%s", rawPort)
				}
				port = parsed
			} else {
				port = 80
				if strings.EqualFold(u.Scheme, "https") {
					port = 443
				}
			}
		}
		service = strings.ToLower(u.Scheme)
		if service == "" {
			service = "http"
		}
	case pivot.ModeChisel:
		raw := strings.TrimSpace(entry.ChiselServer)
		parsedHost, parsedPort, err := pivot.ParseChiselServer(raw)
		if err != nil {
			return 0, "", fmt.Errorf("chisel_server 无法解析：%w", err)
		}
		host, port = parsedHost, parsedPort
		u, uerr := url.Parse(raw)
		if uerr == nil {
			service = strings.ToLower(u.Scheme)
		}
		if service == "" {
			service = "http"
		}
	case pivot.ModeSSH:
		if port <= 0 {
			port = 22
		}
		service = "ssh"
	case pivot.ModePortForward:
		if port <= 0 {
			return 0, "", fmt.Errorf("端口转发缺少端口，无法登记跳板入口")
		}
		service = protocolForPort(port)
		if service == "" {
			service = "tcp"
		}
	default:
		if port <= 0 {
			return 0, "", fmt.Errorf("跳板模式 %q 缺少端口，无法登记入口", sess.Mode)
		}
		service = protocolForPort(port)
		if service == "" {
			service = "tcp"
		}
	}
	if host == "" {
		return 0, "", fmt.Errorf("跳板缺少 host 与 bridge_url，无法登记入口资产")
	}
	var zone string
	var viaAssetID, viaFootholdID int64
	if parent := strings.TrimSpace(sess.ViaPivot); parent != "" {
		zone, viaAssetID, viaFootholdID = t.footholdZone(parent, t.pivotInstanceEpoch(parent))
		if zone == "" {
			return 0, "", fmt.Errorf("上级跳板 %q 没有有效的立足点台账，无法确定网络域", parent)
		}
	}
	assetID, err := t.upsertControlAsset(host, port, service, zone, viaAssetID, viaFootholdID)
	if err != nil {
		return 0, "", err
	}
	if zone == "" {
		zone = t.controlAssetZone(host)
	}
	return assetID, zone, nil
}

func dbTaskFoothold(taskID, assetID int64, sess *pivot.Session, privilege, note string) db.TaskFoothold {
	kind := sess.Mode
	switch sess.Mode {
	case pivot.ModeHTTPBridge, pivot.ModeNeoreg:
		kind = "webshell"
	case pivot.ModePortForward, pivot.ModeChisel:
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

// pivotRecoveryAssessment reports whether reopening this pivot name would reuse
// a stale entry instance. It does not block the rebuild; it gives the operator and
// planner the prior state, epoch and last verification so an unsafe recovery is
// visible before the new session is used.
func (t *ToolSet) pivotRecoveryAssessment(name string) map[string]any {
	if t == nil || t.footholds == nil || t.taskID <= 0 || strings.TrimSpace(name) == "" {
		return map[string]any{"prior_instance": false}
	}
	rows, err := t.footholds.ListTaskFootholds(t.taskID)
	if err != nil {
		return map[string]any{"prior_instance": false, "error": truncRunesValue(err.Error(), 200)}
	}
	for i := len(rows) - 1; i >= 0; i-- {
		row := rows[i]
		if !strings.EqualFold(strings.TrimSpace(row.PivotName), strings.TrimSpace(name)) {
			continue
		}
		fresh := row.State == "active" && row.LastVerifiedAt != nil &&
			time.Since(*row.LastVerifiedAt) <= pivotRecoveryFreshFor
		out := map[string]any{
			"prior_instance": true, "state": row.State, "instance_epoch": row.InstanceEpoch,
			"fresh": fresh, "requires_human_confirmation": row.State != "active" || !fresh,
		}
		if row.LastVerifiedAt != nil {
			out["last_verified_at"] = row.LastVerifiedAt.UTC().Format(time.RFC3339)
		}
		if row.HealthNote != "" {
			out["health_note"] = truncRunesValue(row.HealthNote, 200)
		}
		if !fresh {
			out["reason"] = "旧立足点实例未通过新鲜度检查：恢复前需重新验证授权、入口指纹和可达性"
		}
		return out
	}
	return map[string]any{"prior_instance": false}
}

// pivotRecoveryFreshFor bounds a stale prior foothold. A live session is
// normally re-verified by the manager; this window only decides whether an
// active/degraded row that has not been verified recently can be silently
// replaced.
const pivotRecoveryFreshFor = 30 * time.Minute

// latestPivotFoothold returns the newest ledger row for a pivot name. Rows are
// read in id order, so the last match is the current instance. A ledger read
// failure is returned to the caller; an unknown prior instance must not be read
// as "no prior instance".
func (t *ToolSet) latestPivotFoothold(name string) (*db.TaskFoothold, error) {
	if t == nil || t.footholds == nil || t.taskID <= 0 || strings.TrimSpace(name) == "" {
		return nil, nil
	}
	rows, err := t.footholds.ListTaskFootholds(t.taskID)
	if err != nil {
		return nil, err
	}
	for i := len(rows) - 1; i >= 0; i-- {
		if strings.EqualFold(strings.TrimSpace(rows[i].PivotName), strings.TrimSpace(name)) {
			return &rows[i], nil
		}
	}
	return nil, nil
}

// recordPivotRecoveryHandoff writes one need_human fact for a blocked recovery
// and sets the run's hand-off flag. The fact write is best-effort: the gate's
// refusal must stand even when the graph is unavailable. Repeated attempts for
// the same pivot name reuse the existing fact instead of spamming the graph.
func (t *ToolSet) recordPivotRecoveryHandoff(ctx context.Context, name, reason, detail string) int64 {
	if t == nil {
		return 0
	}
	t.writes.HumanNeeded = true
	if t.ts == nil {
		return 0
	}
	marker := "跳板恢复被拒绝：" + strings.TrimSpace(name)
	if facts, err := t.ts.ListNeedHumanFacts(); err == nil {
		for _, fact := range facts {
			if strings.Contains(db.ParseFactPayload(fact.Payload).Summary, marker) {
				return fact.ID
			}
		}
	}
	id, _, err := t.recordOneFact(ctx, factItem{
		Summary:   marker + "（" + reason + "）",
		Detail:    detail,
		FactType:  db.FactTypeObservation,
		NeedHuman: true,
		System:    true,
	}, t.ownerNode)
	if err != nil {
		log.Printf("[pivot] 恢复门禁人工交接事实写入失败 task_id=%d pivot=%s: %v", t.taskID, name, err)
		return 0
	}
	return id
}

// pivotRecoveryRefusal records one need_human handoff and returns the structured
// error result shared by every recovery gate.
func (t *ToolSet) pivotRecoveryRefusal(ctx context.Context, name, reason, detail string, recovery map[string]any) (actool.Result, bool) {
	factID := t.recordPivotRecoveryHandoff(ctx, name, reason, detail)
	out := map[string]any{
		"blocked":                     true,
		"need_human":                  true,
		"requires_human_confirmation": true,
		"reason":                      reason,
		"detail":                      detail,
		"recovery":                    recovery,
		"next_step":                   "人工核对旧入口与授权；先回收旧实例或改用新的 pivot 名称，本次未建立隧道",
	}
	if factID > 0 {
		out["human_fact_id"] = factID
	}
	res, err := jsonResult(out)
	if err != nil {
		return actool.Errorf("跳板恢复被拒绝：" + reason), true
	}
	res.IsError = true
	return res, true
}

// pivotRecoveryBlockedResult refuses a rebuild when the previous active or
// degraded instance is stale. It runs before any credential use or connection,
// so an unverified old entry cannot be silently replaced. The result is an
// error with a structured payload; writes.HumanNeeded parks the intent in
// paused after this run instead of treating the refusal as normal completion.
func (t *ToolSet) pivotRecoveryBlockedResult(ctx context.Context, name string, recovery map[string]any) (actool.Result, bool) {
	// A live session with this name is a duplicate-name request, not a stale
	// recovery. Let the manager report its own conflict instead of asking for a
	// human handoff.
	if t.pivots != nil {
		if _, exists := t.pivots.Get(strings.TrimSpace(name)); exists {
			return actool.Result{}, false
		}
	}
	if recovery == nil {
		// Direct callers get the same assessment as pivot_open: a missing verdict
		// must not turn a retired instance into a silent rebuild, and a ledger read
		// failure must not read as "no prior instance".
		recovery = t.pivotRecoveryAssessment(name)
	}
	if readErr, _ := recovery["error"].(string); strings.TrimSpace(readErr) != "" {
		reason := "无法读取立足点台账，不能确认旧实例是否可安全恢复"
		detail := fmt.Sprintf("pivot=%s\n读取立足点台账失败：%s\n本次未建立隧道。请人工核对目标侧资源与台账可用性后再重试。",
			strings.TrimSpace(name), truncRunesValue(readErr, 300))
		return t.pivotRecoveryRefusal(ctx, name, reason, detail, recovery)
	}
	if prior, _ := recovery["prior_instance"].(bool); !prior {
		return actool.Result{}, false
	}
	// The assessment is the single decision source: any prior instance it marks
	// for human confirmation is blocked here, including retired
	// (expired/lost/superseded) and degraded rows. Only an active, fresh instance
	// may be replaced without a hand-off.
	if requires, _ := recovery["requires_human_confirmation"].(bool); !requires {
		return actool.Result{}, false
	}
	state, _ := recovery["state"].(string)
	reason := "旧立足点实例需要人工确认，恢复前需核对授权、入口与可达性"
	if strings.TrimSpace(state) != "" && state != "active" {
		reason = "旧立足点实例状态为 " + state + "，恢复前需人工核对授权、入口与可达性"
	}
	detail := fmt.Sprintf("pivot=%s state=%s epoch=%v last_verified_at=%v fresh=%v\n评估判定为需要人工确认；本次未建立隧道。请人工核对目标侧资源后，先 pivot_close 回收旧实例（或确认旧通道已 cleaned），再用同一名称重试；确属新入口时使用新的 pivot 名称。",
		strings.TrimSpace(name), state, recovery["instance_epoch"], recovery["last_verified_at"], recovery["fresh"])
	if note, _ := recovery["health_note"].(string); strings.TrimSpace(note) != "" {
		detail += "\n健康说明：" + note
	}
	return t.pivotRecoveryRefusal(ctx, name, reason, detail, recovery)
}

// pivotEntryChangedResult detects a rebuilt entry behind an existing active or
// degraded instance after the new session exists. The driver fingerprint covers
// bridge URL/token/body for HTTP and host/port/user for SSH, so a changed entry
// cannot inherit the previous instance's observations. The caller closes the
// just-opened session.
func (t *ToolSet) pivotEntryChangedResult(ctx context.Context, sess *pivot.Session, recovery map[string]any) (actool.Result, bool) {
	if sess == nil {
		return actool.Result{}, false
	}
	row, err := t.latestPivotFoothold(sess.Name)
	if err != nil {
		reason := "无法读取立足点台账，不能确认入口身份"
		detail := fmt.Sprintf("pivot=%s\n读取立足点台账失败：%s\n本次新会话已关闭，未用于任何目标访问。请人工核对台账与目标侧资源后重试。",
			sess.Name, truncRunesValue(err.Error(), 300))
		return t.pivotRecoveryRefusal(ctx, sess.Name, reason, detail, recovery)
	}
	if row == nil || (row.State != "active" && row.State != "degraded") {
		return actool.Result{}, false
	}
	prior := strings.TrimSpace(row.EntryFingerprint)
	current := strings.TrimSpace(sess.EntryFingerprint)
	if prior == "" || current == "" || strings.EqualFold(prior, current) {
		return actool.Result{}, false
	}
	reason := "入口指纹与旧立足点实例不一致，恢复前需人工核对"
	detail := fmt.Sprintf("pivot=%s state=%s epoch=%d\nprior_fingerprint=%s\ncurrent_fingerprint=%s\n本次会话已立即关闭，未用于任何目标访问。请人工确认旧实例与目标侧资源，再使用同一名称或新的 pivot 名称。",
		sess.Name, row.State, row.InstanceEpoch, truncRunesValue(prior, 80), truncRunesValue(current, 80))
	return t.pivotRecoveryRefusal(ctx, sess.Name, reason, detail, recovery)
}

func formatNullableTime(value *time.Time) string {
	if value == nil {
		return "从未验证"
	}
	return value.UTC().Format(time.RFC3339)
}

func (t *ToolSet) pivotOpen() actool.CoreTool {
	return writeTool("pivot_open",
		"建立一个任务级跳板会话（ssh / http_bridge / port_forward / chisel / neoreg），随后 pivot_env 给出外部 CLI 的 socks5 地址，net_probe / ssh_exec / db_inspect / tcp_send / http_request / python_exec 可传 pivot 复用同一出口。域名目标在本地解析后按实际地址检查，SOCKS5 拒绝由远端解析的域名。chisel 模式通过本机 chisel client 连接目标侧已运行的 chisel server --socks5，服务端地址经出站检查，凭据只通过 AUTH 环境变量传递。neoreg 模式通过本机 neoreg.py 连接上传后的 Neo-reGeorg 隧道脚本，复用 bridge_url 作为脚本 URL、bridge_token 作为 -k key；脚本地址经出站检查并改用已检查 IP，必要时用 Host 头保留原始主机名，经上级跳板时通过 -x 使用上级 SOCKS5。凭据只按 credential_id 从任务账本解密；未指定 asset_id 时按 host、bridge_url 或 chisel_server 自动解析入口资产并登记 task_footholds，无法解析时保留会话并返回未登记原因。",
		obj(map[string]any{
			"name":               str("跳板名称，任务内唯一"),
			"mode":               map[string]any{"type": "string", "enum": []string{pivot.ModeAuto, pivot.ModeSSH, pivot.ModeHTTPBridge, pivot.ModePortForward, pivot.ModeChisel, pivot.ModeNeoreg}, "description": "通道类型；auto 按可用输入依次尝试 ssh、http_bridge、port_forward（chisel 与 neoreg 需显式指定）"},
			"via_pivot":          str("上级跳板名称（多级内网时填写；chisel 通过上级 SOCKS5 代理连接服务端，neoreg 通过上级 SOCKS5 代理访问隧道脚本）"),
			"host":               str("跳板主机或端口转发目标"),
			"port":               intp("跳板端口"),
			"user":               str("SSH 用户名；chisel 模式为服务端认证用户名（无认证 server 留空）"),
			"credential_id":      idp("任务账本中的凭据 id（密码或私钥）；SSH 认证计入验证矩阵与单目标尝试上限；chisel 只使用密码并通过 AUTH 环境变量传递"),
			"network_zone":       str("可选：本次 SSH 认证记录使用的网络区；认证预算合并同一目标的所有网络区"),
			"asset_id":           idp("该跳板对应的资产 id；填写后登记 task_footholds"),
			"privilege":          str("立足点权限，默认 user"),
			"bridge_url":         str("HTTP 桥接地址（mode=http_bridge）或上传后的 Neo-reGeorg 隧道脚本 URL（mode=neoreg，仅 http/https，禁止用户信息、查询参数、片段）"),
			"bridge_token":       str("桥接令牌（mode=http_bridge）或 Neo-reGeorg key（mode=neoreg，禁止换行与控制字符）"),
			"bridge_lang":        str("桥接语言：php/jsp/aspx/node/python（mode=http_bridge）"),
			"bridge_mode":        map[string]any{"type": "string", "enum": []string{pivot.BridgeModeAuto, pivot.BridgeModeFull, pivot.BridgeModeHalf, pivot.BridgeModeOneshot}, "description": "桥接传输模式；auto 按 full→half→oneshot 协商（未指定时同 auto），oneshot 仅 php 模板、HTTP 与短探测；half 为半双工有状态通道"},
			"chisel_server":      str("Chisel 服务端地址（mode=chisel，http/https URL，例如 http://10.0.0.5:8080）"),
			"chisel_fingerprint": str("可选：Chisel 服务端公钥指纹（mode=chisel）"),
			"verify_target":      str("会话建立后的隧道验证目标 host:port，默认 127.0.0.1:80"),
			"target_hint":        str("目标侧提示，用于选择回连地址与登记说明"),
		}, "name", "mode"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.pivots == nil {
				return actool.Errorf("pivot_open 需要跳板管理器；当前运行未配置"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("pivot_open 需要任务上下文"), nil
			}
			var a struct {
				Name              string `json:"name"`
				Mode              string `json:"mode"`
				ViaPivot          string `json:"via_pivot"`
				Host              string `json:"host"`
				Port              int    `json:"port"`
				User              string `json:"user"`
				CredentialID      int64  `json:"credential_id"`
				NetworkZone       string `json:"network_zone"`
				AssetID           int64  `json:"asset_id"`
				Privilege         string `json:"privilege"`
				BridgeURL         string `json:"bridge_url"`
				BridgeToken       string `json:"bridge_token"`
				BridgeLang        string `json:"bridge_lang"`
				BridgeMode        string `json:"bridge_mode"`
				ChiselServer      string `json:"chisel_server"`
				ChiselFingerprint string `json:"chisel_fingerprint"`
				VerifyTarget      string `json:"verify_target"`
				TargetHint        string `json:"target_hint"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("pivot_open 参数不是合法 JSON：" + err.Error()), nil
			}
			name := strings.TrimSpace(a.Name)
			if name == "" {
				return actool.Errorf("name 不能为空"), nil
			}
			recovery := t.pivotRecoveryAssessment(name)
			if blocked, ok := t.pivotRecoveryBlockedResult(ctx, name, recovery); ok {
				return blocked, nil
			}
			mode := strings.TrimSpace(a.Mode)
			host := strings.TrimSpace(a.Host)
			port := a.Port
			if mode == pivot.ModeChisel {
				if strings.IndexFunc(a.ChiselServer, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
					return actool.Errorf("chisel_server 不能包含控制字符"), nil
				}
				if strings.IndexFunc(a.ChiselFingerprint, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
					return actool.Errorf("chisel_fingerprint 不能包含控制字符"), nil
				}
			}
			if mode == pivot.ModeNeoreg {
				if strings.IndexFunc(a.BridgeURL, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
					return actool.Errorf("bridge_url 不能包含控制字符"), nil
				}
				if strings.IndexFunc(a.BridgeToken, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
					return actool.Errorf("bridge_token 不能包含换行或控制字符"), nil
				}
			}
			explicitVerifyTarget := strings.TrimSpace(a.VerifyTarget)
			verifyTarget := explicitVerifyTarget
			platformDefaultVerify := explicitVerifyTarget == ""
			if platformDefaultVerify {
				verifyTarget = defaultVerifyTarget(a.BridgeURL)
			}
			// Validate the explicit verification target's shape before opening a
			// session. The scope, rule, address and pacing checks run after the
			// session exists, so auto pivot scope sees this session's epoch.
			if explicitVerifyTarget != "" {
				if _, _, err := verifyTargetHostPort(explicitVerifyTarget); err != nil {
					return actool.Errorf("verify_target 无效：" + err.Error()), nil
				}
			}
			zone, zerr := db.NormalizeTaskNetworkZone(t.taskID, a.NetworkZone)
			if zerr != nil {
				return actool.Errorf(zerr.Error()), nil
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
				ChiselServer: strings.TrimSpace(a.ChiselServer), ChiselFingerprint: strings.TrimSpace(a.ChiselFingerprint),
				TargetHint: a.TargetHint,
			}
			finish := func(sess *pivot.Session) (actool.Result, error) {
				if blocked, ok := t.pivotEntryChangedResult(ctx, sess, recovery); ok {
					_, _ = t.pivots.Close(sess.Name)
					return blocked, nil
				}
				caps := pivotSessionCapabilities(sess)
				capabilities := []string{"http", "probe"}
				if caps.SupportsStreaming != nil && *caps.SupportsStreaming {
					capabilities = []string{"tcp_stream", "http", "probe"}
				}
				verified := sess.Mode == pivot.ModeHTTPBridge
				channelState := "capability_unverified"
				var lastVerified *time.Time
				verificationError := ""
				if verified {
					channelState = "verified"
					now := time.Now().UTC()
					lastVerified = &now
				} else if explicit := strings.TrimSpace(a.VerifyTarget); explicit != "" {
					// The target was only shape-validated before this session existed.
					// Check it now with the live session and dial only checked addresses.
					targets, checkErr := t.checkedTunnelTargets(ctx, sess, explicit, false)
					if checkErr != nil {
						_, _ = t.pivots.Close(sess.Name)
						return actool.Errorf("verify_target 被出站检查拒绝：" + checkErr.Error()), nil
					}
					if verifyErr := pivot.VerifyConnect(ctx, sess, targets[0], pivot.DefaultVerifyTimeout); verifyErr != nil {
						channelState = "capability_unverified"
						verificationError = verifyErr.Error()
					} else {
						verified = true
						channelState = "verified"
						now := time.Now().UTC()
						lastVerified = &now
					}
				}
				outcome, err := t.recordPivotFoothold(sess, pivotEntry{
					Host: host, Port: port, BridgeURL: strings.TrimSpace(a.BridgeURL),
					ChiselServer: strings.TrimSpace(a.ChiselServer),
				}, a.AssetID, a.Privilege, a.TargetHint)
				if err != nil {
					_, _ = t.pivots.Close(sess.Name)
					return actool.Errorf("台账写入失败，未保留会话"), nil
				}
				out := map[string]any{
					"pivot_id":            sess.ID,
					"name":                sess.Name,
					"index":               sess.Index,
					"healthy":             sess.Healthy,
					"rtt_ms":              sess.RTT.Milliseconds(),
					"capabilities":        capabilities,
					"health_status":       caps.HealthStatus,
					"transport_mode":      caps.TransportMode,
					"supports_streaming":  caps.SupportsStreaming,
					"health_detail":       caps.HealthDetail,
					"foothold_registered": outcome.Registered,
					"recovery":            recovery,
					"note":                "内部 Go 工具传 pivot=" + sess.Name + "；外部 CLI 用 pivot_env 取 socks5 地址（域名需在本地解析为 IP）",
				}
				if outcome.FootholdID > 0 {
					out["foothold_id"] = outcome.FootholdID
				}
				if outcome.AssetID > 0 {
					out["asset_id"] = outcome.AssetID
				}
				if outcome.NetworkZone != "" {
					out["network_zone"] = outcome.NetworkZone
				}
				if !outcome.Registered && outcome.Reason != "" {
					out["foothold_unregistered_reason"] = outcome.Reason
				}
				out["verified"] = verified
				if verificationError != "" {
					out["verification_error"] = verificationError
				}
				channel, chErr := t.recordChannel(db.TaskChannel{
					Kind: "pivot", Name: sess.Name, State: channelState,
					Location: sess.LocalURL, LastVerifiedAt: lastVerified,
					Capabilities: capabilities, CleanupRequired: true,
					CleanupNote:  "调用 pivot_close 关闭会话并确认无残留连接",
					CredentialID: channelCredentialRef(a.CredentialID),
				})
				if chErr != nil {
					out["channel_registered"] = false
					out["channel_reason"] = chErr.Error()
				} else {
					out["channel_registered"] = true
					out["channel_id"] = channel.ID
					out["cleanup_required"] = channel.CleanupRequired
					out["cleanup"] = channel.CleanupNote
				}
				return jsonResult(out)
			}
			open := func(spec pivot.Spec) (*pivot.Session, error) {
				if a.CredentialID > 0 && spec.Mode == pivot.ModeSSH {
					allowed, why, berr := t.creds.CheckBreaker(t.taskID, a.CredentialID, time.Now())
					if berr != nil {
						return nil, fmt.Errorf("检查凭据熔断状态失败：%w", berr)
					}
					if !allowed {
						return nil, fmt.Errorf("凭据已熔断：%s", why)
					}
					budget, uerr := t.reserveCredentialAttempt(a.CredentialID, spec.User, spec.Host, spec.Port, "ssh", zone)
					if uerr != nil {
						return nil, uerr
					}
					sess, err := t.pivots.OpenWithAuth(ctx, spec, auth)
					var local *pivot.LocalError
					var settleErr error
					switch {
					case err == nil:
						settleErr = budget.settle(db.AttemptOK, "", "", true)
					case errors.As(err, &local):
						// A local configuration/registration failure says nothing
						// about the credential. If the target was already reached,
						// report it as a tool defect rather than an auth result.
						if local.TargetContacted() {
							settleErr = budget.settle(db.AttemptUnknown, db.AttemptErrorToolDefect, "本地会话登记失败", true)
						} else if rerr := budget.release(); rerr != nil {
							settleErr = fmt.Errorf("本地会话登记失败且未发起认证；%w", rerr)
						}
					default:
						status, detail := classifySSHFailure(err)
						settleErr = budget.settle(status, sshAttemptErrorKind(status), detail, !failedBeforeAuth(err))
					}
					if settleErr != nil {
						if err == nil {
							// The session is live but this attempt's outcome cannot be
							// recorded. Releasing it keeps the pivot name and loopback
							// listener available for a new attempt.
							if _, closeErr := t.pivots.Close(spec.Name); closeErr != nil {
								settleErr = errors.Join(settleErr, fmt.Errorf("结算失败后关闭会话失败：%w", closeErr))
							}
						}
						return nil, settleErr
					}
					return sess, err
				}
				sess, err := t.pivots.OpenWithAuth(ctx, spec, auth)
				return sess, err
			}

			switch mode {
			case pivot.ModeAuto:
				var failures []string
				if a.CredentialID > 0 && host != "" {
					h, p, err := hostPort(host, port, 22)
					if err != nil {
						failures = append(failures, "ssh: "+err.Error())
					} else if dialAddr, checkErr := t.checkedDialAddr(ctx, base.ViaPivot, h, p, ""); checkErr != nil {
						failures = append(failures, "ssh: "+checkErr.Error())
					} else {
						spec := base
						spec.Mode, spec.Host, spec.Port, spec.DialAddr = pivot.ModeSSH, h, p, dialAddr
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
					} else if dialAddr, checkErr := t.checkedDialAddr(ctx, base.ViaPivot, bh, bp, base.BridgeURL); checkErr != nil {
						failures = append(failures, "http_bridge: "+checkErr.Error())
					} else {
						spec := base
						spec.DialAddr = dialAddr
						if sess, err := t.openVerifiedBridge(ctx, spec, a.BridgeMode, verifyTarget, platformDefaultVerify, auth); err == nil {
							return finish(sess)
						} else {
							failures = append(failures, err.Error())
						}
					}
				}
				if host != "" && port > 0 {
					h, p, err := hostPort(host, port, 0)
					if err != nil {
						failures = append(failures, "port_forward: "+err.Error())
					} else if dialAddr, checkErr := t.checkedDialAddr(ctx, base.ViaPivot, h, p, ""); checkErr != nil {
						failures = append(failures, "port_forward: "+checkErr.Error())
					} else {
						spec := base
						spec.Mode, spec.Host, spec.Port, spec.DialAddr = pivot.ModePortForward, h, p, dialAddr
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
				dialAddr, err := t.checkedDialAddr(ctx, base.ViaPivot, host, port, "")
				if err != nil {
					return actool.Errorf("pivot_open 被出站检查拒绝：" + err.Error()), nil
				}
				spec := base
				spec.Mode, spec.Host, spec.Port, spec.DialAddr = mode, host, port, dialAddr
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
				dialAddr, err := t.checkedDialAddr(ctx, base.ViaPivot, bh, bp, base.BridgeURL)
				if err != nil {
					return actool.Errorf("pivot_open 被出站检查拒绝：" + err.Error()), nil
				}
				spec := base
				spec.DialAddr = dialAddr
				sess, err := t.openVerifiedBridge(ctx, spec, a.BridgeMode, verifyTarget, platformDefaultVerify, auth)
				if err != nil {
					return actool.Errorf("建立跳板失败：" + err.Error()), nil
				}
				return finish(sess)
			case pivot.ModeChisel:
				if strings.TrimSpace(base.ChiselServer) == "" {
					return actool.Errorf("chisel 模式必须填写 chisel_server"), nil
				}
				serverHost, serverPort, err := pivot.ParseChiselServer(base.ChiselServer)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				dialAddr, err := t.checkedDialAddr(ctx, base.ViaPivot, serverHost, serverPort, base.ChiselServer)
				if err != nil {
					return actool.Errorf("pivot_open 被出站检查拒绝：" + err.Error()), nil
				}
				spec := base
				spec.Mode, spec.DialAddr = pivot.ModeChisel, dialAddr
				sess, err := open(spec)
				if err != nil {
					return actool.Errorf("建立跳板失败：" + err.Error()), nil
				}
				return finish(sess)
			case pivot.ModeNeoreg:
				neoregHost, neoregPort, err := pivot.ParseNeoregURL(base.BridgeURL)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := pivot.ValidateNeoregKey(base.BridgeToken); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				dialAddr, err := t.checkedDialAddr(ctx, base.ViaPivot, neoregHost, neoregPort, base.BridgeURL)
				if err != nil {
					return actool.Errorf("pivot_open 被出站检查拒绝：" + err.Error()), nil
				}
				spec := base
				spec.Mode, spec.DialAddr = pivot.ModeNeoreg, dialAddr
				sess, err := open(spec)
				if err != nil {
					return actool.Errorf("建立跳板失败：" + err.Error()), nil
				}
				return finish(sess)
			default:
				dialAddr, err := t.checkedDialAddr(ctx, base.ViaPivot, host, port, "")
				if err != nil {
					return actool.Errorf("pivot_open 被出站检查拒绝：" + err.Error()), nil
				}
				spec := base
				spec.Mode, spec.Host, spec.Port, spec.DialAddr = mode, host, port, dialAddr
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
			channelByPivot := make(map[string]db.TaskChannel)
			for _, channel := range t.loadTaskChannels() {
				if channel.Kind == "pivot" {
					channelByPivot[channel.Name] = channel
				}
			}
			sessions := t.pivots.List()
			out := make([]map[string]any, 0, len(sessions))
			now := time.Now().UTC()
			for _, s := range sessions {
				summary := sessionSummary(s, footholds)
				if channel, ok := channelByPivot[s.Name]; ok {
					summary["channel_id"] = channel.ID
					summary["channel_state"] = channel.State
					summary["cleanup_required"] = channel.CleanupRequired
					summary["cleanup_note"] = channel.CleanupNote
					if channel.LastVerifiedAt != nil {
						summary["last_verified_at"] = channel.LastVerifiedAt.UTC().Format(time.RFC3339)
					}
					if channel.ExpiresAt != nil {
						summary["expires_at"] = channel.ExpiresAt.UTC().Format(time.RFC3339)
					}
					if channel.State == "expired" || channel.State == "closed" ||
						(channel.ExpiresAt != nil && now.After(*channel.ExpiresAt)) {
						summary["expired"] = true
					}
				}
				out = append(out, summary)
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
				out := map[string]any{"closed": name, "stats": stats}
				if closed, chErr := t.closeChannel("pivot", name, "跳板会话已关闭"); chErr != nil {
					out["channel_closed"] = false
					out["channel_error"] = chErr.Error()
				} else {
					out["channel_closed"] = closed
				}
				return jsonResult(out)
			}
			if !errors.Is(err, pivot.ErrSessionNotFound) {
				return actool.Errorf(err.Error()), nil
			}
			// The session is already gone; close its channel row even when the
			// foothold ledger is unavailable.
			channelClosed, channelErr := t.closeChannel("pivot", name, "跳板会话已回收")
			if t.footholds == nil || t.taskID <= 0 {
				if channelClosed {
					return jsonResult(map[string]any{"closed": name, "already_closed": true, "channel_closed": true})
				}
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
			if found || channelClosed {
				out := map[string]any{"closed": name, "already_closed": true}
				if channelClosed {
					out["channel_closed"] = true
				}
				if channelErr != nil {
					out["channel_error"] = channelErr.Error()
				}
				return jsonResult(out)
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
			cleanupNote := "目标侧部署位置：" + bridge.Path + "；部署后删除该文件并确认无残留副本"
			root := t.taskRoot()
			if root == "" {
				out["channel_registered"] = false
				out["channel_reason"] = "任务目录不可用，未写入桥文件"
				return jsonResult(out)
			}
			dir := filepath.Join(root, "shared", "scripts")
			if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
				out["write_error"] = mkErr.Error()
				out["channel_registered"] = false
				out["channel_reason"] = "桥文件目录创建失败，未登记 active"
				return jsonResult(out)
			}
			file := filepath.Join(dir, bridge.FileName)
			if writeErr := os.WriteFile(file, bridge.Content, 0o600); writeErr != nil {
				out["write_error"] = writeErr.Error()
				out["channel_registered"] = false
				out["channel_reason"] = "桥文件未写入任务目录，未登记 active"
				return jsonResult(out)
			}
			out["bridge_file"] = file
			location := file
			if rel, relErr := filepath.Rel(root, file); relErr == nil &&
				rel != "" && !filepath.IsAbs(rel) &&
				rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				location = filepath.ToSlash(rel)
			}
			channel, chErr := t.recordChannel(db.TaskChannel{
				Kind: "bridge_file", Name: bridge.FileName, State: "active",
				Location: location, ExpiresAt: &bridge.ExpiresAt,
				Capabilities: []string{"http_bridge_template"}, CleanupRequired: true,
				CleanupNote: cleanupNote,
			})
			if chErr != nil {
				out["channel_registered"] = false
				out["channel_reason"] = chErr.Error()
			} else {
				out["channel_registered"] = true
				out["channel_id"] = channel.ID
				out["cleanup_required"] = channel.CleanupRequired
				out["cleanup"] = channel.CleanupNote
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) pivotEnv() actool.CoreTool {
	return readTool("pivot_env",
		"返回外部 CLI 使用的 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY（socks5，客户端本地解析域名）与 NO_PROXY 保护集。SOCKS5 只转发已核验的 IP 目标，远端解析的域名会被拒绝。",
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
				// Rows are read in id order: the entry foothold is created before
				// targets reached through it, so the first match owns the session
				// observations.
				existing = &rows[i]
				break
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
		t.netContext(), WrapUntrustedTool(t.netProbe(), "net_probe"),
		WrapUntrustedTool(t.sshExec(), "ssh_exec"),
		WrapUntrustedTool(t.dbInspect(), "db_inspect"),
		WrapUntrustedTool(t.tcpSend(), "tcp_send"),
		WrapUntrustedTool(t.adAdapter(), "ad_adapter"),
		t.listenerStart(), WrapUntrustedTool(t.listenerSessions(), "listener_sessions"), t.listenerStop(),
		t.credentialList(), t.credentialAdd(), t.credentialVerify(),
		t.credentialMatrixTool(),
		t.channelList(), t.channelRegister(), t.channelState(),
		t.applicationModelSet(), t.applicationModelList(), t.businessHypotheses(),
		WrapUntrustedTool(t.businessHealthCheck(), "business_health"),
		WrapUntrustedTool(t.ingestScan(), "ingest_scan"),
		WrapUntrustedTool(t.whiteboxScan(), "whitebox_scan"),
		WrapUntrustedTool(t.lookupIntel(), "lookup_intel"),
		WrapUntrustedTool(t.businessProbe(), "business_probe"),
	}
	return tools
}
