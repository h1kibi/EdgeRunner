package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/netprobe"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) netContext() actool.CoreTool {
	return readTool("net_context",
		"纯 Go 返回本机网卡、VPN 虚拟口、回环、容器/宿主形态，以及到 target_hint 的路由源地址与接口名。用于回连地址选择与自动扩围判断；它只做读取，不改变授权范围。",
		obj(map[string]any{"target_hint": str("目标地址或域名（可选），用于给出到它的路由源地址")}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetHint string `json:"target_hint"`
			}
			if len(strings.TrimSpace(string(in))) > 0 {
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf("net_context 参数不是合法 JSON：" + err.Error()), nil
				}
			}
			info, err := netprobe.NetContext(a.TargetHint)
			if err != nil {
				return actool.Errorf("读取本机网络信息失败：" + err.Error()), nil
			}
			return jsonResult(info)
		})
}

const netProbeMaxShardPorts = 4096

// probePortPresets 是有界探测常用的端口集合。
var probePortPresets = map[string][]int{
	"top100": {
		7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
		139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548,
		554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433,
		1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986,
		4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000,
		6001, 6379, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200, 9999,
		10000, 27017, 32768, 49152, 49153, 49154,
	},
	"intranet": {
		22, 80, 135, 139, 389, 443, 445, 636, 873, 111, 1433, 1521, 2049, 2181, 2375, 2376,
		3268, 3269, 3306, 3389, 5432, 5672, 5900, 5901, 5985, 5986, 6379, 7001, 7002, 8000,
		8080, 8081, 8443, 9000, 9090, 9200, 9300, 11211, 15672, 27017,
	},
	"web": {
		80, 81, 82, 83, 84, 85, 88, 443, 3000, 3001, 4000, 5000, 5001, 7001, 7002, 8000,
		8001, 8008, 8009, 8080, 8081, 8082, 8088, 8090, 8181, 8443, 8888, 9000, 9090, 9443,
		10000, 10443,
	},
	"data": {
		1433, 1521, 2181, 2379, 2380, 3306, 3307, 5432, 5433, 5672, 5984, 6379, 6380, 7474,
		7687, 9042, 9090, 9092, 9093, 9200, 9300, 11211, 15672, 27017, 27018, 27019, 27020,
		61616,
	},
}

// resolveNetProbePorts 优先使用显式 ports，仅在 ports 为空时回退到预设。
func resolveNetProbePorts(ports, preset string) ([]int, error) {
	if strings.TrimSpace(ports) != "" {
		return netprobe.ParsePorts(ports)
	}
	name := strings.ToLower(strings.TrimSpace(preset))
	if name == "" {
		return nil, fmt.Errorf("ports 或 preset 至少填一个")
	}
	list, ok := probePortPresets[name]
	if !ok && name == "common" {
		list, ok = probePortPresets["top100"]
	}
	if !ok {
		return nil, fmt.Errorf("未知端口预设 %q；可用 common/top100/intranet/web/data", preset)
	}
	return append([]int(nil), list...), nil
}

func formatProbePorts(ports []int) string {
	values := make([]string, len(ports))
	for i, port := range ports {
		values[i] = strconv.Itoa(port)
	}
	return strings.Join(values, ",")
}

// netProbeSingleHost 判断目标是否为单个地址或域名（不是会展开多主机的 CIDR）。
func netProbeSingleHost(targets []string) bool {
	if len(targets) != 1 {
		return false
	}
	if _, _, err := net.ParseCIDR(strings.TrimSpace(targets[0])); err == nil {
		return false
	}
	return true
}

func probeShardHint() string {
	return "1-1024,1025-2048,2049-3072,3073-4096"
}

type netProbeRunner func(context.Context, netprobe.Request) ([]netprobe.Result, error)

// runNetProbeShards 保证每次 Probe 不超过 MaxPorts，并合并各分片结果。
func runNetProbeShards(ctx context.Context, req netprobe.Request, ports []int, runner netProbeRunner) ([]netprobe.Result, error) {
	if len(ports) <= netprobe.MaxPorts {
		req.Ports = formatProbePorts(ports)
		return runner(ctx, req)
	}
	all := make([]netprobe.Result, 0, len(ports))
	for start := 0; start < len(ports); start += netprobe.MaxPorts {
		end := min(start+netprobe.MaxPorts, len(ports))
		shard := req
		shard.Ports = formatProbePorts(ports[start:end])
		results, err := runner(ctx, shard)
		if err != nil {
			return nil, err
		}
		all = append(all, results...)
	}
	return all, nil
}

func (t *ToolSet) netProbe() actool.CoreTool {
	return writeTool("net_probe",
		"纯 Go有界探测目标存活、端口、Banner、协议握手特征（RDP的 TPKT/X.224协商、135端口的 MSRPC endpoint mapper bind）、TLS证书 SAN、HTTP状态/标题/Server/favicon指纹。每个端口返回 state=open/closed/timeout/denied_by_policy；识别到协议时 protocol=rdp/wmi。私网目标只接受已登记立足点网段（或本次有界探测）；经 pivot时确认存活的私网目标会登记资产并把 /32追加到 task_footholds。",
		obj(map[string]any{
			"targets":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "CIDR、IP 或域名，最多 4096 项"},
			"ports":        str("端口表达式，如 22,80,3306,8000-8100；为空时使用 preset。单主机最多 4096 个，多主机单次最多 1024 个"),
			"preset":       map[string]any{"type": "string", "enum": []string{"common", "top100", "intranet", "web", "data"}, "description": "端口预设；common 与 top100 同义。ports 非空时忽略"},
			"pivot":        str("跳板名称（可选）"),
			"timeout_ms":   intp("单次拨号超时毫秒数，默认 3000"),
			"concurrency":  intp("并发数，默认 128，受所选通道上限约束"),
			"banner_bytes": intp("Banner 读取字节数，默认 256，上限 4096"),
			"http_probe":   map[string]any{"type": "boolean", "description": "对开放端口补发 HTTP 探测，提取状态码、标题与 Server"},
			"tls":          map[string]any{"type": "boolean", "description": "对开放端口读取 TLS 证书主题与 SAN"},
		}, "targets"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Targets     []string `json:"targets"`
				Ports       string   `json:"ports"`
				Preset      string   `json:"preset"`
				Pivot       string   `json:"pivot"`
				TimeoutMS   int      `json:"timeout_ms"`
				Concurrency int      `json:"concurrency"`
				BannerBytes int      `json:"banner_bytes"`
				HTTPProbe   bool     `json:"http_probe"`
				TLS         bool     `json:"tls"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("net_probe 参数不是合法 JSON：" + err.Error()), nil
			}
			if len(a.Targets) == 0 {
				return actool.Errorf("targets 不能为空"), nil
			}
			guard := t.guardRef()
			if guard == nil {
				return actool.Errorf("net_probe 需要出站保护实例；当前运行未配置"), nil
			}
			ports, err := resolveNetProbePorts(a.Ports, a.Preset)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			singleHost := netProbeSingleHost(a.Targets)
			if !singleHost && len(ports) > netprobe.MaxPorts {
				return actool.Errorf(fmt.Sprintf(
					"多目标探测每次最多 %d 个端口，实际 %d；请按 %s 分片提交或减少端口",
					netprobe.MaxPorts, len(ports), probeShardHint())), nil
			}
			if len(ports) > netProbeMaxShardPorts {
				return actool.Errorf(fmt.Sprintf(
					"单主机探测最多 %d 个端口，实际 %d；请按 %s 分片提交",
					netProbeMaxShardPorts, len(ports), probeShardHint())), nil
			}
			pivotName := strings.TrimSpace(a.Pivot)
			var driver netprobe.Driver
			var pivotEpoch int64
			if pivotName != "" {
				sess, err := t.pivotSession(pivotName)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				driver = sess.Driver()
				pivotEpoch = sess.StartedAt.UnixNano()
				if driver == nil {
					return actool.Errorf(fmt.Sprintf("跳板 %q 没有可用通道", pivotName)), nil
				}
			}
			req := netprobe.Request{
				Targets: a.Targets, Ports: formatProbePorts(ports), Concurrency: a.Concurrency,
				TimeoutMS: a.TimeoutMS, BannerBytes: a.BannerBytes,
				HTTPProbe: a.HTTPProbe, TLS: a.TLS,
				Driver: driver, Guard: guard, TaskID: t.taskID,
				AutoPivotScope: t.autoPivotScope, PivotCloudMetadata: t.pivotCloudMetadata,
				AllowBoundedProbe: true,
			}
			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			if timeout <= 0 {
				timeout = 3 * time.Second
			}
			shards := max((len(ports)+netprobe.MaxPorts-1)/netprobe.MaxPorts, 1)
			runCtx, cancel := context.WithTimeout(ctx, time.Duration(shards)*(timeout+30*time.Second))
			defer cancel()
			results, err := runNetProbeShards(runCtx, req, ports, netprobe.Probe)
			if err != nil {
				return actool.Errorf("探测失败：" + err.Error()), nil
			}
			return t.netProbeResult(results, pivotName, pivotEpoch)
		})
}

// netProbeResult reports probe outcomes. A run where every port was refused by
// the outbound policy did not execute any probe and must not look like "all
// ports closed".
func (t *ToolSet) netProbeResult(results []netprobe.Result, pivotName string, pivotEpoch int64) (actool.Result, error) {
	var open []netprobe.Result
	var firstDenial string
	denied, closed, timedOut := 0, 0, 0
	for _, r := range results {
		if r.Denied {
			denied++
			if firstDenial == "" {
				firstDenial = r.Error
			}
			continue
		}
		if r.Open {
			open = append(open, r)
		}
		switch r.State {
		case netprobe.StateClosed:
			closed++
		case netprobe.StateTimeout:
			timedOut++
		}
	}
	probed := len(results) - denied
	if probed == 0 && denied > 0 {
		message := fmt.Sprintf("探测未执行：全部 %d 个目标/端口被出站策略拒绝（denied_count=%d，probed_count=0，open_count=0）", denied, denied)
		if firstDenial != "" {
			message += "；首个原因：" + firstDenial
		}
		return actool.Errorf(message), nil
	}
	registered, err := t.registerProbedTargets(pivotName, pivotEpoch, open)
	if err != nil {
		log.Printf("[egress] 可达地址记录写入失败 task_id=%d", t.taskID)
		return actool.Errorf("可达地址记录写入失败"), nil
	}
	return jsonResult(map[string]any{
		"results":           results,
		"probed_count":      probed,
		"denied_count":      denied,
		"open_count":        len(open),
		"closed_count":      closed,
		"timeout_count":     timedOut,
		"registered_assets": registered,
		"pivot":             pivotName,
	})
}

// registerProbedTargets records live targets as task assets and stores each
// observed IPv4 address without inferring reachability for its subnet.
func (t *ToolSet) registerProbedTargets(pivotName string, pivotEpoch int64, results []netprobe.Result) (map[string]int64, error) {
	out := map[string]int64{}
	if len(results) == 0 {
		return out, nil
	}
	zone, viaAssetID, viaFootholdID := t.footholdZone(pivotName, pivotEpoch)
	seenCIDR := map[string]bool{}
	for _, r := range results {
		host := strings.TrimSpace(r.Target)
		ip := net.ParseIP(host)
		if t.as != nil && t.taskID > 0 {
			if ip != nil {
				req := db.UpsertIPReq{
					IP: ip.String(), TaskID: t.taskID, NetworkZone: zone,
					ViaAssetID: viaAssetID, ViaFootholdID: viaFootholdID,
				}
				req.OpenPorts = []db.PortService{{Port: r.Port, Service: probedServiceName(r)}}
				if id, err := t.as.UpsertIP(req); err == nil {
					out[net.JoinHostPort(host, strconv.Itoa(r.Port))] = id
				}
			} else if r.HTTPStatus > 0 || r.HTTPTitle != "" || r.Server != "" {
				scheme := "http"
				if len(r.TLSSANs) > 0 || r.TLSSubject != "" {
					scheme = "https"
				}
				hostPort := net.JoinHostPort(host, strconv.Itoa(r.Port))
				if (r.Port == 80 && scheme == "http") || (r.Port == 443 && scheme == "https") {
					hostPort = host
				}
				id, err := t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
					URL: scheme + "://" + hostPort + "/", TaskID: t.taskID,
					PageTitle: r.HTTPTitle, FaviconMMH3: r.FaviconMMH3,
					StatusCode:  intPtrOrNil(r.HTTPStatus),
					NetworkZone: zone, ViaAssetID: viaAssetID, ViaFootholdID: viaFootholdID,
				})
				if err == nil {
					out[net.JoinHostPort(host, strconv.Itoa(r.Port))] = id
					t.anchorOwner(id)
				}
			}
		}
		if ip == nil || !ip.IsPrivate() || pivotEpoch <= 0 || t.footholds == nil || t.taskID <= 0 {
			continue
		}
		if ip.To4() == nil {
			continue
		}
		cidr := ip.String() + "/32"
		if seenCIDR[cidr] {
			continue
		}
		seenCIDR[cidr] = true
		if err := t.footholds.AppendFootholdProbedCIDR(t.taskID, pivotName, pivotEpoch, cidr); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// footholdZone returns the private network zone label, the foothold asset id,
// and the foothold ledger row id for a pivot session. A non-zero epoch must
// match the row's instance_epoch. Rows are read in id order, so the first live
// match is the pivot's entry foothold; later rows with the same name are
// targets reached through that session. A matched row with an id uses
// task:<task>:via:fh:<row> so the same address discovered through two foothold
// instances stays two assets; legacy rows fall back to task:<task>:via:<asset>.
func (t *ToolSet) footholdZone(pivotName string, pivotEpoch int64) (string, int64, int64) {
	pivotName = strings.TrimSpace(pivotName)
	if t.footholds == nil || t.taskID <= 0 || pivotName == "" {
		return "", 0, 0
	}
	footholds, err := t.footholds.ListTaskFootholds(t.taskID)
	if err != nil {
		return "", 0, 0
	}
	var match *db.TaskFoothold
	for i := range footholds {
		f := &footholds[i]
		if f.PivotName != pivotName || (f.State != "active" && f.State != "degraded") {
			continue
		}
		if pivotEpoch > 0 && f.InstanceEpoch != pivotEpoch {
			continue
		}
		match = f
		break
	}
	if match == nil {
		return "", 0, 0
	}
	if match.ID > 0 {
		return fmt.Sprintf("task:%d:via:fh:%d", t.taskID, match.ID), match.AssetID, match.ID
	}
	if match.AssetID > 0 {
		return fmt.Sprintf("task:%d:via:%d", t.taskID, match.AssetID), match.AssetID, 0
	}
	return "", 0, 0
}

func probedServiceName(r netprobe.Result) string {
	if r.HTTPStatus > 0 {
		return "http"
	}
	if r.TLSSubject != "" {
		return "tls"
	}
	return "unknown"
}

func intPtrOrNil(v int) *int {
	if v == 0 {
		return nil
	}
	return &v
}
