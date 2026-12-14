package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/whitebox"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) whiteboxScan() actool.CoreTool {
	return readTool("whitebox_scan",
		"扫描任务目录内的 Go 源码，给出从 HTTP 入口到危险调用的候选调用链（inferred）。只做结构分析，不证明污点确实可达；候选必须经过动态验证后才能 report_finding。读取限制在任务目录内。",
		obj(map[string]any{
			"dir":            str("任务目录内的源码目录，默认 ."),
			"sinks":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "覆盖默认的危险调用列表，如 exec.Command、db.Query"},
			"max_files":      intp("最多解析的 Go 文件数，默认 400，最大 2000"),
			"max_candidates": intp("最多返回的候选数，默认 50，最大 200"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			root := t.taskRoot()
			if root == "" {
				return actool.Errorf("whitebox_scan 需要任务工作目录"), nil
			}
			var a struct {
				Dir           string   `json:"dir"`
				Sinks         []string `json:"sinks"`
				MaxFiles      int      `json:"max_files"`
				MaxCandidates int      `json:"max_candidates"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("whitebox_scan 参数不是合法 JSON：" + err.Error()), nil
			}
			dir := strings.TrimSpace(a.Dir)
			if dir == "" || dir == "." {
				dir = "."
			} else {
				clean, err := db.ValidateArtifactPath(dir)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				dir = clean
			}
			if a.MaxFiles <= 0 {
				a.MaxFiles = 400
			}
			if a.MaxFiles > 2000 {
				a.MaxFiles = 2000
			}
			if a.MaxCandidates <= 0 {
				a.MaxCandidates = 50
			}
			if a.MaxCandidates > 200 {
				a.MaxCandidates = 200
			}
			opened, err := os.OpenRoot(root)
			if err != nil {
				return actool.Errorf("打开任务目录失败：" + err.Error()), nil
			}
			defer opened.Close()
			source, err := fs.Sub(opened.FS(), filepath.ToSlash(dir))
			if err != nil {
				return actool.Errorf("源码目录无效：" + err.Error()), nil
			}
			candidates, err := whitebox.AnalyzeFS(source, whitebox.Options{
				MaxFiles: a.MaxFiles, MaxCandidates: a.MaxCandidates, Sinks: a.Sinks,
			})
			if err != nil {
				return actool.Errorf("分析源码失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"dir": dir, "candidates": candidates, "count": len(candidates),
				"note": "调用链候选由静态结构分析得到，未证明污点可达；必须动态验证后才能写入 finding",
			})
		})
}

type intelEntry struct {
	Product  string   `json:"product"`
	Versions []string `json:"versions,omitempty"`
	CVE      string   `json:"cve,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Affected string   `json:"affected,omitempty"`
}

func (t *ToolSet) lookupIntel() actool.CoreTool {
	return readTool("lookup_intel",
		"按产品与版本查询任务目录 shared/intel/index.json 中的漏洞情报，只返回线索（hint），不写 finding。可用 ARTEX_INTEL_FEED_URL 配置外部 JSON 情报源，ARTEX_INTEL_FEED_TOKEN 作为 Bearer 令牌。版本命中不代表漏洞成立，必须实际验证。",
		obj(map[string]any{
			"product": str("产品名，如 fastjson、nginx"),
			"version": str("可选版本，如 1.2.24"),
			"limit":   intp("最多返回条数，默认 10，最大 20"),
		}, "product"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			root := t.taskRoot()
			if root == "" {
				return actool.Errorf("lookup_intel 需要任务工作目录"), nil
			}
			var a struct {
				Product string `json:"product"`
				Version string `json:"version"`
				Limit   int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("lookup_intel 参数不是合法 JSON：" + err.Error()), nil
			}
			product := strings.ToLower(strings.TrimSpace(a.Product))
			if product == "" {
				return actool.Errorf("product 不能为空"), nil
			}
			version := strings.TrimSpace(a.Version)
			limit := a.Limit
			if limit <= 0 {
				limit = 10
			}
			if limit > 20 {
				limit = 20
			}

			entries := make([]intelEntry, 0)
			sources := make([]string, 0, 2)
			raw, err := readScanArtifact(root, "shared/intel/index.json")
			switch {
			case err == nil:
				var local []intelEntry
				if err := json.Unmarshal(raw, &local); err != nil {
					return actool.Errorf("解析本地情报索引失败：" + err.Error()), nil
				}
				entries = append(entries, local...)
				sources = append(sources, "task_index")
			case errors.Is(err, fs.ErrNotExist):
			default:
				return actool.Errorf("读取情报索引失败：" + err.Error()), nil
			}
			remoteError := ""
			if feedURL := strings.TrimSpace(os.Getenv("ARTEX_INTEL_FEED_URL")); feedURL != "" {
				remote, err := t.fetchIntelFeed(ctx, feedURL)
				if err != nil {
					remoteError = err.Error()
				} else {
					var external []intelEntry
					if err := json.Unmarshal(remote, &external); err != nil {
						remoteError = "解析外部情报失败：" + err.Error()
					} else {
						entries = append(entries, external...)
						sources = append(sources, "remote_feed")
					}
				}
			}
			if len(sources) == 0 && remoteError == "" {
				return jsonResult(map[string]any{
					"configured": false, "hints": []any{}, "count": 0, "sources": []string{},
					"note": "没有本地情报索引，也没有配置 ARTEX_INTEL_FEED_URL",
				})
			}

			hints := make([]map[string]any, 0, limit)
			seen := map[string]bool{}
			for _, entry := range entries {
				name := strings.ToLower(strings.TrimSpace(entry.Product))
				if name == "" || (!strings.Contains(name, product) && !strings.Contains(product, name)) {
					continue
				}
				if version != "" && len(entry.Versions) > 0 && !containsVersion(entry.Versions, version) {
					continue
				}
				key := name + "|" + strings.ToLower(entry.CVE)
				if seen[key] {
					continue
				}
				seen[key] = true
				hints = append(hints, map[string]any{
					"product": entry.Product, "cve": entry.CVE, "summary": entry.Summary,
					"affected": entry.Affected, "matched_version": version,
					"status": "hint", "requires_verification": true,
				})
				if len(hints) >= limit {
					break
				}
			}
			out := map[string]any{
				"configured": true, "hints": hints, "count": len(hints), "sources": sources,
				"note": fmt.Sprintf("情报命中 %d 条（来源 %s）；版本匹配只是线索，必须动态验证后才能 report_finding",
					len(hints), strings.Join(sources, "+")),
			}
			if remoteError != "" {
				out["remote_error"] = remoteError
			}
			return jsonResult(out)
		})
}

// checkIntelFeedDestination applies the task's outbound policy to one feed URL.
// The feed address is operator configuration, never model input, but a redirect
// changes the actual destination, so every hop is resolved and checked again.
// A loopback feed is a local operator service and stays exempt; every external
// hop still goes through the task guard.
func (t *ToolSet) checkIntelFeedDestination(ctx context.Context, rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return fmt.Errorf("情报源 URL 无效")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("情报源只允许 http/https，实际为 %q", parsed.Scheme)
	}
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	portNum, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("情报源端口无效")
	}
	host := parsed.Hostname()
	loopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	if loopback {
		return nil
	}
	guard := t.guardRef()
	if guard == nil {
		guard = egress.NewGuard()
	}
	decision, _ := guard.ResolveAndCheck(ctx, egress.CheckRequest{
		Mode: egress.ModeDirect, TaskID: t.taskID, Host: host, Port: portNum, RawURL: rawURL,
	})
	if !decision.Allowed {
		return fmt.Errorf("情报源出站检查拒绝：%s", decision.Reason)
	}
	return nil
}

// fetchIntelFeed reads an operator-configured JSON feed. The URL comes from the
// process environment, never from model input, so the tool cannot be turned into
// a generic fetcher.
func (t *ToolSet) fetchIntelFeed(ctx context.Context, feedURL string) ([]byte, error) {
	if err := t.checkIntelFeedDestination(ctx, feedURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, err
	}
	if token := strings.TrimSpace(os.Getenv("ARTEX_INTEL_FEED_TOKEN")); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("情报源重定向次数过多")
			}
			if err := t.checkIntelFeedDestination(ctx, req.URL.String()); err != nil {
				return fmt.Errorf("情报源重定向出站检查拒绝：%w", err)
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("外部情报源返回 HTTP %d", resp.StatusCode)
	}
	const maxIntelBytes = 4 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxIntelBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxIntelBytes {
		return nil, fmt.Errorf("外部情报源超过 %d 字节上限", maxIntelBytes)
	}
	return data, nil
}

func containsVersion(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), want) {
			return true
		}
	}
	return false
}
