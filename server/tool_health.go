package server

import (
	"context"
	"net/http"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// externalToolSpec describes one host CLI from docs/12-15.md section 6. Lookup
// only checks executable presence and a safe version flag; it never runs a
// scan, install, or network request.
type externalToolSpec struct {
	Name        string
	Category    string
	Phase       string
	Required    bool
	Commands    []string
	VersionArg  string
	MissingNote string
}

// externalToolCatalog is ordered by phase then section order. Burp Suite and
// SecLists are not single PATH executables (license / dictionary directory), so
// they are intentionally not catalogued as CLI probes.
var externalToolCatalog = []externalToolSpec{
	{Name: "go", Category: "base", Phase: "first", Required: true, Commands: []string{"go"}, VersionArg: "version", MissingNote: "未找到 go，无法编译 edgerunner 及辅助命令（必需基础环境）"},
	{Name: "node", Category: "base", Phase: "first", Required: true, Commands: []string{"node"}, VersionArg: "--version", MissingNote: "未找到 node，web/ 前端构建与部分外部工具不可用（必需基础环境）"},
	{Name: "npm", Category: "base", Phase: "first", Required: true, Commands: []string{"npm"}, VersionArg: "--version", MissingNote: "未找到 npm，无法执行 npm ci 与前端静态构建（必需基础环境）"},
	{Name: "psql", Category: "base", Phase: "first", Required: true, Commands: []string{"psql"}, VersionArg: "--version", MissingNote: "未找到 psql，无法从命令行检查 PostgreSQL 连接（必需基础环境；服务端数据库不依赖本机 psql）"},
	{Name: "git", Category: "base", Phase: "first", Required: true, Commands: []string{"git"}, VersionArg: "--version", MissingNote: "未找到 git，源码构建与发布脚本依赖不可用（必需基础环境）"},
	{Name: "bash", Category: "base", Phase: "first", Required: true, Commands: []string{"bash"}, VersionArg: "--version", MissingNote: "未找到 bash，Linux/macOS/WSL2 启动脚本与组合命令不可用（必需基础环境）"},
	{Name: "curl", Category: "base", Phase: "first", Required: true, Commands: []string{"curl"}, VersionArg: "--version", MissingNote: "未找到 curl，外部 HTTP 检查与部分工具链不可用（必需基础环境）"},
	{Name: "jq", Category: "base", Phase: "first", Required: true, Commands: []string{"jq"}, VersionArg: "--version", MissingNote: "未找到 jq，外部工具 JSON 输出处理与脚本解析受限（必需基础环境）"},
	{Name: "openssl", Category: "base", Phase: "first", Required: true, Commands: []string{"openssl"}, VersionArg: "version", MissingNote: "未找到 openssl，证书检查与 TLS 相关外部命令不可用（必需基础环境）"},
	{Name: "unzip", Category: "base", Phase: "first", Required: true, Commands: []string{"unzip"}, VersionArg: "-v", MissingNote: "未找到 unzip，归档解压与部分外部工具资源解包不可用（必需基础环境）"},
	{Name: "tar", Category: "base", Phase: "first", Required: true, Commands: []string{"tar"}, VersionArg: "--version", MissingNote: "未找到 tar，归档处理与部分工具链依赖不可用（必需基础环境）"},
	{Name: "sha256sum", Category: "base", Phase: "first", Required: true, Commands: []string{"sha256sum"}, VersionArg: "--version", MissingNote: "未找到 sha256sum，脚本校验和与摘要核对不可用（必需基础环境）"},
	{Name: "python3", Category: "base", Phase: "first", Required: true, Commands: []string{"python3", "python", "py"}, VersionArg: "--version", MissingNote: "未找到 python3/python/py，Impacket、Certipy、解析脚本与 python_exec 不可用（必需基础环境）"},
	{Name: "ssh", Category: "base", Phase: "first", Required: true, Commands: []string{"ssh"}, VersionArg: "-V", MissingNote: "未找到 OpenSSH client（ssh），SSH 连接、本地密钥操作与跳板场景不可用（必需基础环境）"},

	{Name: "rg", Category: "base", Phase: "first", Required: false, Commands: []string{"rg"}, VersionArg: "--version", MissingNote: "未找到 ripgrep (rg)，文本检索可回退到 grep；可选辅助工具"},
	{Name: "netcat", Category: "base", Phase: "first", Required: false, Commands: []string{"nc", "ncat", "netcat", "socat"}, MissingNote: "未找到 nc/ncat/netcat/socat，缺少辅助端口与连接检查；可选辅助工具"},

	{Name: "nmap", Category: "network", Phase: "first", Required: true, Commands: []string{"nmap"}, VersionArg: "--version", MissingNote: "未找到 Nmap，端口与服务发现不可用（必需网络工具）"},
	{Name: "httpx", Category: "web", Phase: "first", Required: true, Commands: []string{"httpx"}, VersionArg: "-version", MissingNote: "未找到 httpx，HTTP 指纹与存活探测不可用（必需 Web 工具）"},
	{Name: "wafw00f", Category: "web", Phase: "first", Required: true, Commands: []string{"wafw00f"}, MissingNote: "未找到 wafw00f，将使用内置轻量回退"},
	{Name: "playwright", Category: "web", Phase: "first", Required: true, Commands: []string{"playwright"}, MissingNote: "未找到 Playwright CLI，浏览器交互不可用（需要浏览器）"},

	{Name: "katana", Category: "web", Phase: "second", Required: true, Commands: []string{"katana"}, VersionArg: "-version", MissingNote: "未找到 katana，Web 爬取与端点发现不可用（必需 Web 工具）"},
	{Name: "ffuf", Category: "web", Phase: "second", Required: true, Commands: []string{"ffuf"}, VersionArg: "-V", MissingNote: "未找到 ffuf，目录、参数与虚拟主机发现不可用（必需 Web 工具）"},
	{Name: "nuclei", Category: "web", Phase: "second", Required: true, Commands: []string{"nuclei"}, VersionArg: "-version", MissingNote: "未找到 nuclei，模板化漏洞检查不可用（必需 Web 工具）"},
	{Name: "sqlmap", Category: "web", Phase: "second", Required: true, Commands: []string{"sqlmap"}, VersionArg: "--version", MissingNote: "未找到 sqlmap，SQL 注入专项验证不可用（按 Web 测试任务启用）"},
	{Name: "commix", Category: "web", Phase: "second", Required: true, Commands: []string{"commix"}, VersionArg: "--version", MissingNote: "未找到 commix，命令注入专项验证不可用（按 Web 测试任务启用）"},
	{Name: "dalfox", Category: "web", Phase: "second", Required: true, Commands: []string{"dalfox"}, VersionArg: "--version", MissingNote: "未找到 dalfox，XSS 专项验证不可用（按 Web 测试任务启用）"},

	{Name: "naabu", Category: "network", Phase: "third", Required: false, Commands: []string{"naabu"}, VersionArg: "-version", MissingNote: "未找到 Naabu，快速端口发现不可用；可与 Masscan 二选一（可选）"},
	{Name: "masscan", Category: "network", Phase: "third", Required: false, Commands: []string{"masscan"}, VersionArg: "--version", MissingNote: "未找到 Masscan，大型授权网段快速端口发现不可用（可选）"},
	{Name: "nxc", Category: "ad", Phase: "third", Required: false, Commands: []string{"nxc", "netexec"}, VersionArg: "--version", MissingNote: "未找到 nxc 或 netexec，AD/Windows 协议枚举与认证验证不可用（可选）"},
	{Name: "impacket", Category: "ad", Phase: "third", Required: false, Commands: []string{
		"impacket-smbserver", "impacket-secretsdump", "impacket-GetUserSPNs",
		"impacket-psexec", "impacket-wmiexec", "impacket-ntlmrelayx",
	}, MissingNote: "未找到 impacket 命令，Windows/AD 协议操作不可用（可选）"},
	{Name: "bloodhound-python", Category: "ad", Phase: "third", Required: false, Commands: []string{"bloodhound-python"}, MissingNote: "未找到 bloodhound-python，AD 身份与路径采集不可用；选择 AD 方向时启用（可选）"},
	{Name: "certipy", Category: "ad", Phase: "third", Required: false, Commands: []string{"certipy"}, MissingNote: "未找到 Certipy，ADCS 枚举与权限检查不可用；选择 AD 方向时启用（可选）"},
	{Name: "chisel", Category: "tunnel", Phase: "third", Required: false, Commands: []string{"chisel"}, VersionArg: "--version", MissingNote: "未找到 Chisel，HTTP/WebSocket 隧道与端口转发不可用（可选）"},
	{Name: "ligolo-ng", Category: "tunnel", Phase: "third", Required: false, Commands: []string{"ligolo-ng", "proxy"}, MissingNote: "未找到 ligolo-ng 或 proxy，网络层隧道与路由转发不可用（可选）"},
	{Name: "neoreg.py", Category: "tunnel", Phase: "third", Required: false, Commands: []string{"neoreg.py"}, MissingNote: "未找到 neoreg.py（Neo-reGeorg），仅 Web 上传环境的 HTTP 隧道不可用，不启用 Web 隧道；可选工具"},
	{Name: "hashcat", Category: "offline", Phase: "third", Required: false, Commands: []string{"hashcat"}, VersionArg: "--version", MissingNote: "未找到 hashcat，离线哈希破解不可用；按任务需要安装（可选）"},
	{Name: "john", Category: "offline", Phase: "third", Required: false, Commands: []string{"john"}, MissingNote: "未找到 john，离线哈希破解不可用；按任务需要安装（可选）"},
	{Name: "semgrep", Category: "whitebox", Phase: "third", Required: false, Commands: []string{"semgrep"}, VersionArg: "--version", MissingNote: "未找到 Semgrep，白盒代码扫描不可用；仅在启用白盒分析方向时安装（可选）"},
	{Name: "codeql", Category: "whitebox", Phase: "third", Required: false, Commands: []string{"codeql"}, VersionArg: "version", MissingNote: "未找到 CodeQL CLI，代码数据流分析不可用；仅在启用白盒分析方向时安装（可选）"},
	{Name: "joern", Category: "whitebox", Phase: "third", Required: false, Commands: []string{"joern"}, VersionArg: "--version", MissingNote: "未找到 Joern，代码属性图与污点分析不可用；仅在启用白盒分析方向时安装（可选）"},
	{Name: "pandoc", Category: "aux", Phase: "third", Required: false, Commands: []string{"pandoc"}, VersionArg: "--version", MissingNote: "未找到 Pandoc，Markdown 与 DOCX 报告格式转换不可用；当前基础报告生成不依赖（可选）"},
	{Name: "interactsh-client", Category: "aux", Phase: "third", Required: false, Commands: []string{"interactsh-client"}, VersionArg: "-version", MissingNote: "未找到 interactsh-client，外部带外回调验证不可用；优先使用项目内置 OAST（可选）"},
}

type externalToolHealth struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Phase    string `json:"phase"`
	Required bool   `json:"required"`
	Present  bool   `json:"present"`
	Path     string `json:"path,omitempty"`
	Version  string `json:"version,omitempty"`
	Note     string `json:"note,omitempty"`
}

// collectExternalTools probes each catalog entry with an injected lookup so
// tests do not depend on the host PATH or installed binaries.
func collectExternalTools(lookup func(string) (string, error), version func(string, string) string) []externalToolHealth {
	out := make([]externalToolHealth, len(externalToolCatalog))
	for i, spec := range externalToolCatalog {
		item := externalToolHealth{
			Name:     spec.Name,
			Category: spec.Category,
			Phase:    spec.Phase,
			Required: spec.Required,
		}
		for _, command := range spec.Commands {
			if path, err := lookup(command); err == nil && path != "" {
				item.Present = true
				item.Path = path
				break
			}
		}
		if !item.Present {
			item.Note = spec.MissingNote
			if item.Note == "" {
				item.Note = "未找到可执行文件"
			}
		}
		out[i] = item
	}
	var wg sync.WaitGroup
	for i, spec := range externalToolCatalog {
		if !out[i].Present || spec.VersionArg == "" || version == nil {
			continue
		}
		wg.Add(1)
		go func(idx int, path, arg string) {
			defer wg.Done()
			out[idx].Version = version(path, arg)
		}(i, out[i].Path, spec.VersionArg)
	}
	wg.Wait()
	return out
}

// probeToolVersion runs a bounded safe version flag. Missing support or a
// timeout leaves version empty while presence stays true.
func probeToolVersion(path, arg string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	output, err := exec.CommandContext(ctx, path, arg).CombinedOutput()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			if len(line) > 120 {
				line = line[:120]
			}
			return line
		}
	}
	return ""
}

func externalToolHealthReport() []externalToolHealth {
	// Windows 服务进程可能继承旧的 PATH；每次刷新都重新合并注册表用户/系统 PATH。
	refreshHostPATH()
	return collectExternalTools(exec.LookPath, probeToolVersion)
}

// hostToolHealthSummaryTTL bounds how often the planner-triggered summary probes
// host executables. The full version/path report stays on /api/tools/health.
const hostToolHealthSummaryTTL = 60 * time.Second

type hostToolHealthCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	now     func() time.Time
	collect func() []externalToolHealth
	expires time.Time
	cached  map[string]any
}

// newHostToolHealthCache keeps each caller's injected collector and clock
// isolated, so tests never share the production cache or each other's state.
func newHostToolHealthCache(collect func() []externalToolHealth, now func() time.Time) *hostToolHealthCache {
	if now == nil {
		now = time.Now
	}
	return &hostToolHealthCache{ttl: hostToolHealthSummaryTTL, now: now, collect: collect}
}

func (c *hostToolHealthCache) summary() map[string]any {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cached != nil && now.Before(c.expires) {
		return c.cached
	}
	var tools []externalToolHealth
	if c.collect != nil {
		tools = c.collect()
	}
	c.cached = buildHostToolHealthSummary(tools, now)
	c.expires = now.Add(c.ttl)
	return c.cached
}

// buildHostToolHealthSummary distills the catalog into planner-facing status:
// missing required tools and optional gaps, without paths or versions.
func buildHostToolHealthSummary(tools []externalToolHealth, checkedAt time.Time) map[string]any {
	requiredMissing := make([]string, 0)
	optionalMissing := make([]string, 0)
	presentRequired := 0
	presentTotal := 0
	for _, tool := range tools {
		if tool.Present {
			presentTotal++
			if tool.Required {
				presentRequired++
			}
			continue
		}
		if tool.Required {
			requiredMissing = append(requiredMissing, tool.Name)
		} else {
			optionalMissing = append(optionalMissing, tool.Name)
		}
	}
	sort.Strings(requiredMissing)
	sort.Strings(optionalMissing)
	return map[string]any{
		"checked_at":       checkedAt.UTC().Format(time.RFC3339),
		"required_missing": requiredMissing,
		"optional_missing": optionalMissing,
		"present_required": presentRequired,
		"present_total":    presentTotal,
		"catalog_total":    len(tools),
		"note": "只检测 PATH 可执行文件和版本命令，不安装、不改 PATH、不发起网络请求；" +
			"缺失仅作态势提示，不改变工具绑定或授权，完整清单见系统工具页与 /api/tools/health。",
	}
}

var defaultHostToolHealthCache = newHostToolHealthCache(externalToolHealthReport, time.Now)

// hostToolHealthSummary is the read-only summary wired into the planner's
// graph_overview as host_tools. It never installs or changes PATH.
func hostToolHealthSummary() map[string]any {
	return defaultHostToolHealthCache.summary()
}

// toolHealth reports catalog/runtime binding drift: an enabled built-in tool
// bound to an agent but absent from the runtime registry can never be called,
// while a runtime tool missing from the catalog has no editable binding. OAST
// tools appear under missing_runtime while the listener is stopped, which is the
// exact "panel has it, worker does not" case this check exists to surface.
func (s *Server) toolHealth(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库不可用")
		return
	}
	catalog, err := s.m.pg.ListTools()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	runtime := make(map[string]bool, len(catalog))
	domain := s.toolReg
	if domain == nil {
		domain = buildDomainRegWithManager(s.m)
	}
	for _, tool := range domain {
		runtime[tool.Name()] = true
	}
	hostTools, _ := s.hostTools()
	for _, tool := range hostTools {
		runtime[tool.Name()] = true
	}
	for _, tool := range actool.DefaultTools() {
		runtime[tool.Name()] = true
	}
	seeded := make(map[string]bool, len(catalog))
	missingRuntime := make([]string, 0)
	unseededRuntime := make([]string, 0)
	for _, tool := range catalog {
		seeded[tool.Key] = true
		if tool.System && tool.Enabled && len(tool.Agents) > 0 && !runtime[tool.Key] {
			missingRuntime = append(missingRuntime, tool.Key)
		}
	}
	for key := range runtime {
		if !seeded[key] {
			unseededRuntime = append(unseededRuntime, key)
		}
	}
	sort.Strings(missingRuntime)
	sort.Strings(unseededRuntime)
	report, err := s.m.pg.ToolErrorKindCounts()
	if err != nil {
		report = db.EmptyToolErrorKindSummary()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"runtime_tools":    len(runtime),
		"catalog_tools":    len(catalog),
		"missing_runtime":  missingRuntime,
		"unseeded_runtime": unseededRuntime,
		"tool_error_kinds": report.Counts,
		// A row stored before the unified vocabulary keeps its own value here.
		"tool_error_legacy_kinds": report.LegacyKinds,
		"error_kind_note": "按工具与统一错误类别统计最近 7 天失败，类别为 auth_rejected、permission_denied、" +
			"target_denied、not_found、transport、timeout、parameter、method_unsupported、tool_defect、" +
			"policy_denied、unknown；target_denied 是目标拒绝、policy_denied 是平台策略拒绝，两者都不计为工具缺陷；" +
			"词表外的历史取值计入 unknown 并在 tool_error_legacy_kinds 单列",
		"external_tools": externalToolHealthReport(),
	})
}
