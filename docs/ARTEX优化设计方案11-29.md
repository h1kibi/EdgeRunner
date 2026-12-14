# 边缘行者（EdgeRunner）优化设计方案（11-29）

- **状态**：讨论稿（只读设计阶段，未修改任何项目代码、数据库与配置）
- **适用范围**：面向真实企业内网与多网段环境的半自动化渗透测试系统（涵盖 Windows 与 Linux 宿主机部署、内网存活服务探测、Web 与 API 漏洞验证、客户端及二进制静态逆向、跨主机凭据横向移动）
- **实证依据**：`artex-pg-live` 数据库中 `#2` 至 `#3281（11-29）` 共 12 轮运行账本、`data/backend-serve.err.log` 运行日志、`data/transcripts/exp3538-planner.jsonl` 会话记录、`data/tasks/3281/` 磁盘产物，以及仓库与上游依赖源码核查
- **模块边界**：全部设计复用现有 `traffic/`、`third_party/norma/tool/`、`db/`、`agent/`、`server/` 模块与现有 PostgreSQL 表结构，不引入独立路由模型、外部代理组件或新增数据表，100% 兼容存量任务数据

---

## 1. 跨期实测数据核实与独立辩证甄别

### 1.1 代表性任务核心指标核实（统一 Token 统计口径）

核查 `third_party/norma/llm/anthropic.go:327-332` 与 `openai.go:579` 源码确认，`norma` 记录的 `InputTokens` 已包含缓存命中部分（即 `CacheReadTokens ⊆ InputTokens`）。下表按统一口径列出六轮代表性任务的真实运行指标（已剔除利用早期评测平台接口越权读取他人日志的异常任务 `#4`）：

| 任务与阶段 | 模型配置 | 活跃时长 (min) | 覆盖目标数 | 实测得分 / 达成项 | 入库漏洞 (Confirmed / Verifying) | Worker 输入 P50 / P90 / Max | Planner 轮数 / 调用数 / 耗时 | Planner 输入 P50 / P90 | `Bash` 报错率 | `http_request` 调用 / 报错率 |
|---|---|---:|---:|---:|---:|---:|---|---:|---:|---|
| `#2` (11-14 双图) | `deepseek-flash` | 364.4 | 8 | 6,150 (17/37) | 21 (21 / 0) | 71.2k / 126.4k / 173.5k | 67 / 334 / 88.9m | 32.3k / 58.7k | 14.7% | 0 / — |
| `#3027` (11-21 WDv2) | `mimo-v2.6-flash` | 378.5 | 4 | 1,650 (5/37) | 2 (2 / 0) | 79.8k / 128.4k / 166.3k | 36 / 177 / 126.4m | 25.6k / 46.5k | 22.7% | 0 / — |
| `#3276` (11-22 WDv2) | `mimo-v2.6-flash` | 402.4 | 7 | 4,250 (12/37) | 2 (2 / 0) | 74.9k / 130.7k / 182.1k | 37 / 154 / 120.8m | 23.5k / 31.1k | 19.8% | 0 / — |
| `#3278` (11-25 三图v1) | `mimo-v2.6-flash` | 3232.2 | 6 | 1,650 (6/37) | 3 (3 / 0) | 58.0k / 99.0k / 154.3k | 37 / 157 / 194.7m | 50.0k / 68.9k | 17.7% | 0 / — |
| `#3280` (11-28 早) | `mimo-v2.6-flash` | 380.8 | 12 | 9,000 (16/37) | 1 (0 / 1) | 44.0k / 59.1k / 96.6k | 39 / 146 / 109.7m | 23.2k / 35.2k | 16.7% | 76 / 2.6% |
| **`#3281` (11-29)** | **`deepseek-v4.1-flash`** | **372.4** | **27** | **12,360 (24/37)** | **28 (14 / 14)** | **39.6k / 55.1k / 69.3k** | **92 / 357 / 111.6m** | **26.8k / 41.3k** | **9.6%** | **363 / 2.2%** |

### 1.2 已验证生效的改进项

对照 `#3280` 与 `#3281` 的数据库账本，前序演进在五个核心指标上取得明确收益：

1. **Worker 工作窗口受控**：`3,480` 次 Worker 模型调用的输入中位数降至 `39.6k` Token，全局峰值控制在 `69.3k` Token 以内，缓存命中率达 `86.9%`。
2. **回合边界消息排空与分级放行生效**：Watchdog 压力提示对 `Write`、`Edit`、`Read`、`LS` 本地文件工具的阻断次数从 `#3280` 的 `18` 次降至 `0` 次，`497` 次 `Write` 报错率由 `7.7%` 降至 `0.2%`。
3. **路线止损消除单目标垄断**：独立探索路线从 `10` 条扩展至 `49` 条，耗时最高的两条路线占总工时比例由 `52.6%` 降至 `14.7%`，关联资产数由 `8` 条恢复至 `108` 条，Worker 产出的 `133` 条探索事实 `100%` 具备 `yields` 血缘边。
4. **本机执行底座与任务级进程作用域稳定**：WSL 服务崩溃归零，`Bash` 报错率降至历史最低的 `9.6%`；`background_scope="task"` 成功托管 OpenVPN 共享隧道进程，全程未再发生跨意图误杀网络通道的问题。
5. **Planner 单次输入体积显著下降**：相比三图初期 `#3278` 的 `50.0k` Token 中位数，`#3281` 的 Planner 单次输入中位数降至 `26.8k` Token（首轮输入约 `20.5k` Token，其中约 `14.3k` 为缓存命中的系统提示词与工具定义）。

### 1.3 独立辩证甄别：剔除三类靶场与本地环境过拟合假象

在进入工程设计前，需对 `#3281` 表面现象进行独立甄别，主动排除三项容易导致评测过拟合或引入新故障的伪需求：

1. **拒绝在证据核验中匹配 `flag{...}` 或平台判分回执，并修正对 `#2998` 的定性**
   - **现象复核**：`#3281` 中 `#2978`、`#2984`、`#2988` 未晋升 `confirmed`，直接原因是模型在 `evidence` 中手写了缩略版平台提交回执 `{"correct":true,"awarded":850}` 或把靶场标识符与 `curl` 命令写在同一行；而 `#2998`（`SENTINEL /api/search` 双重编码绕过 WAF 实现 UNION 注入、多语句执行与 `pg_read_file` 读取系统文件）虽未拿到靶场最终目标文件，已被核验晋升为 `confirmed`。
   - **辩证结论**：真实企业网段渗透不存在 `flag{...}` 字符串与判分接口，编写此类匹配规则属于评测过拟合。同时，在真实安全评估中，已通过真实回显证实可读取服务器文件与执行多语句 SQL 的注入点（如 `#2998`）本身就是确凿的严重漏洞，`Auto-Triager` 将其判定为 `confirmed` 完全正确。真正需要解决的通用工程问题是：当全局设置关闭流量自动绑定（核查 `settings` 表确认本次运行 `traffic_capture=false`、`agent_traffic_binding=false`）或面对非 HTTP 服务时，真实漏洞如何依托现有执行记录与响应产物实现高准确率确定性核验。
2. **拒绝在引擎或收尾阶段内置靶场容器启停与跨题提交限制**
   - **现象复核**：`#3281` 出现了 3 容器并发上限阻塞（`bctf2026-17`）、Watchdog 终止后远端容器未调用 `/challenges/close`、以及 `intent #15076` 编写脚本跨题目编号批量提交。
   - **辩证结论**：动态容器槽位与提交接口均为评测平台特有机制，真实企业内网目标主机不存在此类生命周期接口，引擎代码严禁感知此类逻辑。剥离靶场表象后，暴露出的真实通用问题是 **`need_human`（`paused`）挂起状态对同主机其他免认证攻击面的阻塞**（如 `#15001` 因单点图形验证码进入 `paused` 后，同目标其他验证方向长期停滞）。
3. **拒绝假设宿主机预装 PowerShell 7，且拒绝在 PowerShell 5.1 全局修改文件写入编码**
   - **现象复核**：当前宿主机未安装 `pwsh.exe`，自动回退至 Windows 自带的 `powershell.exe`（5.1）。运行中同时出现了两类编码故障：① `act=106028, 106156` 执行 `Get-Content -Raw .\http-*.body | ConvertFrom-Json` 时，无 BOM 的 UTF-8 中文响应被按系统 ANSI 代码页（`CP936` GBK）解码，句末 `"。"` 尾字节吞掉闭合双引号导致 JSON 解析报错；② `intent #15097` 执行重定向生成 `run1.log` 时产生 `UTF-16LE`（`0xFF 0xFE`）文件，导致 `server/finding_triage.go` 按字节比对 ASCII 证据失败。
   - **辩证结论与实测验证**：根据 Microsoft 官方文档 [`about_Character_Encoding` (PowerShell 5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1) 及本机字节级实测，Windows PowerShell 5.1 中任何 Unicode 编码（含 `-Encoding utf8`）在写出文件时**始终强制写入 3 字节 BOM（`0xEF 0xBB 0xBF`）**。若盲目设置全局 `$PSDefaultParameterValues['*:Encoding'] = 'utf8'` 或 `Out-File:Encoding = 'utf8'`，Worker 生成的二进制载荷、签名原文或 JSON 请求体都会被植入 `0xEF 0xBB 0xBF` 前缀，在真实渗透发包（如 `curl --data-binary @payload`）中引发隐蔽的协议与验签故障。工程方案必须对 PowerShell 5.1 采取**只读解码显式设为 UTF-8、写入端保持纯净、服务端核验读取器支持多编码 BOM 解码**的组合策略。

---

## 2. 经源码核实的五项真实工程问题

```mermaid
flowchart TB
  subgraph M1["问题一 · 代理层明文 HTTP 跨目标串流"]
    P1["http_tool.go Keep-Alive 复用 :8788 连接"] --> P2["go-mitmproxy attacker.go:202,611 在同一客户端连接上固定复用首个目标 net.Conn"]
    P2 --> P3["跨内网主机请求响应交叉污染 (Unsolicited response / malformed HTTP response)"]
  end
  subgraph M2["问题二 · 编码差异与核验提取盲区"]
    E1["settings 关闭流量录制与自动绑定"] --> E2["全部 28 条漏洞走 corroborateFromToolOutputs"]
    E2 --> E3["复合命令回显行被整行过滤 / 双引号字面量未提取 / PS5.1 UTF-16LE 产物未解码 / 40 步窗口截断"]
  end
  subgraph M3["问题三 · 资产端口分裂与单目标计数失真"]
    A1["db/assets.go:167 normalizeURL 未剥离 :80/:443"] --> A2["同一服务产生 :80 (6576) 与无端口 (6763) 两条资产"]
    A2 --> A3["tools.go:862,920 按原始 asset_id 计数误拒同主机 [ip, service, endpoint] 接续"]
  end
```

### 2.1 `:8788` 录制代理在明文 HTTP Keep-Alive 场景下的跨目标串流故障
- **日志与源码证据**：`data/backend-serve.err.log` 在 `02:04:04`、`04:09:48`、`04:16:55`、`04:42:26` 多次记录 `Unsolicited response received on idle HTTP channel starting with "HTTP/1.1 200 OK..."`，紧随其后在同一秒报错 `Get "http://10.0.161.106:80/": net/http: HTTP/1.x transport connection broken: malformed HTTP response "px}"`（`10.0.161.106` 的请求读到了另一目标页面样式表末尾的 `px}` 残片）。
- **根因定位（`traffic/traffic.go` + `go-mitmproxy@v1.9.2/proxy/attacker.go:190-215, 588-612`）**：
  - `agent/http_tool.go` 使用长连接池（Keep-Alive）连接本地 `:8788` 代理；即使 `settings` 中 `traffic_capture=false`，`:8788` 仍常驻链路中承担出口范围门禁（`server/manager.go:988-1009`）。
  - 对于明文 HTTP 代理请求，单条“客户端 → `:8788`”TCP 连接会先后承载发往不同内网主机（如 `10.0.161.104:80` 与 `10.0.161.106:80`）的请求。
  - 核查上游 `go-mitmproxy@v1.9.2/proxy/attacker.go` 源码：`initHttpDialFn` 在 `f.ConnContext.ServerConn`（绑定在客户端连接上）首次拨号后，构造的 `Transport.DialContext` 无视目标地址参数，固定返回首次建立的同一个底层连接 `cw`（`return cw, nil`）；而在 `attacker.go:590-611` 中，只要插件未修改单次请求的 `Host`，`useSeparateClient` 即为 `false`，导致同一代理长连接上的后续跨主机请求或超时重连请求复用了旧套接字，在多 Worker 并发扫描内网 HTTP 服务时造成跨主机流量串流。

### 2.2 非流量绑定场景下的漏洞证据核验漏判与台账校验缺口
- **数据与源码证据**：
  1. `#3281` 中 `settings` 配置为 `traffic_capture=false`、`agent_traffic_binding=false`，全部 `28` 条漏洞均进入 `server/finding_triage.go:217` 的 `corroborateFromToolOutputs`。其中 `#2972`（SSRF 任意文件读取）、`#2974/#2980`（Jolokia 未授权文件读取）、`#2979`（网关路径反斜杠绕过）、`#2983`（未授权管理 RPC）、`#2984`（目录穿越读文件）、`#2988`（URL 解码顺序命令注入）、`#2992`（MD5 回调伪造）、`#2996`（`Referer` 绕过 NTLM 鉴权）共十余条已实测复现的真实漏洞滞留在 `verifying`。
  2. 逐条比对数据库 `findings.evidence` 与 `activity` 输出，定位到四处具体阻断点：
     - `agent/triage.go:204, 229, 369`：模型将命令与响应写在同一行（如 `curl -sk ... → HTTP 200 body: ...`）时，因行首命中 `hasCommandPrefix("curl ")` 被整行丢弃，行尾的真实服务端响应未单独提取；
     - `agent/triage.go:205-210`：仅提取单反引号 `` `...` ``，未提取中文说明中用英文双引号包裹的真实响应特征串（如 `#2983` 的 `"Congrats! isSolved() == true."`、`#2996` 的 `"<title>Web Part Editor..."`）；
     - `server/finding_triage.go:271, 306, 343`：`ToolOutputsForFindingCorroboration` 仅取最近 `40` 条 `tool_result`（而 `deep` 意图如 `#14876`、`#15146`、`#15202` 的成功工具步骤达 `98～136` 条，中前期利用回显已滑出窗口），未自动检索 `<taskDir>/i<intentID>/http-*.body` 响应文件，且 `readFileHead` 未解码 `UTF-16LE` 重定向文件（`#2992` 的 `run1.log`）；
     - `agent/tools.go:577-622`：`list_findings` 仅返回探索节点的 `state: "confirmed"`，未透出 `findings.triage_state`，导致 `MainAgent` 与 `Planner` 无法区分 `confirmed` 与 `verifying`（`act=95064`）。
  3. 台账写入端另有三处缺口：
     - `agent/tools.go:1206, 1275`：`report_finding` 未将 `"name"` 列为必填且无入口非空校验，导致 `7/28`（`25%`）漏洞标题为空字符串；`AssetIDs` 未预检存在性，`act=92886` 误传探索节点 ID 时直接触发 PostgreSQL `SQLSTATE 23503` 外键错误；
     - `agent/tools.go:1472-1480`：`findingLedgerReminder` 未覆盖带实证的 `"objective_milestone"` 与 `"privilege_change"`，致使 `#14940` 取得突破后未补调 `report_finding`。

### 2.3 HTTP 服务默认端口分裂与单目标利用约束（`WP-B2`）误判同主机资产
- **数据与源码证据**：
  1. `db/assets.go:167-179` 的 `normalizeURL` 只将协议和主机名转为小写，未剥离 `http:80` 与 `https:443` 默认端口；而 `agent/tools_insert.go:38-48` 的 `recordDiscoveredHTTPService` 剥离了默认端口。两者不一致导致同一服务在 `assets` 表生成 `id=6576 (http://10.0.161.106:80)` 与 `id=6763 (http://10.0.161.106)` 两条重复记录。
  2. `agent/tools.go:862, 916-922` 校验 `effort != probe` 单目标约束时，直接判断 `len(anchors) > 1` 与 `len(routeAssets) > 1`（统计原始 `asset_id` 数量）。在真实内网单主机渗透中，一条路线先后关联同一主机的 `ip`、`service` 与子路径 `endpoint`（如 `#15136` 关联 `10.0.161.105` 的 `service 6391` 与 `endpoint 6987`；`#15146` 关联重复服务 `6576` 与 `6763`）即被误判为“多目标广度测绘路线”并拒绝 `continuation_of`（`act=103689, 106476`），被迫放弃原路线 `checkpoint` 与 `RouteHealth` 累计工时。

### 2.4 图工具 Schema 冲突、同任务产物路径拦截与看护状态透出不全
- **数据与源码证据**：
  1. `agent/tools.go:1400, 1430`：`record_fact` 同时提供批量 `facts` 数组与单条顶层字段，但 JSON Schema 顶层强制要求 `"summary"`，导致 Worker 标准批量调用 `{"intent_id": 15136, "facts": [{"summary": "..."}]}` 被 SDK 校验器直接拒绝 `4` 次（`act=95629, 96878, 103609, 107415`）。
  2. `agent/information.go:505-531, 597`：接续意图在 `<taskDir>/i15008` 工作时引用同路线前序目录产物 `artifact:..\i14996\sidcheck.py`（物理路径位于同一任务根目录 `<taskDir>` 内），因未先相对于意图目录归一化就被 `ValidateArtifactPath` 的 `..` 规则拦截（`act=96669`）。
  3. `agent/tools.go:1970-2019`：`get_worker_output` 与 `get_worker_trace` 未返回 `exploration_nodes.terminal_reason`（导致 `MainAgent` 在 `act=97398` 无法识别 Watchdog 慢速终止），且对 `paused` 意图返回 `"running": true`，混淆了“执行中”与“人工挂起”。
  4. `agent/watchdog.go:53-73, 188-197`：`WatchdogReport.Validate` 要求 `classification` 与 `recommended_action` 严格配对，模型输出 `{"classification":"continue","summary":"..."}` 省略唯一对应动作 `"none"` 时触发无效重试（`backend-serve.err.log 02:40:56`）。

### 2.5 `paused` 人工卡点锁住整条主机探索与规划器高频空转唤醒
- **数据与源码证据**：
  1. 当目标某一入口（如后台登录验证码、MFA）触发 `need_human: true` 进入 `paused` 时，`ActiveIntentForRoute` 将该路线标为活跃不可接续，且规划提示词缺少“同一目标主机的免认证接口/旁路服务可另建独立路线并行测试”的明确规则，在夜间无人值守测试中容易造成整台目标主机停测。
  2. `#3281` 中 Planner 共唤醒 `92` 轮（累计耗时 `111.6` 分钟），其中 **`34` 轮（`37.0%`）未执行任何派单、转向、终止或目标证明操作**；同时每轮平均执行 `3.89` 步工具调用（`node_detail` `107` 次、`get_worker_output` `72` 次、`list_facts` `53` 次、`get_worker_trace` `50` 次）。核查 `agent/planner.go:267-277` 发现：`renderTriggers` 在 `done` 事件中只输出新事实编号（不含单行摘要），在 `watchdog_terminated` 事件中指令模型“请读取执行过程”，诱导 Planner 每轮额外发起多次详情读取。

---

## 3. 外部一手规范与前沿研究依据

| 问题域 | 一手规范 / 源码 / 论文依据 | 关键事实与工程启示 |
|---|---|---|
| **明文 HTTP 代理连接串流** | [`lqqyt2423/go-mitmproxy` v1.9.2 `proxy/attacker.go:195-215, 588-612`](https://github.com/lqqyt2423/go-mitmproxy/blob/v1.9.2/proxy/attacker.go)；Go 标准库 [`golang/go#19895`](https://github.com/golang/go/issues/19895) | `go-mitmproxy` 的 `ConnContext.ServerConn` 绑定在客户端连接上且固定返回单套接字 `cw`；对明文 HTTP 流启用其原生支持的 `Flow.UseSeparateClient = true` 可切换至标准 `http.Transport` 连接池，按目标 `scheme://host:port` 独立管理上游连接并保留出口代理回调。 |
| **PowerShell 5.1 与 Python 编码规范** | Microsoft Learn [`about_Character_Encoding` (PowerShell 5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1)；Python 官方文档 [`PYTHONUTF8` (PEP 540)](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONUTF8) | PowerShell 5.1 中 `Get-Content` 对无 BOM 文件默认使用系统 ANSI 代码页，而 `Out-File` / `>` 使用 `-Encoding utf8` 会强制写入 3 字节 BOM；仅对只读 cmdlet 配置 `$PSDefaultParameterValues` 并配合 `PYTHONUTF8=1`，可在消除中文解码损坏的同时保持写入字节流纯净。 |
| **自主渗透确定性漏洞核验** | XBOW 官方文档 [*Interpreting XBOW results*](https://docs.xbow.com/console/guidance/interpreting-results)；Stanford / CMU [*ARTEMIS* (ICLR 2026)](https://proceedings.iclr.cc/paper_files/paper/2026/file/0410c2ff9f872efe5a7c61a4323a5da3-Paper-Conference.pdf) | 生产级自主渗透平台区分“已验证可利用漏洞”与“信息类线索”，核验器直接关联执行层捕获的原始响应体与命令记录，避免因模型摘录格式差异遗漏真实漏洞，同时持续过滤纯登录页等无影响响应。 |

---

## 4. 分模块修复方案设计

### 4.1 模块一：修复 `:8788` 录制代理明文 HTTP 跨目标串流（`traffic/traffic.go`）

- **改动位置**：`traffic/traffic.go:682`（`sink.Requestheaders`）与 `traffic/traffic.go:386-425`（`OpenWith`）。
- **具体设计**：
  1. 在 `sink.Requestheaders(f *mproxy.Flow)` 完成出口门禁校验（`gateEgress(f)`）与代理鉴权头清理后，当请求为明文 HTTP（`f.Request != nil && f.Request.URL != nil && strings.EqualFold(f.Request.URL.Scheme, "http")`）时，显式设置 `f.UseSeparateClient = true`。
  2. 设置该标志后，`go-mitmproxy` 自动走 `attacker.client`（标准 `*http.Client` + `*http.Transport`），按真实目标 `host:port` 独立拨号与复用上游空闲连接，仍完整经过 `p.SetUpstreamProxy` 注册的 `t.egressDecision(req)` 出口范围门禁及 `Response` 录制钩子，彻底消除单个客户端 Keep-Alive 代理连接跨内网主机复用同一套接字导致的响应串流与 `Unsolicited response` 异常。
- **兼容性与成本**：仅改动 `sink.Requestheaders` 3 行代码，不修改 HTTPS `CONNECT` 隧道与 WebSocket 升级路径，无需分支维护 `go-mitmproxy`。

### 4.2 模块二：Windows PowerShell 5.1 只读编码与产物 BOM 解码（`third_party/norma/tool/task.go`、`agent/bashenv.go`、`server/finding_triage.go`）

- **改动位置**：
  - `third_party/norma/tool/task.go:787`（`windowsPowerShellPrelude`）
  - `agent/bashenv.go:19`（`bashEnv`）
  - `server/finding_triage.go:343`（`readFileHead`）
- **具体设计**：
  1. **PowerShell 只读 cmdlet 默认 UTF-8 解码**：在 `windowsPowerShellPrelude` 中追加：
     ```powershell
     $PSDefaultParameterValues['Get-Content:Encoding'] = 'utf8';
     $PSDefaultParameterValues['Select-String:Encoding'] = 'utf8';
     $PSDefaultParameterValues['Import-Csv:Encoding'] = 'utf8';
     ```
     不设置 `Out-File:Encoding` 与 `Set-Content:Encoding`，避免 PowerShell 5.1 在二进制载荷与请求体文件头部插入 `0xEF 0xBB 0xBF` BOM。
  2. **Python 默认 UTF-8 模式**：在 `agent/bashenv.go` 的 `bashEnv` 返回切片中追加 `"PYTHONUTF8=1"` 与 `"PYTHONIOENCODING=utf-8"`，保证 Windows 与 Linux 下 Python 脚本读写无编码参数文件与管道时统一使用无 BOM UTF-8。
  3. **证据核验文件读取器支持 BOM 自动解码**：在 `server/finding_triage.go` 的 `readFileHead` 中，复用项目 `go.mod` 已声明的 `golang.org/x/text/encoding/unicode` 与 `golang.org/x/text/transform`，通过 `unicode.BOMOverride(unicode.UTF8.NewDecoder())` 解码读取的前 `256 KiB` 内容，自动兼容 `UTF-16LE`（`0xFF 0xFE`）、`UTF-16BE`（`0xFE 0xFF`）与 `UTF-8 BOM`，对普通无 BOM UTF-8 字节流保持原样输出。

### 4.3 模块三：漏洞台账入口强校验与非流量证据核验增强（`agent/tools.go`、`agent/triage.go`、`server/finding_triage.go`）

- **改动位置**：
  - `agent/tools.go:577-622, 1198-1286, 1467-1482`
  - `agent/triage.go:192-375`
  - `server/finding_triage.go:271-318`
- **具体设计**：
  1. **`report_finding` 标题合成与资产外键预检**：
     - 保持 `"name"` 在 JSON Schema 中可选（兼容既有调用方并防止收尾阶段因缺省标题丢弃已确认漏洞）；当 `strings.TrimSpace(a.Name) == ""` 时，在入口依次用 `oneLineRunes(strings.TrimSpace(a.Summary), 80)` 与 `strings.TrimSpace(a.VulnClass)` 自动合成标题，杜绝空标题记录进入 `findings` 表。
     - 在调用 `RecordFinding` 前校验 `pidList(a.AssetIDs)`：若传入的 ID 在 `assets` 表中不存在，立即返回明确错误（提示区分资产 ID 与探索节点 ID 空间，可用 `list_assets` 查询），避免触发底层数据库 `exploration_anchors_asset_id_fkey` 外键报错。
  2. **扩大本意图真实输出核验覆盖面（`server/finding_triage.go`）**：
     - 将 `store.ToolOutputsForFindingCorroboration(intentID, activityIDs, 100)` 的查询上限由 `40` 调至现有接口已支持的 `100`，覆盖 `standard`/`deep` 长会话中前期的漏洞利用回显。
     - 当 `intentID > 0` 时，除显式传入的 `artifact:` 引用外，自动扫描本意图专属目录 `<taskDir>/i<intentID>/` 下由 `http_request` 生成的最近 `20` 个 `http-*.body` 响应快照文件（单个读取上限 `256 KiB`，总附加读取上限 `2 MiB`，均经 `confinedFile` 校验符号链接边界），使关闭全局流量捕获时的 `http_request` 真实响应自动参与核验。
  3. **`ExtractEvidenceAnchors` 通用结构化回显提取（`agent/triage.go`）**：
     - **“命令 → 响应”同行分离**：当单行包含 ` -> `、` => ` 或 ` → ` 时，将分隔符右侧子串作为独立候选送入 `appendEvidenceAnchor`（保持 `>= 16` 字符、`!hasCommandPrefix`、`!hasGenericHTTPHeader`、`hasASCIIData` 全部校验），解决 `curl ... -> HTTP 200 ...` 因行首命令前缀导致行尾真实回显被丢弃的问题。
     - **双引号机器特征串提取**：新增 `extractInlineDoubleQuotedSpans(line)`（处理 `\"` 转义），提取长度 `>= 16` 且满足 `hasASCIIData` 的双引号内联文本，与单反引号提取规则一致。
     - **多键值 JSON 前缀锚点**：对 `extractBalancedJSONSpans` 提取出的 JSON 对象，若去除了首尾大括号后长度 `>= 20` 且包含至少 2 处 `":` 键值分隔，同步保留去掉末尾 `}` 的前缀片段作为候选锚点，兼容模型在报告中节选长 JSON 响应前几个字段的常见写法。
     - `MatchEvidenceInOutputs` 保持至少命中 1 条 `>= 20` 字符锚点或 2 条不同短锚点、且排除纯密码登录表单页（`isLoginFormOnly`）的严格标准不变，不包含任何靶场特定词条。
  4. **高价值突破补登提醒与状态透明化**：
     - `agent/tools.go:1472` 的 `findingLedgerReminder` 在 `t.writes.Findings == 0` 时，除 `"finding_written"` 与带证据的 `"validated_weakness"` 外，对附带非空 `evidence` 或 `evidence_refs` 的 `"objective_milestone"` 与 `"privilege_change"` 同样附加补登提醒。
     - `list_findings` 与 `plannerOverviewData().finding_list` 查询并填充每条漏洞在 `findings` 表的 `triage_state` 字段（`confirmed` / `verifying` / `rejected`），供 `Planner` 与 `MainAgent` 准确识别核验状态。

### 4.4 模块四：HTTP 服务默认端口统一与按归属主机计数的单目标约束（`db/assets.go`、`agent/tools.go`）

- **改动位置**：
  - `db/assets.go:167-179`（`normalizeURL`）
  - `agent/tools.go:862-864, 916-922`（`addOneIntent`）
- **具体设计**：
  1. **统一 HTTP/HTTPS 默认端口归一化**：在 `db/assets.go` 的 `normalizeURL` 中，当 `u.Scheme == "http" && u.Port() == "80"` 或 `u.Scheme == "https" && u.Port() == "443"` 时，使用 `u.Hostname()` 重建 `u.Host`（IPv6 地址保留方括号），与 `recordDiscoveredHTTPService`（`agent/tools_insert.go:38-48`）生成完全一致的规范化 URL，确保 `UpsertHTTPService` 的 `ON CONFLICT (url)` 唯一键稳定命中同一条资产。存量数据无需强制破坏性迁移，后续按归属主机合并计算即可自然兼容。
  2. **按独立目标主机数（Target Host Count）判定单目标利用意图**：
     - 在 `agent` 包新增辅助函数 `countDistinctTargetHosts(as *db.AssetStore, assetIDs []int64) (int, error)`：当 `len(assetIDs) <= 1` 或 `as == nil` 时直接返回 `len(assetIDs)`；当 `len(assetIDs) > 1` 时批量读取对应 `db.Asset`，按优先级提取每条资产的归属主机键：
       - 若 `IP != ""`：键为 `"host:" + strings.ToLower(strings.TrimSpace(IP))`；
       - 否则若 `Domain != ""`：键为 `"host:" + db.DomainKey(Domain)`；
       - 否则若 `URL != ""`：解析 `Hostname()` 作为 `"host:" + host`；
       - 否则（如离线 `app` 资产）：键为 `fmt.Sprintf("asset:%d", id)`。
     - 将 `addOneIntent` 中 `:862`（新建意图）与 `:920`（接续路线合并资产）的两处 `len(...) > 1` 替换为 `distinctHosts > 1`。
     - 效果：同一台内网主机下的 `ip`、`service`（含历史端口重复项）与多个子路径 `endpoint` 归属为 `1` 台目标主机，既允许单点深挖路线跨棒沉淀子接口并正常使用 `continuation_of` 接续，又继续严格拦截将多台不同主机塞入同一条 `standard`/`deep` 意图的打包行为。

### 4.5 模块五：图工具参数一致性、同任务跨意图产物解析与看护可观测性（`agent/tools.go`、`agent/information.go`、`agent/watchdog.go`）

- **改动位置**：
  - `agent/tools.go:1430, 1970-2019, 2072-2155`
  - `agent/information.go:505-531`
  - `agent/watchdog.go:188-197`
- **具体设计**：
  1. **`record_fact` 兼容纯批量入参**：移除 `agent/tools.go:1430` `obj(..., "summary")` 中的顶层 `"summary"` 必填约束；在 handler 入口若 `!batch && strings.TrimSpace(a.factItem.Summary) == ""` 或批量数组为空时 fast-fail 报错，批量模式下由每条元素的 `normalizeFactInput` 独立校验 `summary` 非空。
  2. **同任务目录内跨意图相对 `artifact:` 路径归一化**：在 `agent/information.go` 的 `normalizeArtifactPath` 中，若输入路径含 `..` 且 `t.artifactRoots` 包含意图目录 `<taskDir>/i<intentID>` 与任务根目录 `<taskDir>`，先基于意图目录执行 `filepath.Clean(filepath.Join(intentDir, filepath.FromSlash(p)))`；当清理后的路径严格位于 `<taskDir>` 内部时，转换为相对于 `<taskDir>` 的无 `..` 相对路径（如 `i14996/sidcheck.py`），再交由后续 `db.ValidateArtifactPath` 与 `EvalSymlinks` 校验；越出 `<taskDir>` 的任何路径继续直接报错拒绝。
  3. **补齐意图终态原因与 `paused` 状态表达**：
     - 在 `get_worker_output` 与 `get_worker_trace` 返回结构中，当 `intentNode.TerminalReason != ""` 时输出 `"terminal_reason": intentNode.TerminalReason`。
     - 在 `get_worker_output` 的非终态分支中，按 `intentNode.State == "paused"` 区分返回 `"running": false, "paused": true` 与对应说明文案（明确处于等待人工介入状态），仅在 `open` / `running` 时返回 `"running": true`。
  4. **Watchdog 裁决报告缺省动作补全**：在 `ParseWatchdogReport` 调用 `Validate()` 前，仅当 `strings.TrimSpace(report.RecommendedAction) == ""` 时，按 `Classification` 的唯一合法映射补全（`continue → none`、`terminate → kill`、`ask_user → ask_user`、`provider_error → retry_provider`）；若模型显式输出了不匹配的动作值，仍由 `Validate()` 原样报错拦截。

### 4.6 模块六：`paused` 人工卡点旁路解耦与规划器唤醒提效（`agent/tools_overview.go`、`agent/planner.go`、`server/engine.go`）

- **改动位置**：
  - `agent/tools_overview.go`（`routes` 账本投影）
  - `agent/planner.go:251-295, 398-401, 429`
  - `server/engine.go:1261-1273`
- **具体设计**：
  1. **`paused` 路线的同主机免卡点方向解耦**：
     - 在 `plannerOverviewData()` 的 `routes` 条目中，若该路线存在 `state == "paused"` 的意图，显式附带 `"paused_intent_id"` 与最近一条 `need_human` 事实摘要。
     - 更新 `plannerDefaultTmpl` 规则：某条路线因登录验证码、MFA 或高危审批处于 `paused` 时，保留原路线等待人工恢复（不重复派发撞同一卡点的意图），但若该目标主机仍存在免认证接口、公开资源包、其他开放端口或不同攻击机理，应当新建独立路线（不传 `continuation_of`）并行探测，避免单点人工卡点造成整台主机长期停测。
  2. **`renderTriggers` 自包含增量摘要，减少规划轮内多余工具往返**：
     - 在 `agent/planner.go:271` 的 `"done"` 分支中，将 `factIDsYielded` 扩展为输出本次新产出事实的紧凑单行摘要（最多 5 条，每条截断至 120 字符，格式 `#id [fact_type] summary`），省去 Planner 为查看刚产出事实而逐个调用 `node_detail` 的额外模型轮次。
     - 在 `:267` 的 `"watchdog_terminated"` 分支中，附带该路线最新 `checkpoint` 的单行摘要（含已排除手段与下一步建议），并将提示文案由“请读取执行过程”改为“优先依据最新 checkpoint 与已写回事实判断后续方向，仅在摘要不足以裁决时按需查 `get_worker_trace`”。
  3. **全满载且开启 Watchdog 时的空闲心跳抑制（权衡说明）**：
     - **现状与开销**：`server/engine.go:1267` 每 `300s`（`plan_heartbeat_seconds`）触发一次无变动 `heartbeat` 规划轮；在 `#3281` 中产生了大量 0 动作规划轮次。
     - **方案设计**：当 `heartbeat` 定时器触发且 `len(triggers) == 0` 时，若同时满足以下四个条件：① `e.m.WatchdogEnabled() == true`（运行看护已在后台每 5 秒巡检所有在跑 Worker）；② 当前任务所有目标仍未达成；③ 在跑 Worker 数量已打满任务并发槽位（`runningCount >= workerLimit`）；④ 前沿排队意图非空（`openCount > 0`，即任意 Worker 一旦结束立刻有排队意图可领，且结束本身会触发 `edge` 唤醒），则跳过本次空转 `heartbeat` LLM 调用，仅重置定时器。
     - **风险与成本评估**：代码仅在 `plannerLoop` 的 `heartbeat` 分支增加约 12 行只读状态判断；唯一潜在影响是当队列已满载时，Planner 不会在无事件发生的第 5 分钟主动介入 `steer_work`（但 Watchdog 仍在第 8/10/20 分钟正常执行看护，且任一 Worker 完成、上报漏洞或被 Watchdog 终止均会毫秒级通过 `edge` 唤醒 Planner）。预计可减少 `30%+` 的纯空转规划轮次，且不影响空闲停摆恢复（`runningCount == 0 && openCount == 0` 时必定正常唤醒）。该子项可在讨论确认后决定是否随本轮一并纳入。

---

## 5. 改动文件清单与验证标准

| 模块 | 涉及文件与函数 | 验证方式（单元测试与集成回归） |
|---|---|---|
| **模块一** | `traffic/traffic.go` (`sink.Requestheaders`) | 构造单条 Keep-Alive 代理客户端连接连续请求两个不同端口的本地 `httptest.Server`（含中途取消请求场景），验证响应严格对应各自目标且无串流报错 |
| **模块二** | `third_party/norma/tool/task.go` (`windowsPowerShellPrelude`)、`agent/bashenv.go` (`bashEnv`)、`server/finding_triage.go` (`readFileHead`) | ① Windows 下验证无 BOM 中文 JSON 经 `Get-Content \| ConvertFrom-Json` 解析成功，且 `Set-Content` / `>` 不向二进制文件注入意外损坏；② 构造含 `UTF-16LE BOM` 与 `UTF-8 BOM` 的产物文件，验证 `corroborateFromToolOutputs` 正常命中锚点 |
| **模块三** | `agent/tools.go` (`addFinding`、`recordFact`、`listFindings`)、`agent/triage.go` (`ExtractEvidenceAnchors`)、`server/finding_triage.go` (`corroborateFromToolOutputs`) | ① `report_finding` 缺省 `name` 自动由 `summary` 合成非空标题，不存在的 `asset_ids` 立即返回明确错误；② 覆盖 `curl ... -> resp` 复合行、双引号特征串、多键值 JSON 前缀及 `<runDir>/http-*.body` 核验晋升用例，同时保持纯登录页与版本猜测拦截率 `100%`；③ `list_findings` 正确返回 `triage_state` |
| **模块四** | `db/assets.go` (`normalizeURL`)、`agent/tools.go` (`addOneIntent`、`countDistinctTargetHosts`) | ① `UpsertHTTPService` 分别写入 `http://10.0.0.5:80` 与 `http://10.0.0.5` 返回同一资产 ID；② 同一 IP 下的 `[ip, service, endpoint]` 在 `effort=standard/deep` 新建与 `continuation_of` 接续时均放行，两台不同 IP 的资产组合仍被确定性拒绝 |
| **模块五** | `agent/tools.go` (`recordFact`、`getWorkerOutput`、`getWorkerTrace`)、`agent/information.go` (`normalizeArtifactPath`)、`agent/watchdog.go` (`ParseWatchdogReport`) | ① `record_fact` 仅传 `facts` 数组与 `intent_id` 时成功入库；② `artifact:../i100/out.txt` 归一为任务内 `i100/out.txt`，越出任务目录的 `../../etc` 仍被拒绝；③ `get_worker_output` 对 `paused` 返回 `running=false` 并携带 `terminal_reason`；④ Watchdog 省略 `recommended_action` 自动补全，冲突动作继续报错 |
| **模块六** | `agent/tools_overview.go`、`agent/planner.go` (`renderTriggers`、`plannerDefaultTmpl`)、`server/engine.go` (`plannerLoop`) | ① `renderTriggers` 正确内联新产出事实摘要与终止 `checkpoint` 摘要；② 验证满载 + Watchdog 开启时跳过空 `heartbeat`，而槽位未满或队列为空时正常触发巡检 |
