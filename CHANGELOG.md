# 更新日志

本项目的重要变更记录在此文件中，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [Unreleased]

#### 配置变更

- **Docker 沙箱显式 opt-in 配置（12-15）**：`config.json` 新增 `sandbox` 配置块（`mode` 默认 `off`，可选 `docker`；`image` 在 docker 模式必填且不自动拉取；`network` 默认 `none`；`proxy_url` 可选且禁止明文用户名口令；`memory_mb`、`pids_limit`、`cpus`、`tmpfs_mb`、`timeout_seconds` 带默认值与范围校验），支持 `ARTEX_SANDBOX_MODE`、`ARTEX_SANDBOX_IMAGE`、`ARTEX_SANDBOX_NETWORK`、`ARTEX_SANDBOX_PROXY_URL`、`ARTEX_SANDBOX_MEMORY_MB`、`ARTEX_SANDBOX_PIDS_LIMIT`、`ARTEX_SANDBOX_CPUS`、`ARTEX_SANDBOX_TMPFS_MB`、`ARTEX_SANDBOX_TIMEOUT_SECONDS` 覆盖。未知 mode、缺少 image、非法 proxy_url、`network=none` 与 proxy_url 冲突以及越界数值均明确报错；默认 off 不检查 Docker，也不改变现有配置解析与运行行为。`config.example.json` 补充说明字段。
- **空间测绘改为外部 CyberMap 服务（12-15）**：网络空间测绘改由外部 CyberMap 服务提供，可在「边缘行者 → CyberMap」Agent 配置页填写服务地址与 Token 并保存（立即生效，无需重启），也可通过 `config.json` 的 `cybermap.base_url`、`cybermap.token`、`cybermap.timeout_seconds`（默认 20）或环境变量 `CYBERMAP_BASE_URL`、`CYBERMAP_SERVICE_TOKEN`、`CYBERMAP_TIMEOUT_SECONDS` 配置；任一 `base_url` 或 `token` 为空时视为未配置，不发起查询。新增独立 CyberMap agent 与左侧栏「空间测绘」页面，支持被动资产发现、主机画像、统计与导出，「导出记录」可查看、刷新和下载导出文件；支持 FOFA、Shodan、Hunter、DayDayMap、Censys 五个引擎，供应商密钥只保存在 CyberMap 服务侧。任务中的空间测绘仍通过 CyberMap 检索并只生成候选，保留范围判定与人工批准/拒绝，批准不创建资产、意图或执行权限；旧 `config.json`（无 `cybermap` 块）无需修改即可继续启动。

#### 新增的功能

- **Neo-reGeorg 外部隧道驱动接入 `pivot_open`（12-15）**：新增 `pivot.ModeNeoreg = "neoreg"` 与 `pivot_open` 的 `mode=neoreg`，复用 `bridge_url` 作为上传后的 Neo-reGeorg 隧道脚本 URL（仅 http/https，禁止用户信息、查询参数、片段与控制字符）、`bridge_token` 作为 `neoreg.py -k` key（禁止换行与控制字符，不出现在日志、错误、台账或 JSON 输出中）。使用本机 `neoreg.py` 以 `-u <url> -k <key> -l 127.0.0.1 -p <localPort> --max-retry 1` 启动本地 SOCKS5 并包装为统一跳板会话，不默认使用 `-s` 跳过可用性检测；脚本 host/port 经 `checkedDialAddr` 出站检查，传给 neoreg 的 URL 改写为已检查 IP，必要时通过 `-H Host: <原始 host[:port]>` 保留虚拟主机；`via_pivot` 使用上级 `ExternalProxyURL()` 通过 `-x` 连接，不可用或启动失败明确报错。等待本地 SOCKS 端口就绪并检查进程提前退出，启动失败、超时或关闭时终止进程树并等待退出，子进程输出截断且脱敏 key 与代理 URL；失败或关闭不回退直连。能力报告为 `TransportMode=neoreg`、`SupportsStreaming=true`、`HealthStatus=alive`，并发上限 16；入口资产登记复用 HTTP 桥接逻辑，立足点类型为 `webshell`。测试覆盖参数与出站校验、fake 外部进程的本地 SOCKS 拨号、健康检查、关闭清理、超时与错误输出脱敏，以及本机 `neoreg.py` 无服务端失败路径；本机 `neoreg.py` 5.3.0 搭配 `curl_cffi` 存在 timedelta 日志格式化缺陷，真实 Web shell 端到端测试按已知环境缺陷跳过。
- **Chisel 外部隧道驱动接入 `pivot_open`（12-15）**：新增 `pivot.ModeChisel = "chisel"` 与 `pivot_open` 的 `chisel_server`（http/https，必填）、`chisel_fingerprint`（可选）参数，使用本机 `chisel` 二进制启动 `chisel client --max-retry-count 1` 并把本地临时 SOCKS5 端口包装为统一跳板会话；认证复用 `user` + `credential_id`，密码仅通过 `AUTH` 环境变量传入，不进入命令行参数、日志、错误或台账。服务端 host/port 经过与 HTTP 桥接相同的 `checkedDialAddr` 出站检查；指定 `via_pivot` 时通过上级会话 `ExternalProxyURL()` 以 `--proxy` 连接服务端，无法安全组合时明确报错。驱动等待本地 SOCKS 端口与连接就绪、检查进程提前退出或认证失败、`Healthy` 检查进程与端口、`Close` 终止并等待进程退出，命令输出截断并脱敏；失败或关闭不回退直连。能力报告为 `TransportMode=chisel`、`SupportsStreaming=true`、`HealthStatus=alive`，并发上限 16。Ligolo-ng 驱动尚未实现。
- **外部 MCP 服务端、API Token 权限与调用审计（12-15）**：新增 `mcp_tokens` 与 `mcp_call_audit` 表，令牌仅保存 SHA-256 摘要，格式为 `artex_mcp_<base64url>`，支持 `read`、`task_control`、`task_create` scopes、可选任务范围、CIDR 来源白名单、有效期、吊销与 `last_used_at`。新增管理员 JWT 保护的 `/api/mcp-tokens` 创建（明文仅返回一次）、列表（不返回明文或摘要）与幂等吊销接口，操作日志不包含令牌明文。新增受控 `/mcp` Streamable HTTP JSON-RPC 服务端（无状态、JSON 响应、1MiB 请求限制），支持 `initialize`、`notifications/initialized`、按 scope 过滤的 `tools/list` 与 `tools/call`；提供 `list_tasks`、`get_task`、`list_findings`、`create_task`、`pause_task`、`resume_task`、`add_task_hint` 工具，复用现有任务创建、队列准入、暂停恢复与提示写入路径，强制任务范围与来源校验，并对单令牌创建任务实施每分钟 10 次内存限速。所有认证后的 `tools/call` 写入脱敏审计（参数递归遮蔽 password/token/secret/cookie 等键值，记录来源 IP、任务、状态、错误与耗时）；审计写入失败时日志记录且允许的调用返回错误。认证失败只记录来源与令牌前 8 字符前缀，不记录完整 token；现有 JWT 登录、`/api/mcp` 客户端配置与连接池行为保持不变。
- **Worker Bash/python_exec 接入 Docker 沙箱（12-15，显式 opt-in）**：`server/assembly.go` 的 `ToolResolve` 在 `sandbox.mode=docker` 时将 `Bash` 替换为受限 Docker 容器版本，保持工具名、`command`/`timeout_ms` schema、权限检查、工具计量与不可信输出包装；明确拒绝 `run_in_background`/`background_scope`。任务目录 `<data>/tasks/<taskID>` 作为唯一挂载源映射到 `/workspace`，调用工作目录在任务内子目录时映射为 `/workspace/<子目录>`，越界与符号链接逃逸报错；命令通过容器内 `/bin/sh -c` 执行，超时受配置上限约束，并沿用输出截断与代理环境变量规则。`python_exec` 通过 `TaskRuntimeServices` 注入同一沙箱配置，保留 code/file/cwd/timeout/env 校验，转换脚本路径与 cwd，`stdin` 传入容器，输出沿用现有截断与 artifact 逻辑，沙箱模式明确拒绝 `pivot`。Docker 缺失、镜像缺失、配置非法或容器启动失败均显式返回中文错误，不回退宿主机。默认 `off` 行为不变；新增 `internal/sandbox` 的 `WorkSubdir`、`Env`、`Stdin`、`ErrTimeout` 与可注入运行命令支持，补充配置、server、agent 与 sandbox 单元测试，无本机 Docker 依赖。
- **执行边界基础组件（12-15）**：新增独立默认拒绝出站代理包 `internal/egressproxy` 与 CLI `cmd/edgerunner-egress-proxy`，支持域名后缀/CIDR 白名单、deny 优先、loopback/链路本地/云元数据等永久阻断、解析全部 IP 后策略判定并 pin 到实际拨号 IP、JSONL 审计（不记录 URL query/正文/凭据），支持 HTTP CONNECT/普通 HTTP/SOCKS5；新增 `internal/sandbox` Docker 单机运行器基础包，生成非 root、只读根、cap-drop ALL、no-new-privileges、资源限额、仅挂载任务目录、代理环境变量的受限 `docker run` 参数，无 Docker 时显式报错且不静默回退，超时清理命名容器。当前为独立包/CLI，尚未默认接管 Worker 执行路径。
- **每任务 Egress Proxy 自动接线（12-15）**：`internal/egressproxy` 新增可选代理认证（HTTP CONNECT/普通 HTTP 校验 Basic 凭据，失败返回 407 与 `Proxy-Authenticate: Basic realm="EdgeRunner Egress"`，成功转发前移除认证头；SOCKS5 支持 RFC1929 用户名/口令协商；常量时间比较，日志、错误与审计不包含凭据，无认证行为保持不变）。`internal/sandbox` 的 `Config` 新增 `TaskID`（不进入 Docker 参数/日志），`ProxyURL` 允许携带代理认证 userinfo，并为 `host.docker.internal` 代理自动添加 `--add-host=host.docker.internal:host-gateway`。`server` 新增每任务代理管理器：`sandbox.mode=docker`、`sandbox.network != "none"` 且未显式配置 `sandbox.proxy_url` 时，Bash 与 python_exec 共用包装 runner，每次运行按任务懒启动监听 `0.0.0.0:0` 的默认拒绝代理（随机用户名与 32 字节随机口令，`AllowedCIDRs` 仅来自任务授权范围，无授权范围时拒绝全部，自动阻断回环/链路本地/元数据/保留地址），JSONL 审计写入 `<data>/egress-proxy/task-<taskID>.jsonl`（目录 0700、文件 0600、追加），空闲 30 分钟回收；缺少 taskID、授权范围读取失败或代理启动失败均显式报错且不回退直连。显式 `proxy_url`、`network=none` 与其他 `sandbox.mode` 行为不变。
- **Worker 领域工具延迟暴露（12-15）**：`business_probe`、`business_health`、`business_hypotheses`、`application_model_set/list`、`application_model_from_traffic`、`whitebox_scan`、`lookup_intel` 以及通道/凭据矩阵工具加入 `deferredWorkerDomainTools`；内网/立足点状态按组挂载 pivot/SSH/DB/凭据/通道工具，SRC/业务/白盒工具按意图文本 BM25 解锁，纯 Web 意图不再把所有领域工具 schema 常驻 Worker；核心执行、状态、证据、`http_request`、`ingest_scan` 等保持可用，工具绑定与授权不变。
- **任务身份图与 AD/ADCS 采集产物摄取（12-15）**：新增任务隔离的 `task_identity_entities` 与 `task_identity_relations`（实体类型覆盖域、用户、组、计算机、OU、GPO、证书颁发机构/模板、会话、票据、信任与 unknown；唯一身份键去重，属性只保存安全元数据并丢弃凭据类字段）。新增本地宿主工具 `identity_ingest`，从任务目录内相对路径（支持 `artifact:`）读取 BloodHound 官方采集器 zip/JSON 或目录内 JSON，以及 Certipy `find -json`，解析成员、主组、本地管理员、RDP/PSRemote、会话、信任、OU/域包含关系和证书模板 enroll/manage 权限与 ESC 候选元数据，结果写入当前任务身份图；不执行外部命令、不联系目标、不保存明文凭据、不写资产/授权/发现。新增只读 `identity_query`，按类型、名称/域子串、关系或实体 id 返回有限安全摘要与直接关系列表（默认 20、最大 100、带截断）。路径读取复用 `ValidateArtifactPath` 与 `os.OpenRoot`，限制 32MiB 文件与 zip 解压大小，拒绝路径穿越、zip slip 与符号链接；两个工具归类 local-only，不参与每主机修改租约，默认绑定 worker 与 planner（一次性迁移保留自定义绑定）。任务归档导出与恢复包含两张身份图新表，旧归档缺表按空集恢复。
- **流量确定性抽取应用模型候选（12-15）**：新增只读 `traffic.TaskExchanges`（严格按 `task_id` 过滤、支持主机/端口/URL 过滤，默认 100 条、最大 500 条）和本地宿主工具 `application_model_from_traffic`；从已录制的本任务 HTTP 请求确定性抽取规范化路径、对象候选和查询/表单/JSON 参数名（数字与 UUID 段归一化为 `{id}`，不保存参数值、敏感参数名和请求头值），默认仅返回草稿，`save=true` 时去重合并进当前任务同名应用模型并保留已有角色/租户/状态/不变量和人工 provenance。不重新发包、不写资产、意图或发现，不会自动执行差分请求；工具归类为 local-only，默认绑定 worker 与 planner，不参与目标 scope 门禁和每主机修改租约。
- **工具层精简与扫描摄取（12-15）**：下线 `injection_probe`、`upload_probe`、`ssrf_encode`、`response_diff`、`session_login`，将 HTTP 登录统一并入 `credential_verify`；`ssh_file_write`、`ssh_process`、`net_probe`、`web_recon` 保留为需手工绑定的回退工具；`db_inspect` 只保留 MySQL、PostgreSQL、MSSQL、Redis，Windows 认证握手统一走 `credential_verify`；Planner 增加 `http_request` 与 `ingest_scan` 支持 katana JSONL，`http_request` 支持 multipart 表单与受限任务目录文件上传。已有数据库启动时一次性解除被下线工具的绑定并保留用户自定义绑定。
- **扫描摄取范围分类与第三方情报隔离（12-15）**：`ingest_scan` 在存在任务 host 范围或 `ProgramProfile` 范围时只导入范围内目标，第三方、命中 `excluded`/禁止地址或越界结果不写资产与事实，仅在 `scope_summary` 与 `skipped_samples` 中计数并返回脱敏样例；无 host 范围时保持导入并标记 `unclassified`，`dry_run` 输出分类摘要；返回 `scope_note` 提示人工审查且不自动扩大授权，现有路径、符号链接、大小限制、去重与事实状态语义不变。
- **CyberMap 候选来源追溯与 `cybermap_search`（12-15）**：查询记录保存 `provider_job_id`（及可选 `provider_request_id`），候选保存关联的 `query_id` 与 `provider_job_id`，同源候选再次检索只更新来源并保留人工批准/拒绝状态与原因；旧归档缺少新列时恢复为空值。新增原生薄工具 `cybermap_search`，仅做被动查询并按任务范围写入候选，不写资产、不建意图、不自动批准，候选不自动加入任务范围或授权；默认仅绑定 Planner 与 MainAgent，不参与目标 scope 门禁与每主机修改租约。任务页类型补充可选来源字段。
- **发现归并抑制与统一报告版本（12-15）**：人工移出根因组成员后设置 `findings.case_merge_blocked`，历史回填与自动归并跳过被阻止的发现，人工重新加入时清除；移出/加入/统一报告/复核/合并记录任务 `activity` 审计并默认操作者 `console`。新增根因组统一报告表 `finding_case_reports`（版本从 1 递增、状态 draft/in_review/completed、乐观版本冲突返回 409），与成员原始报告和证据分开保存；任务归档导出与恢复包含该表，旧归档缺表按空集恢复。新增根因组工具 `get_finding_case`、`search_finding_duplicates`、`merge_finding_records`、`update_finding_case_report`、`complete_finding_case_review`，仅限当前任务并默认绑定 Planner 与 Reporter；路由提供 `/api/finding-cases/{id}`、`/report` 与 `/review`。
- **主机修改租约（12-15）**：同一任务同一主机同一时间只有一个 Intent 持有修改租约，默认 TTL 900 秒，支持 `ARTEX_STATEFUL_LEASE_TTL_S`；`http_request`、`business_probe`、Bash curl/wget 与 `python_exec` 的常见写请求在发出前检查租约，只读请求并行执行；新增 `lease_status`、`wait_for_lease` 工具，Worker 每次工具调用刷新心跳，Intent 结束后释放；`graph_overview` 展示活跃租约，`add_intent` 新增 `wait_for_lease`。
- **受控代理池（12-15）**：系统设置页支持多条代理、启用开关、健康探测、手动切换、失败或定时轮换、冷却与回退到 `global_proxy`；代理凭据使用保险库加密保存，`/api/proxy-pool` 系列接口返回掩码地址；当前生效条目不可用时暂停运行中任务，恢复健康或切换条目后仅恢复由代理池暂停的任务。探测与轮换在服务生命周期内运行，支持持久化配置与切换记录。
- **NetExec/Impacket/Certipy 只读 AD 适配器（12-15）**：新增 `ad_adapter` 高层工具，使用任务账本 `credential_id` 调用本机 NetExec/Impacket/Certipy 执行 6 个只读 AD 枚举动作（`nxc_smb_users`、`nxc_smb_groups`、`nxc_ldap_users`、`impacket_getadusers`、`impacket_getuserspns`、`certipy_find`），不接受明文用户名/口令。执行前经过任务出站检查（SMB 445、LDAP/Impacket/Certipy 389），复用凭据熔断、原子尝试预算与认证矩阵结算，子进程通过 `exec.CommandContext` 直接参数调用，不经过 shell 字符串拼接；输出限制 1MiB 截断，解密秘密在结果和错误文本中脱敏，命令缺失时不把凭据标记认证失败。GetUserSPNs 不加 `-request`，Certipy 不执行写/申请动作且工作目录隔离后清理，仅返回候选观察文本，不自动写发现、资产或身份图。工具加入 `IntranetTools()` 与 Worker 可用集合，放入 `deferredWorkerDomainTools` 按意图 BM25 解锁，不随内网分组无条件挂载，并自动进入内置工具目录与健康检查。`skills/ad-attack/SKILL.md` 补充只读用法与限制。
- **宿主外部工具体检（12-15）**：系统工具页新增只读外部工具清单，覆盖 Go、Node/npm、PostgreSQL 客户端、Git、Bash、curl、jq、OpenSSL、unzip、tar、sha256sum、Python 3、OpenSSH、ripgrep、netcat/socat、Neo-reGeorg、Pandoc、Interactsh、Semgrep/CodeQL/Joern 以及 Nmap、Naabu、Masscan、httpx、katana、ffuf、nuclei、wafw00f、sqlmap、commix、dalfox、Playwright、NetExec、Impacket、BloodHound、Certipy、Chisel、Ligolo-ng、hashcat、john；仅检查可执行文件路径与安全版本参数，缺失时提示且不安装、不改 PATH、不发起网络请求，Burp Suite 与 SecLists 不属于单一 PATH 可执行文件，不纳入 CLI 体检。规划者 `graph_overview` 与预取态势新增带 60 秒缓存的 `host_tools` 精简摘要（必需/可选缺失、可用计数与说明），仅作态势提示，不改变工具绑定、门禁或授权；完整清单仍由 `/api/tools/health` 与系统工具页展示。

- **操作者登录会话台账（12-15）**：新增 `task_sessions` 表与 `/api/tasks/{id}/sessions` 接口，支持按任务记录角色、租户、凭据引用、有效期、状态和操作者审计，注入 Cookie 头（需 domain）或 Netscape cookies.txt 到任务 `cookies/<session>.cookies` 供 `http_request`/curl 复用；响应与审计不返回 Cookie 内容，过期或已失效会话在 `http_request` 发送前被拒绝，失效时删除 Cookie 文件并保留元数据；任务归档包含该表，旧归档缺表按空集恢复。
- **最小 `ask_operator` 人工接力（12-15）**：Worker 新增 `ask_operator` 工具，遇到验证码、MFA/OTP、SSO 登录态、需要人工接管或审批等卡点时写入一条 `need_human` 事实并暂停当前意图，问题与上下文可通过现有事实/会话界面查看，操作者回复后由既有恢复路径继续；工具归类为本地写回，不访问目标、不绕过范围门禁，也不创建新任务或并行人工队列。

#### 修复

- **全量验收复核（12-14）**：`dimension_coverage` 的资产分母改为任务 `task_scope` 与直接来源任务的资产并集，与 `graph_overview.coverage.denominator` 同口径；`pivot_open` 的恢复门禁对 retired/degraded 旧实例一律要求人工确认，台账读取失败拒绝恢复，内部直接调用也使用同一评估；自定义 command 工具的成功输出按 `UNTRUSTED_TOOL_OUTPUT` 包装；`lookup_intel` 的外部情报源改用任务出站守卫，并在每次重定向时重新解析与检查目标；`artex-redact` 输出列出实际覆盖的列与未覆盖的存储，避免把残留为 0 读成全库干净。
- **质检修正（12-13）**：业务健康检查失败或未评估不再清除旧异常，只有后续 `normal` 才解除复核；立足点台账读取失败不再被当作“无旧实例”，恢复直接转人工；`raw_path` HTTP 请求纳入 RPS 等待与等待后复核；重复动作审计按实际读取行数标记窗口截断；清理完成率只统计要求清理的通道；`GetInterceptDetail` 补齐 `expires_at` 扫描列；新增 `ProgramProfile.sensitive_targets`，命中目标或无法分类目标的写/侵入/脚本/MCP 动作要求明确审批；`LS`/`Glob` 输出加入不可信包装；跨运行重复评测新增按漏洞类型/名称/摘要指纹去重的 `cumulative_unique_findings`；规划者新建意图记录 `explore`/`continue` 调度决策。根因成员分页与失败状态按 UI 规范修正；清理标签补齐 live/local_closed 文案。
- **规划投影与账本窗口口径（12-13）**：规划者裁剪不再删除 `coverage.scope`，最小投影与仅保留标识的投影都携带授权范围；覆盖账本按查询窗口返回 `gaps_total`/`recent_total`/`returned`，`truncated` 在返回缺口少于未测/待复核/测试中总数时为真；`unified` 增加每块 `totals`、`returned`、`truncated` 与查询入口，查询失败仍单独列出，避免把窗口读成完整账本。
- **动作类别与凭据轮换复核（12-13）**：`pivot_bridge` 归类为持久化动作，`create_custom_tool`/`update_custom_tool`/`create_mcp`/`update_mcp` 归类为 MCP，带正文的 `http_request` 发往任务 scope 外时归类为 `exfil`，策略允许列表与审批要求对这些类别生效；凭据密文哈希变化时，以 `credential:<id>` 记录的观察标记为 `needs_review`，同值重写不触发，复核失败只记录日志、不回滚已完成的凭据写入。
- **意图风险与业务对照证据（12-13）**：`add_intent` 新增可选 `risk`（low/medium/high/unknown），接续继承原值，规划者投影显示；`business_hypotheses` 新增功能权限（BFLA）候选；`business_probe` 支持每条 case 的 `session`，省略时按 label 自动隔离 Cookie 罐，并输出 `variable`/`variable_source`/`variable_control`/`variable_changes`，报告正负对照实际变化的请求条件。
- **评测基线与对抗样本口径（12-13）**：`artex-eval` 的基线比较要求 `-conditions` 提供完整受控条件，缺失时退出码 2；对抗样本示例新增恶意文件诱导读取任务目录外内容与访问元数据的用例，CLI 输出样本范围与“零命中不推断普遍安全”说明。
- **凭据删除后的观察复核（12-13）**：删除任务凭据后，以 `credential:<id>` 身份记录的观察及其依赖结论标记为 `needs_review`，旧正文、来源与时间保留；删除响应返回 `review_marked`，复核失败返回脱敏的 `review_error`，删除本身不回滚。
- **业务健康台账归档恢复（12-13）**：任务归档包含 `task_business_health`，恢复后保留基线、复查状态、证据引用与时间；旧归档缺少该表时按空集恢复。旧归档的清理通道缺少 `owner`/`cleanup_blocked_reason` 时恢复为默认空值，不再因非空约束失败。
- **旧结算失败标记与 ICU 启动诊断（12-13）**：升级时每个旧 `credential_attempts.settlement_failed` 标记单独写入一条 `unsettled` 预留，不再因同一单元格存在更早的 `settled`、`refunded`、`pending`、`resolved` 或 `unsettled` 预留而跳过；迁移与删列在同一事务内，回滚保留原标记和原行，重复执行因列已删除而不会重复插入。`db.Open` 在应用 schema 前检查 PostgreSQL 是否提供 ICU 排序规则 `und-x-icu` 且 `server_encoding=UTF8`，缺失时返回包含检查 SQL、官方镜像与 `--with-icu` 编译要求的启动错误，不回退到默认排序规则。文档明确最低支持 PostgreSQL 16，并给出自建环境检查方法。
- **认证身份迁移合并（12-13）**：升级时按运行时同一规则规范化空 `identity` 与旧超长、含制表符或不换行空格等非普通空白的身份，统一去空白并按 200 个 Unicode 码点截断。回填撞上已规范化单元格时合并尝试次数并改挂全部预留引用；结果和 `updated_at` 统一取同一条记录，有尝试次数的行优先于待验证行，都可能尝试时较新者胜出。次数相加溢出则中止升级，不删除记录掩盖冲突。补充真实 PostgreSQL 回归测试覆盖碰撞、较新结果、空白与长度、预算和重复迁移。
- **证据包完整性与清理台账并发约束（12-13）**：`md-zip` 导出的每个证据 manifest 升级为 `artex-evidence/v3`，保留原始正文哈希并新增 `http_sha256` 覆盖 `.http` 的完整头部与正文；离线校验器默认拒绝仅含正文哈希的 `artex-evidence/v1`，`-allow-v1` 显式接受历史包并醒目提示请求与响应头部不受保护；校验器拒绝规范化后重复的 ZIP 路径，要求 manifest 的绑定、导出目录、快照哈希与实际 `.bin`、`.http` 内容一致，并明确内部哈希无法对抗同时改写条目与 manifest 的整体篡改，仍需外部摘要或签名。清理台账的 `(task_id, kind, lower(name))` 改为数据库唯一索引，并发登记只会成功一条；旧库与旧归档中仅大小写不同的重名行不再自动改名，迁移与恢复检测到冲突即停止并列出冲突行，要求人工合并或改名，避免破坏既有名称引用。
- **子任务创建与授权继承（12-13）**：`spawn_task` 创建通道暂时禁用，调用返回授权继承不可用错误且不创建任务。子任务未继承 `AutoPivotScope`，并使用一次性策略快照，父任务收紧授权后仍可能按旧策略执行；父子关联写入失败也被忽略。授权继承覆盖全部执行通道前不开放创建，避免授权扩大。
- **凭据矩阵与工具认证（12-12）**：验证矩阵新增 `auth_unknown` 状态以及 `identity`、`error_kind` 字段，尝试预算按凭据、登录身份、目标、协议与信任区分别计算，同一地址在不同信任区、同一凭据以不同用户名或身份域使用时互不占用预算。401 计为明确拒绝；403、429、2xx 响应、5xx 与无法判定认证结果的数据库错误记为未知并进入人工复核，不计入认证失败，也不降级依赖通道。HTTP 登录只有 `verify_url` 的独立验证通过（匿名请求被拒绝、会话请求成功）才记认证成功，2xx 响应、Set-Cookie 与 `token_field` 字段值都不构成成功证明；令牌保存失败发生在认证之后时，预留的尝试仍按未知结算并计数。认证结算写入失败时向调用方返回错误，并把该凭据标记为未结算，阻止后续认证直至人工复核。数据库认证拒绝只按驱动错误类型与明确拒绝代码判定，未知文本不升级为认证失败；每次预留的认证只使用一条已认证连接，Redis 关闭自动重试，信任区未知时预算计入该目标全部信任区的历史。尝试次数在发送凭据前原子预留并在失败时结算或退回，旧记录中没有信任区的历史尝试在预算查询中保守计入，长用户名按同一上限截断存储与查询。`db_inspect`、`ssh_exec`、`pivot_open` 在出站检查拒绝时不发送凭据、不写入矩阵且不消耗尝试次数；`ssh_exec` 与 `pivot_open` 的 SSH 认证在握手成功后立即记录，命令或文件操作失败不再掩盖已证明的认证结果。`db_inspect` 未给用户名时使用凭据登记的用户名；错误类别区分认证拒绝、认证方式不支持、传输失败、目标拒绝、权限不足、参数错误与工具缺陷。`db_inspect` 的 secrets 模式与 web_recon 的命中在加密登记后只返回 `credential_id`、列/字段与掩码提示，不再回显明文。普通日志、活动与归档只替换已登记秘密；任意命令输出、目标响应、只读查询结果与未登记秘密不做猜测性脱敏，命令执行通道的秘密暴露面按实际工具限制标注。

- **认证预留独立结算与异常退出恢复（12-12）**：每次发送凭据前的原子预留写入独立的 `credential_attempt_reservations` 行，结算与退回按预留 id 精确更新，一次成功结算不再清除其他在途认证的未结算标记。预留默认租期 10 分钟并记录发起进程；同一进程内的并发预留互不阻断，其他进程或重启前的 `pending` 预留以及任何 `unsettled` 预留都会保守阻断该凭据。结算写入失败时尽力把该预留标记为 `unsettled`，标记写入也失败时预留保持 `pending`，租期结束后由启动与周期巡检转为 `unsettled`。人工复核通过 `POST /api/tasks/{id}/credentials/{cid}/reservations/{rid}/resolve` 记录操作者、原因与时间，把该预留转为 `resolved` 后同进程的下一次认证会重新查询数据库并解除本地阻断；仍在租期内的预留不能被提前复核。退回失败会返回给调用方，未退回的预留保留为可审计的恢复记录，不会静默释放预算。任务归档与恢复携带认证矩阵和预留行，恢复时把归档屏障前遗留的 `pending` 预留转为 `unsettled`；升级时旧的 `settlement_failed` 单元格迁移为 `unsettled` 预留并删除该布尔列。新增真实 PostgreSQL 并发结算、数据库中断、进程重建、退款失败与复核规则测试。

- **紧急停止与审批记录（12-12）**：任务控制新增 `emergency_stop` 与 `clear_emergency_stop`，紧急停止必须填写原因，先写入任务级停止锁后再取消 Planner/Worker/主 Agent 运行，并在每次工具调用前拒绝新动作；受控跳板、监听器与任务进程由运行时关闭，活动通道转入 `cleanup_required`，清理清单同时写入响应与 `task_policy_changes`（操作者、时间、原因、停止前后清单）。停止锁按最新审计记录在重启后恢复，清除记录可防止旧停止记录复活；终态任务仍可紧急停止其主 Agent 工具调用。人工审批新增 `decided_by` 与审批期限审计字段。脚本、外部进程与 MCP 内部网络行为无法逐请求限速或核对目的地，界面继续标注为部分受控。

- **验证目标与限速预约（12-12）**：`pivot_open` 的显式 `verify_target` 在建立会话前通过当前策略的范围、服务端口、阻断/允许规则与 RPS 检查，被拒绝的目标不会发起隧道连接；出站检查每次读取当前 `ProgramProfile`，工具与代理不再使用任务启动时的范围快照；限速槽位过期后从当前时间重新预约，RPS 变化按上次预约重新计算间隔，取消或等待后复核失败的预约立即释放，后续请求不再排队等待空槽。
- **执行边界与评测口径复核（12-09）**：出站检查每次读取当前 `ProgramProfile`，不再使用 30 秒缓存，策略变更立即影响下一次判定；限速等待结束后重新读取策略并复核时间窗，直连与跳板在等待后重新执行目的地检查，规则或范围变更不能沿用等待前的准入结果。`artex-eval` 的比率差值同时检查基线与候选的样本状态，任一侧未评估时只给出 `not_assessed` 与两侧分子分母，不输出数值差值；工作包比较报告基线缺失任务、当前缺失任务与任务身份不一致，工作包报告在存在 `not_assessed` 时不再标记整体通过并单独列出未评估项，CLI 以退出码 1 表示不变量失败、3 表示仍有未评估检查。规划者投影裁剪时保留覆盖与能力账本的状态计数、未评估状态、截断标志与查询入口，只丢弃明细列表；截断投影带 `mode=trimmed` 标记，最终序列化体积仍不超过 12,288 字节。
- **授权边界与评测口径（12-09）**：`ProgramProfile` 新增 `services`、`allowed_actions`、`approval_required`、`emergency_contact`，时间窗、服务端口、RPS 与动作类别在出站检查或 guard 处执行，审批类别复用现有审批队列；`tasks.max_concurrency` 限制任务的 worker 槽位；预授权内网范围变更必须填写原因，操作者、时间、变更前后值写入 `task_policy_changes` 并随归档恢复；规划者投影在受保护字段仍超限时返回带原因的 `mode=minimal` 最小投影；`artex-eval` 的比率新增分子、分母与 `assessed/not_assessed`，并统计覆盖分层与策略拒绝；工作包检查新增 WP0 执行边界不变量。
- **证据与验收口径收紧（12-08）**：报告引用原文命中只证明引用存在，不再改变分诊状态或生成续跳；高危/严重复现必须由上报者提供完整请求、响应、预期与证明，历史活动摘要生成的复现行按未完成读取并在交付物中标明；HTTP 登录仅在 2xx 且会话 Cookie 被接受并成功保存后记认证成功，缺 Cookie 的 2xx 保持待复核且不登记会话通道；`ingest_scan` 在去重查询失败时先失败，不写资产与事实；工作包评测新增 `pass/fail/not_assessed`，待清理通道仅在任务结束后判失败；并行测试改用每进程独立数据库 schema；发现页按根因改为服务端根因分页与桶内成员分页，请求失败就地显示…
- **验收口径与呈现补强（12-08）**：历史意图缺少 `dimension` 时由启动迁移标为 `unknown`，覆盖矩阵计入 `unknown_intents`，不按摘要猜测；登记满一小时仍无认证结果的凭据单元由启动与周期巡检持久化为 `needs_review`，不再计入 `untested`；HTTP 登录支持从响应 JSON 顶层字段提取令牌并登记为可注入请求头的凭据；高危/严重复现在 benchmark 任务中也强制要求完整步骤，新增 `-reproduction-audit` 重算历史完成率；model_error 重试改为按 `retry_unix` 放回 frontier，退避期间释放 worker 槽位并持久化重试次数；工作包 `pass` 仅在 `status=pass` 时为真，`artex-eval -workpackages -baseline` 可对状态做基线比较并在差异时返回非零；根因视图的计数、严重度分布与首页成员来自同一只读快照，分页导航具有独立可访问名称，成员数变化不再重置用户所在页；测试数据库在 PostgreSQL 不可用时直接失败，不再回退到未隔离 schema。
- **12-07 优化验收补强**：覆盖账本把方向记为 `tested_negative` 或 `ruled_out` 时，必须附证据引用或包含命令、范围、退出码、耗时与产物的完整扫描记录，只有说明文字不能关闭方向；凭据验证单元按 `network_zone` 隔离，同地址在不同信任区各自保留认证结果，登记满一小时仍无结果的凭据进入人工复核；`channel_list` 与规划者通道概览改用完整计数和分页，清理清单与通道关闭查找不再受 500 行窗口限制；`ingest_scan` 强制提供扫描范围，并记录扫描时间来源与截断覆盖；高危/严重漏洞的复现完成要求请求、响应、预期与证明齐全，必须由上报者提供，活动摘要不再自动生成复现；A/B 报告校验任务集合；新增 `GET /api/tools/health` 报告工具目录与运行时差集，发现页按根因视图由服务端分页根因桶与桶内成员；`credential_verify`、`session_login`、`ssh_exec`、`db_inspect` 可显式传 `network_zone` 固定验证单元，评测 CLI 新增 `-inventory`/`-solved` 读取题单与 flag 进度。
- **长链与评测补强（12-08）**：人工确认分诊后生成续跳；凭据失效把关联通道与立足点标记为 `degraded` 并登记 `credential_reuse` 的 `required` 能力，通道台账新增 `credential_id` 并在归档恢复时先恢复凭据；`channel_list` 支持 `(updated_at,id)` 游标分页；新增 `whitebox_scan`（Go 入口到危险调用的候选链）与 `lookup_intel`（本地情报只返回 hint）；`artex-eval -workpackages` 输出逐工作包不变量检查；`network_zone` 限定为 `global` 或当前任务前缀；发现页“按根因”改为服务端根因分页与桶内成员分页；白盒分析补充 PHP/JS/TS/Python 词法候选与 Go 函数内污点标记，`artex-eval -whitebox-cases` 可按固定源码变体评测；证据引用核验只更新命中记录，不改变分诊状态，也不生成续跳；登录仅在 2xx 且会话 Cookie 被接受并成功保存后登记认证成功与 `account` 通道；新增 429 熔断后立即切换的耗时测试，以及租户订单/导出/状态重放的真实 HTTP 对照测试；planner 概览新增 `targets/hypotheses/capabilities` 统一投影；`lookup_intel` 支持 `ARTEX_INTEL_FEED_URL` 与可选 Bearer 令牌读取外部 JSON 情报，并与任务内索引合并去重。
- **前端工程基线与 L2 可重复性**：`web/` 全仓按 Biome 规则规范化格式与行尾，补齐控件与标签关联、键盘操作、空捕获和 Promise 处理；`npm run check` 目前为 0 error、exit 0，仍有非阻断 warning。四容器 L2 测试固定将 localhost/lvh.me 排除在开发者环境代理之外，避免 `HTTP_PROXY` 把桥接健康检查送到外部代理造成 502；L1 与 L2 当前均通过。
- **证据引用、续跳与授权边界补齐**：报告引用只要有一条 `unmatched`，同一事务把已确认漏洞降为待复核并同步节点 payload，`prove_goal` 不再接受该漏洞；自动续跳在任务级锁内完成 open 上限检查与意图创建，意图完成时把排队中的续跳记录置为 `done`；未填写预授权内网范围时不再拦截内网；填写后仅允许范围内的内部地址。记录代理新增防御观察钩子，Bash/curl 等未经 `http_request` 的请求同样执行 WAF 预检、串行限速与响应归因，`http_request` 与预检请求通过内部标记避免重复观察，标记不会到达目标。
- **目标假完成与启动授权**：环境已停止、平台 409 或 already finished 不再能证明目标；开放式目标只累计已验证交付并保持未完成；复合目标必须逐条证明全部验收条目。`goal_met` 默认拒绝未完成目标并列出清单，只有显式人工强制结束才允许收尾，且不会伪造目标证明。
- **内网范围默认放行与显式收紧**：未填写预授权内网范围时，不再因内网目标或自动跳板开关本身拒绝任务；回环、宿主网卡、控制端口、云元数据与显式阻断规则仍优先拒绝。填写预授权 CIDR 后，直连与跳板访问的内部地址必须落在范围内；开启自动跳板时，非空范围还需命中当前立足点观测。`allow` 规则只能进一步收窄，不能扩大范围。
- **质检 Critical/Required 修复**：`session_login`/`credential_verify` 的 HTTP 登录统一在 `performSessionLogin` 内执行单目标尝试上限与出站检查，
  并支持经 `pivot` 路由，杜绝绕过 egress 与 cap；被动捕获与事实候选写入 `source_asset_id`，恢复同族目标推断；
  认证成功写入目标级 `auth_ok` 事实并计入 `target_health` 推进；HTTP 桥批量探测拒绝缺失端口的对象响应，`net_probe` 对不完整批量结果回退逐端口探测；
  `credential_verify` 支持显式/URL 路径数据库名并传给 `db_inspect`；历史步骤脱敏队列拥塞或 DB 失败时持续退避重试，不再静默丢弃。
- **规划与 Worker 内网态势快照**：`graph_overview` 新增不超过 2KB 的 `intranet_snapshot`，包含活跃通道及真实传输能力、已核验地址、目标健康、待核验凭据组合和最近阻塞；Worker 战术上下文补充立足点已核验地址。

#### 新增的功能

- **只读 dry-run、可调投影预算与完整不可信边界（12-13）**：`ProgramProfile.dry_run` 不再直接拒绝，而是强制归并为只读动作（写、认证、侵入、脚本、MCP、持久化、外发、跳板均在 guard 拒绝，审批等待后再次复核；本地台账/收尾工具保持可用；规划者投影字节预算可由 `planner.overview_budget_bytes` 或 `ARTEX_PLANNER_OVERVIEW_BYTES` 配置并夹在 2048-131072，planner 构造时读取；不可信工具输出包装扩展到 `python_exec`、`waf_check`、`response_diff`、`net_probe`、`tcp_send`、`listener_sessions`、`ingest_scan`、`whitebox_scan`、`lookup_intel`；调度器在人工交接 `need_human` 时写入 `scheduler_decision=human_review`，在规划者收尾与超时/预算收尾时写入 `scheduler_decision` 活动记录。新增 `artex-redact`：按任务与显式替换表审计/清理历史 activity 与 LLM 记录，默认 dry-run，应用必须确认已有数据库备份，替换后复核残留命中并写入 `secret_redaction` 审计。
- **恢复门禁、不可信工具输出与清理交付（12-13）**：`pivot_open` 对超过 30 分钟未验证的 active/degraded 旧立足点实例直接拒绝，入口指纹与旧实例不一致时关闭刚建立的会话并拒绝，两处都写 `need_human` 事实并让意图转入 paused；目标侧 `http_request`、Bash、`ssh_exec`、`db_inspect` 与 `business_probe` 的成功输出在工具边界统一加 `UNTRUSTED_TOOL_OUTPUT` 来源包装；任务 Markdown 报告新增“清理与残留”一节，列出待确认资源、责任人、无法清理原因与本地关闭/目标侧已清理的区别，台账读取失败不再显示为空；归档 `aggregate_stats` 增加 `cleanup` 汇总（总数、待确认、已清理、关闭、缺责任人、阻塞数），完整 `task_channels` 行仍随归档保存。
- **自主访问能力与后渗透清理台账（12-13）**：成功建立 SSH/数据库控制点与经独立验证的 HTTP 会话后，自动登记 `held` 能力，记录实际执行通道（direct/`pivot:<name>`）、入口实例、使用的凭据条件与可回查证据；同一执行范围重复使用不刷新验证时间，避免空转被计为进展。攻击路径新增 `requires`、`via_channel`、`via_instance` 关系与实例/最近验证时间，主体限定条件为 observed、名称匹配为 inferred。新增 `channel_register`/`channel_state` 工具，按操作者与原因审计目标侧账号、文件、进程、监听器与跳板的登记和清理确认，清理状态仍由原有通道状态机约束；规划者投影增加 `required` 能力预览与下一步条件入口。
- **意图依赖与长链汇合（12-13）**：`add_intent` 新增 `goal_ids` 与 `depends_on`，依赖组支持 `all`/`any`/`human`，引用目标、能力、凭据、通道、立足点、事实、意图或人工确认。调度器领取前解析依赖，未满足时意图保持 `open` 并写入 `dependency_status`/等待时间，不执行也不丢队列；`intent_dependencies` 返回逐条状态与原因，`confirm_intent_dependency` 供主 Agent 或人工确认 human 组。规划者投影显示 `goal_ids`、已声明依赖、`dependency_state`、未满足组与 `task_mode`（objective/coverage）。
- **`business_probe` 对象归属判定（12-13）**：支持应用模型或显式 JSON 字段解析对象 id、owner、tenant，指定拥有者正对照与无权限负对照，输出 `unauthorized_access_observed`/`control_consistent`/`not_proven`/`unassessed` 及参数、证据引用和缺失项；响应截断、请求失败或归属字段不足时保持未评估，仍不自动写 finding。
- **业务健康异常门控（12-13）**：未复核业务健康异常时，guard 只暂停写、侵入、持久化与外发类动作，读、认证、通道管理与业务健康复查保持可用；审批等待后会重新检查异常。主 Agent 可直接建立基线、复查和查看台账，规划者与 Worker 提示词加入高影响动作前后复查要求。
- **六层评测与重复运行汇总（12-13）**：评测套件改为单工具与策略、业务应用、多主机、多目标长任务、对抗输入、授权真实任务六层，`whitebox` 保留为可选。报告新增受控条件，比较时除 `change` 外必须一致；新增重复运行汇总（单次、波动、累计去重）与有效发现、漏报、路径阶段、业务异常、任务成本、人工工时指标，所有比率保留分子、分母与 `not_assessed` 状态。工作包评测增加 WP5 依赖冲突/过期与 WP8 业务健康复核检查。
- **任务授权、清理审计与证据评测（12-13）**：任务详情新增“授权与清理”页，可在界面维护 `ProgramProfile` 的范围、排除项、服务、动作类别、审批类别、时间窗、速率、并发与紧急联系人，变更必须填写原因；新增 `GET /api/tasks/{id}/policy-changes` 展示执行策略、预授权范围、紧急停止与清理确认的操作者、时间、原因和前后值。新增清理台账接口 `GET/POST /api/tasks/{id}/channels` 与 `POST /api/tasks/{id}/channels/state`，人工登记目标侧账号、文件、进程、跳板或监听器，并以操作者与原因确认“已清理”；状态变更与审计在同一事务提交，审计失败不改变台账。`graph_overview` 新增 `evidence_health`（引用总数、命中、未命中、未评估与缺口说明），最小投影仍保留计数与查询入口。`artex-eval` 新增报告引用计数与 `evidence_quote_match_rate`，`-evidence-audit` 按任务输出引用命中/未命中/未评估并以退出码区分失败与未评估；`-workpackages` 的 WP7 新增“报告引用命中”检查。`artex-evidence-verify` 同时校验清单绑定身份、请求/响应哈希和两侧正文是否齐全。
- **能力路径查询与关系断言（12-12）**：能力账本新增实际执行通道 `channel`、入口实例与 `preconditions`，未记录通道保留为 `unknown`；`record_capability` 接收这些字段，旧归档恢复时补默认值。新增 `capability_path` 只读工具（Planner 与 Worker），按主体或能力返回 held/required/closed、最近验证时间、本地传输状态与逐条前置条件判定；`transport_closed` 只说明本地会话关闭或空闲回收，`degraded` 表示当前可达性未知，凭据失效作为独立前置条件呈现，均可回查证据引用。攻击路径边新增 `assertion`：结构化引用为 `observed`，认证成功为 `verified`，仅名称或地址匹配的立足点、通道与能力主体关系为 `inferred`，候选关系不再以完整置信度冒充已验证路径。规划者投影的账本块给出 `query`、总数、返回数与截断标志，账本读取失败单独标记为 `query_failed`，不再与空账本混同。
- **条件化观察与失效复核（12-12）**：`record_fact` 新增 `object`、`identity`、`channel`、`instance`、`action`、`result` 与 `invalidates_ids`，观察条件写入 `observation_context`。新观察可通过 `invalidates_ids` 把旧事实/漏洞及其依赖结论标为 `needs_review`，旧正文、来源与时间保留；目标收口与立足点实例替换按 `target`/`instance` 条件标记相关观察。复核状态进入 `graph_overview`、`list_facts` 与 Worker 的相关事实提示，只影响排序和审查，不自动封锁新的合理尝试；暂时故障不会自动否定旧观察。
- **任务描述凭据入库与按凭据注入请求头**：创建任务时在落库/入图前解析描述/目标中的显式凭据字段、HTTP 风格自定义请求头与 `凭据<uuid>`，加密写入 `task_credentials`，描述与根事实改写为 `credential:<id>`；明文不进入 tasks、explorations、根事实、planner/worker prompt。凭据新增可选 `header_name`，`credential_list`、规划者/Worker 态势只投影 id、角色、类型、目标、健康等元数据。`http_request` 新增 `credential_id` 与 `credential_header`，由服务端解密后按登记的头名注入，结果不回显明文；带凭据请求禁止跟随重定向，避免跨域泄露。
- **资产维度维护与空间搜索用量**：新增任务级 `task_asset_dimensions` 与 `PUT /api/tasks/{id}/assets/{assetID}/dimensions`，可按资产维护适用测试维度，覆盖缺失时回退资产类型启发式；归档导出/恢复包含该表。空间搜索新增 `task_cyberspace_queries`，记录每次实际供应商调用的状态、结果数、耗时、失败与限流，任务状态接口和搜索回执返回累计用量，任务详情“空间搜索”页展示累计查询、失败、超时、限流与最近单次结果数；候选仍不产生资产或执行权限。
- **被动空间搜索候选（`cyberspace`、`task_cyberspace_candidates`）**：新增 FOFA 与 Shodan 两个被动搜索来源，密钥只在 `config.json` 的 `cyberspace.*.key` 中配置，空密钥不发起请求。任务详情新增“空间搜索”页，按任务范围或人工输入的根域/查询拉取候选，只保存来源、目标、服务/端口、归属证据、DNS 证据与供应商更新时间；同根域且地址位于任务范围、或范围内的直连地址可标为自动接受，CDN/WAF 地址记为 `related_ip`，跨根域、CNAME 终点与弱归属证据保持待确认。批准/拒绝只修改候选状态并记录操作者与原因，不创建资产、意图或执行权限；候选表进入归档导出与恢复，旧归档缺表按空集恢复。
- **WAF 预检与按意图降噪（`waf_check`、`task_service_defenses`）**：新增任务级目标防护画像，记录 `waf_state`、`block_state`、`confidence`、证据引用与计数明细。Worker 新增 `waf_check`，优先使用本机 `wafw00f`（固定参数与超时），缺失时用纯 Go 响应头、状态码与挑战页特征判断，最多发送两次普通 GET，不跟随跳转、不修改 Host/SNI、不发送攻击 payload。`http_request` 与 `response_diff` 首次访问目标前按任务缓存做一次预检，失败只记 `unknown` 并照常请求；已识别 WAF 的目标串行请求且最小间隔 1 秒（`defenses.request_interval_seconds` 可配，默认 1 秒；`defenses.preflight_ttl_seconds` 默认 3600 秒）。普通 403 只计数不暂停；连续挑战页、429 或同指纹封禁达到阈值时才暂停当前 intent，其他 intent 继续。平台自身拦截不计入目标 WAF。Worker 战术上下文与规划者 `graph_overview` 增加 `service_defenses` 摘要，固定提示加入“先确认目标防护再降速”。归档导出与恢复包含新表，旧归档缺表按空集恢复。
- **适用维度覆盖矩阵（`dimension`、`graph_overview.dimension_coverage`）**：意图与 `report_finding` 新增可选 `dimension`（recon、authz、injection、upload、ssrf、rce、credential_reuse、data_export、payment、privesc、lateral、other），由规划者按实际手法选择，未填写或未知值归 `other`，不按摘要关键字猜测，也不回填历史意图。`graph_overview` 与规划者态势新增只读 `dimension_coverage`：按任务资产的类型与地址字段确定适用维度，不适用维度不计入缺口；每个适用维度按现有意图与漏洞取 `finding > running > open > done/zero_yield > untested` 的最高状态，`done` 仅在有漏洞或高价值 ProgressEvent 时成立。未知维度的意图单独计入 `unknown_intents`，`other` 不进入 11 个维度的缺口；矩阵输出不超过 4 KiB，不覆盖现有 `coverage` 块，也不执行探测、不派单、不产生执行权限。
- **长链运行状态与交接提示（`checkpoint`、`graph_overview`）**：检查点新增连续无产出次数、最近有效产出时间、本次是否有高价值产出、本次通道故障次数与最近故障、路线自动续跳次数和交接提示；旧检查点缺字段按零值读取。finding 或高价值 ProgressEvent 使计数归零，通道、网络、策略与模型故障单独记录且不计入无产出，同一运行重试或重复结算不重复计数。路线视图新增 `run_health` 摘要，Worker 前序检查点显示最近有效产出、连续无产出、通道故障与自动续跳；规划者固定提示明确连续无产出时优先换机制或引用新证据。第一阶段只记录与提示，不新增自动终止规则，人工路线不自动停止。
- **条件式自动续跳（`finding_followups`、`report_finding`）**：confirmed 且 high/critical 的漏洞写入后，按类别生成一条续跳意图并复用 `addOneIntent` 的父节点、资产、路线与血缘规则；意图 payload 带 `chain_parent_finding_id`、`chain_kind`、`chain_expected_impact`，摘要写明漏洞编号、类别与验收目标。`(finding_id, kind)` 唯一约束保证同一 finding 同类别只续跳一次；open intent 上限或同路线连续 3 次自动续跑时状态记 `deferred`，创建失败记 `failed` 并保留原因，不影响漏洞入库。`report_finding` 回执新增 `followup`，漏洞详情接口附带续跳列表；归档导出与恢复包含新表，旧归档缺表按空集恢复。
- **结构化复现与确定性报告**：`report_finding` 新增可选 `reproduction`（入口、前置条件、最多 30 步请求/响应/预期/证明与证据引用），保存时校验长度与引用语法并写入探索节点 payload 与 `findings.reproduction`；流量编号仅在当前任务或直接来源任务可解析时标记 `verified`，否则保留原引用并标记 `unverified`。高/严重漏洞缺少步骤仍可入库，payload 与 DTO 标记 `incomplete`；最终报告只按结构化数据渲染复现步骤，详情页新增复现步骤卡片。
- **漏洞报告证据引用核验**：`update_finding_report` 新增可选 `evidence_quotes`，保存报告时在同一个事务里记录每条引用的原文匹配结果，并替换该漏洞上一版引用记录。支持 `activity`、`traffic`、`artifact`、`node`、`finding`、`oast`、`listener`、`db` 来源；原文精确命中优先，仅允许 BOM 去除、换行统一、JSON 字符串反转义和二进制 SHA256 比对，并记录实际使用的匹配方式与未命中原因。跨任务、已删除、路径逃逸、符号链接逃逸和读取失败不会命中；字符串形式的引用因缺少原文标记为 `not_assessed`。任务报告新增“证据引用核验”一节，漏洞详情接口附带当前引用核验列表，命中只说明引用原文存在，不代表漏洞已确认。归档导出与恢复包含引用记录，旧归档缺少该表时按空集恢复。
- **响应结构差分（`response_diff`）**：Worker 可对比两个文件、URL 或 `traffic:<id>` 响应的状态码、关键响应头与正文结构。JSON 按关键字递归比较，数组默认保序、可切换无序比较；时间戳、UUID、长十六进制、长 base64 与明显随机串只在双方对应位置都符合规则时忽略；凭据字段只报告差异、不回显秘密。差异最多 200 条，超长正文写入任务产物并返回 `artifact_ref`，`enumeration_candidate` 仅作测试线索。URL 请求沿用现有出站检查、录制代理与 Cookie 会话，流量读取校验任务归属，文件读取限制在任务目录内。
- **影响阶梯与上报前自检（`evidence_check`、`report_finding`）**：新增 L0–L4 影响层级判断，按摘要、证据、双身份、记录数量、自建对象写入与回读给出 `impact_level`、`score`、`missing`、`src_ready` 和补齐建议；自检只提示缺口，不阻断漏洞入库、不改变等级与状态。`report_finding` 成功回执追加 `impact_level`、`src_ready`、`missing`，Worker 提示词加入“先证明影响、再上报”的固定口径。
- **目标验收条目与开放式目标（`set_goals`、`prove_goal`）**：目标可声明 bounded/open_ended、多个验收条目（缺 id 时自动生成 c1、c2）及逐条证据绑定；开放式目标显示已验证交付次数并保持 partial，复合目标在全部条目有独立证据前不会标记 met。
- **认证矩阵回写与单一受控核验（`credential_verify`、`credentials.*`）**：修复 `serverCredentialService` 缺少
  `RecordCredentialOutcome` 导致 `credential_attempts` 永远停留在 `untested` 的问题；新增 `credential_verify` 统一入口，
  自动识别 HTTP/SSH、复用 `session_login`/SSH 握手，并在调用前检查凭据熔断与单凭据×单目标尝试上限。熔断阈值、冷却时长与
  尝试上限分别由 `credentials.lockout_threshold`、`credentials.cooldown_seconds`、`credentials.max_attempts_per_target` 配置。
- **历史步骤脱敏回填与跳板空闲期配置**：注册凭据或任务描述令牌后，按任务异步清洗既有 `activity.summary/detail` 中的明文
  （新写入仍走原脱敏链路）；`pivot.idle_timeout_seconds` 可配置跳板空闲回收时间（默认 30 分钟）。凭据被动捕获在最近 20 步
  未命中时回退到本任务最近 200 条工具结果，再查本意图产物。

- **任务级跳板通道与立足点台账（`internal/pivot`、`task_footholds`）**：新增任务级 `PivotManager`，支持 `ssh` 动态转发（可经
  `via_pivot` 多级串联）、带随机化请求头或 Cookie HMAC 与到期校验的 `http_bridge`（PHP、JSP、ASPX、Node.js、Python 模板）及
  `port_forward` 单端口转发，统一暴露本机带随机口令的 `127.0.0.1:0` SOCKS5 入口；`:8788` 录制代理支持 `p<index>` 连接级跳板路由与
  `TagBridge.SetPivot` 热切换；新增 `pivot_open`、`pivot_list`、`pivot_close`、`pivot_bridge`、`pivot_env` 工具与
  `/api/tasks/{id}/pivots` 接口，持久化立足点状态与经真实响应验证的可达私网 `internal_nics`。
- **分层出站门禁与分域资产隔离（`internal/egress`、`network_zone`）**：`EgressGuard` 区分宿主机直连与远端跳板两套保护集，比较前将十进制、
  八进制、十六进制及 IPv4-mapped IPv6 统一归一化为标准 IPv4；支持任务级 `auto_pivot_scope`（健康立足点可达私网自动探测）与
  `pivot_cloud_metadata`（远端云元数据受控放行）开关；`assets` 与 `task_scope` 新增 `network_zone` 与 `via_asset_id`，隔离不同任务的私网同址资产。
- **跳板内网预授权范围与凭据脱敏（`task_authorized_cidrs`、`internal/egress`、`agent`）**：新增任务级预授权 CIDR 台账与
  `/api/tasks/{id}/authorized-cidrs` 接口，任务创建、任务模板与任务详情均可维护内网范围；直连与跳板共用同一包络判定，无 `allow` 规则时
  填写预授权范围后，目标必须落在范围内；开启自动范围且范围非空时，跳板还需命中当前立足点观测。未填写范围时内网默认放行，但回环、控制面端口、云元数据与显式阻断规则仍优先拒绝。
  任务描述中的显式令牌与已加载凭据密钥在活动记录、工具入参与工具结果落盘前统一脱敏，避免明文密钥在审计与回放中扩散。
- **立足点实例生命周期与网络命名空间（`task_footholds`、`assets.via_foothold_id`）**：新增 `instance_epoch`、`entry_fingerprint`、
  `last_verified_at` 与 `expired`/`superseded` 状态；跳板会话关闭、连续故障与入口指纹变化同步归档旧实例，`net_probe`、`http_request(pivot)`、
  `insert_assets(via_pivot)`、`db_inspect` 与 `foothold_report` 的私网资产统一绑定 `task:<id>:via:fh:<foothold_id>` 命名空间。
- **归档二次脱敏、僵尸立足点清理与 LLM 错误归因**：归档包生成前对 `activity`、`exploration_nodes`、`findings` 与流式
  `llm-records` 再做一次已知凭据/通用凭据模式脱敏（`task_credentials` 密文保持原样）；跳板管理器首次创建时
  将所有无对应会话的 `active` 立足点标记为 `lost`，避免进程重启后旧观测继续授权；`target_health` 将
  `credential_obtained` 计入目标级推进；`llm_usage.error_code` 记录 `http_429`/`provider_overloaded`/`timeout` 等稳定错误分类。
- **L2 工具层验收与实例指纹（`agent/lab_l2_test.go`、`internal/pivot/pivot.go`、`agent/tools_db.go`）**：L2 测试改为走
  `pivot_open → net_probe → db_inspect → ssh_exec` 真实工具链，并在重建 app/重传桥接令牌后断言旧立足点 `superseded`；
  `EntryFingerprint` 纳入桥接 URL/令牌与 SSH host/port/user；`db_inspect` 的 MySQL 驱动改用 `Config.DialFunc`，修复自定义
  `artex_ctx` 网络名在真实桥接下回退直连导致的 10 秒超时，并移除 MySQL 8 不接受的 `charset` 启动参数。
- **L2 四容器集成靶场与 HTTP 半双工修复（`docker-compose.lab.yml`、`internal/pivot/halfconn.go`）**：新增
  Nginx+PHP-FPM（`pm.max_children=5`、请求/响应缓冲开启）、限流 SSHD、MySQL 与独立业务容器的真实 Docker 靶场，
  `go test -tags l2lab ./agent -run TestL2DockerLab` 验证自动模式协商、`net_probe`、MySQL 与 SSH 穿透；修复真实
  FastCGI 缓冲下 `half_down` 响应头等待导致的死锁，并允许 `half_up` 在连接注册前短暂重试 404。
- **复审修复：包络硬上限、归档文件脱敏与认证/基准口径**：任务预授权 CIDR 现在是硬上限，显式 `allow` 只能收窄不能越过；
  归档任务工作区/会话转录/二进制产物也会按已知密钥做二次脱敏；SSH 普通认证失败不再误标为“不支持认证方式”；
  HTTP 桥与 SSH 入口指纹分别纳入实际 ping 响应/主机公钥，同址重建可归档旧实例；`TargetHealth` 按
  `task:<id>:via:fh:<id>` 分开同址异实例的工时；SSH 通过 `ClientAuthCallback.AllowedMethods` 区分“口令被拒”和
  “服务端不接受口令”；目标软/硬让位同时要求连续无推进棒数与累计工时（2 棒/1800 秒软，4 棒/5400 秒硬），
  且仅在任务仍有未覆盖资产时硬阻断；`llm_usage` 分别记录客户端收到首个流事件（`first_event_ms`）和首个内容事件
  （`first_content_ms`）的耗时。实测 0 毫秒保留为 0，未观测到的事件记为 `NULL`。历史 `queue_ms` 和 `ttft_ms`
  在数据库升级及归档恢复时转换；无法确认的旧值记为 `NULL`，总耗时仍由 `latency_ms` 保存。
  流式调用增加 2 分钟无事件看门狗：提交前可安全重试，提交后只报 `stream idle` 不重放；
  `pass^k`/`Pass@k` 改为按 k 子集计算并拒绝不足 `N` 轮的组；L3 向导默认写入 `.env.l3`。
- **L3 基准报告（`internal/bench`、`cmd/artex-bench`）**：新增 `pass^k`/`Pass@k`、flags 中位数与极差、每有效交付 Token/Worker 秒、
  工程错误率聚合，强制每次运行携带二进制 SHA256、Git Commit、配置摘要、模型档位与预算模式；工程错误率 ≥3% 产出告警。
- **目标级有效推进闸门与路由健康口径统一（`target_closures`、`route_health`、`llm_usage`）**：路线让位改用
  `objective_milestone` 计数与工时，次级发现不再刷新停滞；`TargetHealth` 输出 `active/soft/parked/closed` 状态并在 `add_intent` 前
  执行软预警降权与硬阻断，任务收口目标禁止重复派发；`llm_usage` 增加首包、流空闲与总量分段，为供应商容错提供依据。
- **任务级加密凭据账本与同族目标配对（`internal/vault`、`task_credentials`）**：采用 XChaCha20-Poly1305 加密存储任务凭据，模型上下文、
  活动记录与 REST 接口仅暴露 `credential_id`、角色、`secret_hint` 与健康状态，支持登录失败计数、冷却期与冻结熔断；新增 `session_login`
  凭据提交工具、同组件指纹候选资产配对及 `/api/tasks/{id}/credentials` 增删查接口。
- **内网与协议原生工具集及按意图 BM25 延迟挂载**：新增免 Shell 直接调用解释器的 `python_exec`、本机网卡与路由查询 `net_context`、
  受驱动并发上限约束的 `net_probe`（含 TLS 证书 SAN 与 HTTP 指纹提取）、纯 Go `ssh_exec`、只读有界 `db_inspect`（MySQL/PostgreSQL/Redis/MSSQL
  及中文编码修复）、原始字节 `tcp_send`、任务级回连接收 `listener_start`/`listener_sessions`/`listener_stop`、OpenAPI/Actuator/SourceMap
  探查 `web_recon` 与受控根目录分页读取 `read_output`；`http_request` 新增 `pivot`、`raw_path` 原样路径直写录制与 `http_version` 参数；
  Worker 基于意图元数据的 BM25 评分仅常驻匹配协议工具并将未命中工具转入按需延迟集合，`ssrf_encode` 默认不绑定任何 Agent。
- **漏洞核验来源留存、冷图保护、目标达成结论与拦截工具范围**：`findings` 新增 `triage_refs` 与 `triage_reason` 并同步镜像至图谱节点，
  `agent.ExtractEvidenceAnchors` 支持串内省略号分段顺序核验；`validateProofAnchor` 校验来源活动有效性与归属；冷图压缩保护失败与零产出终态意图不进入折叠块；
  任务独立记录 `goal_status`（`met`/`partial`/`unmet`/`not_applicable`）与 `finish_reason`（区分正常完成、时限到期、预算耗尽、人工停止、人工收尾与执行故障）；
  `intercept_rules` 新增 `tool_scope` 适用工具过滤；新增 `redteam-ops`、`ad-attack`、`cloud-container` 三份按需战术技能包，前端任务详情、
  情报页、资产页、漏洞详情与命令拦截页同步支持上述能力展示与管理。
- **双端进程护栏、宿主休眠顺延、本机特征审计与工作区边界（`internal/toolguard`、`internal/hostruntime`、`server/workspace.go`）**：
  `Bash` 与 `python_exec` 共用 Windows Job Object 与 Linux cgroup v2 资源限制及整树回收；跳板连续拨号故障先执行通道 `Healthy` 自检再触发关联意图暂停；
  运行中任务维持防空闲休眠句柄，检测到墙钟休眠跳变超过 30 秒时记录 `host_suspend` 活动并顺延任务截止时间；任务暂停或终态自动清理 `shared/exec/`
  临时文件；出站请求携带本机名或工作目录路径时记录安全审计；工作区接口严格限制在 `data/tasks/` 内，拒绝访问 `data/_system/`、`data/traffic/` 与系统密钥。
- **录制代理明文 HTTP 独立连接池**：`traffic/traffic.go` 在 `sink.Requestheaders` 中对放行的明文 HTTP 请求启用 `UseSeparateClient`，
  由标准连接池按目标主机独立管理上游连接，消除单条客户端代理长连接跨多个内网主机请求时的响应串流。
- **本机编码与非流量漏洞证据核验增强**：`third_party/norma/tool/task.go` 为 Windows PowerShell 只读命令配置默认 UTF-8 解码，
  `agent/bashenv.go` 注入 `PYTHONUTF8=1`；`server/finding_triage.go` 支持 `UTF-16LE/BE` 与 `UTF-8 BOM` 产物解码、将工具输出核验窗口扩至
  `100` 步并自动扫描意图目录下的 `http-*.body` 响应快照；`agent/triage.go` 支持单行箭头右侧响应提取、双引号机器回显提取、
  多键 JSON 前缀匹配及纯请求 URL 过滤与嵌套子串去重。
- **资产默认端口归一与按主机单目标约束**：`db/assets.go` 的 `normalizeURL` 剥离 `http:80` 与 `https:443` 默认端口；`agent/tools.go`
  的 `add_intent` 改为按归属目标主机（IP 或域名）数量判定单目标利用约束，放行同一主机关联的多层次资产接续。
- **图工具入参兼容、人工挂起路线透出与满载心跳抑制**：`record_fact` 移除顶层 `"summary"` Schema 必填限制以兼容纯批量写入，
  并将带证据的 `objective_milestone` / `privilege_change` 纳入漏洞补登提醒；`report_finding` 支持缺省标题自动合成与
  `asset_ids` 存在性预检，`list_findings` 透出 `triage_state`；`normalizeArtifactPath` 支持同任务跨意图相对路径归一；
  `ParseWatchdogReport` 自动补全缺省唯一动作；`get_worker_output`、`get_worker_trace`、`plannerOverviewData` 与 `renderTriggers`
  补齐 `terminal_reason`、`paused` 路线卡点及新事实/检查点内联摘要，`server/engine.go` 在开启 Watchdog 且槽位与前沿满载时
  跳过空转心跳规划轮。
- **回合边界消息排空与看护分级投递**：`third_party/norma/harness` 新增 `TurnMessageDrainer` 接口与 `QueryInput.DrainPending`，
  在工具结果、`Result.Extra` 与后台任务通知入列后立即排空待发提醒，消除长命令运行期间到达提示时的额外推理空耗；
  `server/engine.go` 按消息来源与工具耗时风险分级：图谱写回工具对全部来源放行，`watchdog` 压力提示对 `Write`、`Edit`、
  `Read`、`LS` 本机瞬时文件操作放行并在回合末尾注入“上一轮工具已执行完毕”提醒，对 `Bash`、`http_request`、`WebFetch`
  与 MCP 等慢速或出网工具维持 `PreToolUse` 即时阻断。
- **任务级后台进程作用域（`background_scope`）**：`Bash` 后台模式新增可选参数 `background_scope: "intent" | "task"`
  （默认 `"intent"`，随单条意图会话结束回收）；`server.Task` 挂载任务级 `*actool.Manager`（`shared_N` 独立编号空间），
  `TaskOutput`、`TaskList` 与 `TaskStop` 支持跨意图读取与管理共享进程，并在任务暂停、终态结束、删除及服务退出时整树回收。
- **受控自动资产登记与单目标利用约束**：任务上下文中的 `http_request` 首次收到新 `scheme://host[:port]` 的真实服务响应时，
  经全局与任务级 `AssetInterceptRule` 门禁校验后幂等登记基础 `service`/`ip` 资产（`enrich` 的 HTTP 探针同步补齐拦截门禁）；
  `add_intent` 对非人工来源的 `standard`/`deep` 意图限制绑定单个目标资产，`probe` 广度测绘保持多资产支持；接续意图省略
  `summary` 时按前序意图与 `objective` 自动合成可读摘要。
- **漏洞写回闭环提醒与战略里程碑常驻**：`record_fact` 记录 `finding_written` 或带证据的 `validated_weakness` 且本运行尚未调用
  `report_finding` 时，在返回结果附加补登提醒；`plannerOverviewData()` 新增独立于 `recent_facts` 10 条窗口与冷区折叠的
  `milestones` 常驻摘要列表，并纳入 `12,288` 字节确定性裁剪顺序。
- **行内反引号与平衡 JSON 证据锚点**：`agent.ExtractEvidenceAnchors` 在整行特征之外新增提取单反引号回显片段与感知字符串转义的
  平衡 `{...}`/`[...]` 片段，保留 16 字符长度门槛、命令前缀过滤与登录页排除；`ShellDialectNote` 补充空参 `echo;` 与
  PowerShell 7 三元运算符 `? :` 语法提示，`skills/api-recon/SKILL.md` 补充 `jadx --no-res` 反编译约束。
- **Windows 默认本机 PowerShell 执行**：`config.WSLBackend` 在未显式配置 `wsl_distro` 时返回本机后端（`disabled=true`），
  `Bash` 与 `shell_open` 优先选择 `pwsh.exe`，所有本机命令前置输入输出编码为无 BOM UTF-8、静默进度条与移除
  `curl`/`wget` 别名的初始化；`actool.ShellDialectNote` 按当前生效后端分别注入 `server/assembly.go` 装配的 `Bash`
  工具描述与 `agent/worker.go` 的系统提示词，规划者、主 agent、`pentest` 等角色看到的语法说明与 worker 一致。
- **进程内 `http_request` 工具**：新增 `agent/http_tool.go`，复用 `:8788` 录制代理染色、MITM CA 根证书与任务级
  Netscape `cookies.txt`（与 `curl -b/-c` 互通），支持自定义方法、请求头、查询参数、JSON 请求体、跳转控制与超时；
  超过 `8,000` 字符的响应写入意图产物目录，正文截断后回传 `artifact_path`；已并入拦截工具默认集合与 `worker`/`pentest` 绑定。
- **写回端极简与严格出口**：`record_fact` 仅 `summary` 必填、`fact_type` 省略即 `observation`，`claim`/`hypothesis`
  缺附属字段时按已给来源自动补齐或降级；`intent_id` 缺省时依次回退到批量默认意图、`ownerNode` 与 `RunInfo.IntentID`，
  `intent --yields--> fact` 边、`route_id` 与来源 `activity` 由引擎自动挂载；`artifact:` 引用中的工作目录绝对路径与
  `/mnt/<drive>/...` 写法统一归一到工作目录相对路径。
- **三图按角色投影**：`Planner` 唤醒预取改用 `plannerOverviewData()`，在 `graphOverviewData()` 快照上补齐单行路线账本、
  未测目标样本、可复用凭据与同组件指纹候选资产，序列化体积硬上限 `12,288` 字节并按固定顺序裁剪；`Worker` 启动消息
  改用 `renderWorkerTacticalContext`，只带任务目标、人工提示、锚定资产局部事实与可复用凭据，截断到 `2 KB` 以内。
  `graph_overview` 工具处理器与跨任务编排的 `get_task_graph` 读取同一投影，远端任务视图同样受该上限约束。
  Worker 战术上下文进一步压缩到 `1,800` 字节，并在立足点行内附带真实 `transport_mode`/`supports_streaming`/`health_status`
  与任务近期的 WAF/429 归因，避免把 oneshot 或未验证桥接误当长时间流式通道。
- **路线双层止损**：`db.RouteHealth` 增加 `runs_since_finding`、`worker_seconds` 与 `autonomy_status`
  （`active`/`suspended_dry`/`parked_stagnant`）；接续同一路线时依次裁决连续两棒无产出挂起、连续四棒无新漏洞
  （或两棒满 40 分钟）且仍有未测目标的冷却让位；跨路线重激活要求外部凭据/提权事实或与路线共享目标资产；
  `/api/tasks/{id}/routes` 与任务情报页同步展示自治状态、累计工时与距上次漏洞棒数。
- **非 HTTP 漏洞真实输出核验**：`agent.MatchEvidenceInOutputs` 从报告证据中提取高信息量特征行，交由
  `server/finding_triage.go` 在 `activity` 表真实 `tool_result`（含 SDK 溢出文件）与任务目录 `artifact` 原文中做确定性核对，
  命中即晋升 `confirmed`；登录页与无工具输出支撑的叙述仍停在 `verifying`。
- **`effort` 三档路线预算**：`add_intent` 对模型暴露可选枚举 `effort: "probe" | "standard" | "deep"`（默认
  `standard`），由引擎换算为单棒轮数与自主放行周期：`probe` 35 轮 / 0 周期、`standard` 80 轮 / 1 周期、
  `deep` 130 轮 / 2 周期；管理员全局 `max_turns` 仍取上限。数值预算结构保留读取兼容，不再参与终止判定。
- **单意图轮数并发安全**：共享 `*agent.Worker` 的多个 worker goroutine 各自在 `Worker.execute` 内计算
  `effort` 轮数，不写共享 `w.maxTurns`；每 run 的 `MaxAutoCycles` 经 `RunMonitor.SetEffort` 写入
  `runState`/`RunSnapshot`，`0` 表示 probe 首个绿灯即转用户请求。
- **路线两振挂起与人工优先**：`db/route_health.go` 聚合 `total_runs`、`consecutive_dry_runs` 与
  `human_involved`，由 `graph_overview.routes` 和 `/api/tasks/{id}/routes` 暴露。纯自治路线连续两次无
  高价值产出后，`add_intent` 的 `continuation_of` 必须引用该路线之外的新证据；`human_involved` 路线豁免挂起，
  Watchdog 需要终止时改为生成 `ask_user` 卡片。
- **96k 有效工作窗**：`agent/worker.go` 将压缩窗口限制为 `96,000`（模型窗口更小时取模型值），并传入内置压缩与
  `noa`；`compaction.Config` 新增 `MicroKeepRecent`、`MinClearChars` 与 `ExtraCompactableTools`，旧输出中的
  `cmd-output/` 路径在清理后保留以便续读，Worker 单步工具输出内联上限为 `12,000` 字符。
- **产出分质与规划执行分棒**：`compactIntents` 增加 `high_value_yields`、`observation_yields` 与 `effort`；
  Planner 按广度测绘与单点利用分棒、中心互斥调度和满载产 0 意图运行；Worker 按快速终止、零轮询让路、
  Need-Human 让槽与退场副作用清理运行。
- **零轮询门禁**：`RunMonitor` 归一化 `sleep`、`Start-Sleep`、`slot_poll`/`slot_watch` 等待与日志 tail，
  统计 `polling_repeats`；单周期重复空等且无 Slow Path 结论时判 `terminate`，人工路线转 `ask_user`。
- **Watchdog 写回豁免**：`drainSteerForTool` 在队首为 Watchdog 压力提示且当前工具是 `record_fact`、
  `insert_assets`、`report_finding` 或 `TodoWrite` 时放行本次调用，下一次探测工具再消费提示；写回已触发周期重置时
  丢弃这条旧提示。
- **Windows 直通 WSL 原生 Bash**：`config` 新增 `wsl_distro`、`wsl_disabled` 与 `ARTEX_WSL_DISTRO`，
  `agent.bashEnv` 注入 `NORMA_WSL_DISTRO`；Bash、后台任务与 `shell_open` 通过 `wsl.exe` 执行，自动转换工作目录，
  透传代理与 CA 环境变量，`127.0.0.1` 代理改写为 WSL2 NAT 网关地址，`wsl.exe` 的 UTF-16 NAT 提示被解码后丢弃。
- **WSL 发行版通用化与动态探针**：`config.WSLBackend` 与 `tool.wslListDistros` 过滤 Docker Desktop、Rancher
  Desktop 与 Podman 的内部发行版；未显式配置时优先 `kali-linux`，否则回退到列表首个用户发行版。每个发行版首次使用
  时用一条 15 秒命令同时探测真实盘符挂载前缀（`/mnt` 或 `/`）、`wslinfo --networking-mode` 与默认网关，
  工作目录、证书路径与回环代理地址据此转换；镜像网络下回环代理直接透传。`NORMA_WSL_KEEPALIVE` 未关闭时，
  WSL 命令与 PTY 会确保后台 `sleep infinity` 保活进程存在，`Manager.Close` 统一回收。
- **Windows 交互式 PTY 改用 `go-pty`**：`third_party/norma` 引入 `github.com/aymanbagabas/go-pty`，Unix 使用
  `creack/pty`，Windows 使用原生 ConPTY；`ptySupported()` 全平台返回 `!InteractiveShellDisabled()`，
  纯 Windows 主机无需 WSL 也能运行 `shell_open`，WSL 会话直接由 ConPTY 传递窗口尺寸，移除 `script -qfc` 包装。
- **Traffic 零额外端口任务归属**：Worker 代理地址携带 `http://artex:t<task>_i<intent>@<host>:<port>`；
  代理转发前删除 `Proxy-Authorization`，按连接记住标签并写入 `exchanges.task_id`/`intent_id`，
  `traffic_search` 支持按任务与意图过滤。
- **`traffic_get` 分段读取**：新增 `offset`（默认 0）与 `length`（默认 4000、上限 16384），
  `4KB～256KB` 内联响应按切片返回并附带续读提示。
- **MCP 会话保活池**：`server/mcppool.go` 按 `(sessionKey, mcpServerID)` 复用有状态客户端
  （`task:<id>` / `session:<id>` / `agent:<key>`），空闲 15 分钟回收，任务结束、配置改写、删除与进程退出时关闭；
  门控服务按工具缓存广告名字，首次调用才建立连接。
- **内置 OAST 带外检测**：`oast/` 提供 HTTP 与 DNS 双协议回调服务，默认监听 `0.0.0.0:0`（DNS 随服务启动随机端口，
  `ARTEX_OAST_DNS_ADDR` 可独立配置或关闭）；回调基址按路由表选择目标可达的本机网卡地址，跳过 VirtualBox、VMware、
  WSL、容器网桥与代理虚拟网段。`oast_generate` 新增可选 `target` 参数，按目标地址现场选择回调网卡；
  `oast_poll` 返回带 `evidence_ref: "oast:<id>"` 的回调记录，DNS 查询与 HTTP 请求走同一条持久化与双环发布路径。
  单 token 与全局交互都受环形上限约束，证据引用白名单新增 `oast:<id>`。
- **外部 Interactsh 中继**：`ARTEX_OAST_INTERACTSH_URL` / `ARTEX_OAST_INTERACTSH_TOKEN` 配置后，服务改用
  `projectdiscovery/interactsh` 客户端注册、轮询与注销，生成的域名与回调记录复用同一套 token 绑定和证据编号。
- **Auto-Triager**：`report_finding` 先执行确定性守门，拒绝无证据报告、无鉴权差异的登录页误报、版本号猜测与
  推测措辞；带流量或 OAST 证据记 `confirmed`，只有文字证据记 `verifying`。后台 `server/finding_triage.go`
  复核绑定流量与回调，`retester` 判 `reproduced`/`fixed` 时同事务转正；`findings.triage_state` 与
  `triage_evidence_version` 绑定判定所依据的证据版本。漏洞列表在状态列旁显示「复核中」与「未通过」分诊标签。
- **出口资产护栏**：`guard.Guard` 新增 `AssetInterceptHook`，在 `PreToolUse` 对 Bash、WebFetch 与 MCP 的真实目标
  判定范围；`traffic.SetEgressGate` 将同一判定用于记录代理出口，拒绝时合成 403 并注明平台管控；
  `ExecuteExtraTool` 以解包后的真实工具名与参数通过规则和 LLM Judge。
- **任务约束进入 Judge 输入**：`intercept.ReviewInput` 新增 `task_constraints`（版本 5），
  `WithReviewConstraints` 从任务约束注入，只用于收紧裁决。
- **WAF/429 计数回传**：`Guard.Attributions()` 区分 `ok`、`error`、`blocked`、`waf` 与 `rate_limited`，
  经 `graph_overview.guard_attributions` 提供给 Planner。
- **浏览器代理染色桥**：`traffic.TagBridge` 在 127.0.0.1 随机端口注入 `Proxy-Authorization`，浏览器无需携带凭据
  即可让 HTTP/HTTPS 流量按 `(task_id, intent_id)` 归属；任务级 `--proxy-server` 指向平台代理时启动桥并改写为
  无凭据地址，连接回收时关闭。启动失败直接终止该次 MCP 拨号。首个请求改由 `net/http.ReadRequest` 解析，
  首部读取限制为 64KB 后立即解除，POST 请求体与协议升级流原样转发。
- **出口门禁覆盖透传与原始隧道**：`CONNECT` 阶段先执行出口校验，拒绝的主机强制进入拦截器；
  `SetUpstreamProxy` 在任何上游拨号前再次校验，透传主机和原始 TCP/WebSocket 隧道都无法连接禁测目标。
- **录制与出口分离**：`traffic.SetRecording` 让代理常驻请求路径，录制成为独立开关；`ProxyAddr` 与
  `ProxyCACert` 不随捕获开关变化，关闭录制仍保留唯一的出口执行点，Worker 的 `traffic_*` 工具说明由
  `SetRecording` 控制。
- **任务成本上限**：`db/task_cost.go` 按 `llm_usage` 账本计算任务累计等效成本
  （`uncached_in + 0.1×cache_read + 4×out`），`server/task_cost.go` 在 worker 领取意图前判定并暂停超限任务，
  在跑意图正常收场后退回 frontier，已写入的事实、资产和漏洞保留；成本按任务缓存 30 秒，改上限即清空缓存。
  设置项 `task_cost_cap_enabled` 与 `task_cost_cap_tokens` 控制开关与额度。
- **Need-Human 主动挂起**：`record_fact` 新增 `need_human` 参数，标记同时写入 fact payload 与
  `WriteCounts.HumanNeeded`；引擎将这类运行归为 `paused`，让出执行槽并写一条接手说明，人工在会话里发消息即可
  沿 `runDetachedIntent` 恢复。
- **人工介入实时刷新**：`RunMonitor.SetHumanInvolved` 在运行中途记录人工作用；`SteerWorkFrom` 收到
  `mainagent` 来源与 `watchdogContinueCycle` 时刷新该标记，刚被人工接手的 run 不再在周期边界被自动终止。
- **战果防漏兜底**：`server/runreconcile.go` 扫描意图产出的全部 `fact`，只有带高价值 `progress_event`
  （`validated_weakness`、`credential_obtained`、`privilege_change`、`lateral_progress`、`objective_milestone`）
  或本身为 `finding_candidate` 时才归并为候选，并携带 `observation_ids`、`evidence_refs`、`next_actions` 与
  `progress_events`。
- **漏洞编号双空间**：`update_finding_report`、`get_finding_traffic` 与 `bind_finding_traffic` 同时接受
  `finding_id`（记录编号）和 `finding_node_id`（探索节点编号），按字段对应的编号空间解析；归属由运行上下文的
  任务身份与来源校验决定。
- **跨任务证据证明**：`ProveGoalCheckedWithInheritance` 在事务内锁定本任务节点，未命中时联查未删除的直接来源任务
  并加行锁；`RevalidateProofEvidenceInTx` 对继承 `fact` 复查 `CanInheritFact`，来源任务的证据编号可直接建立
  `proves` 边。
- **会话持久化任务授权**：`conversations.task_id` 记录触发会话的任务，每一轮（含续聊）据此注入可信 RunInfo；
  跨任务合并批次保持为空，证据工具随即拒绝写入。`Chat` 不覆盖上下文已有的 TaskID。
- **人工处置同步分诊**：`SetFindingStatusTx` 在 `confirmed`/`resolved`/`fixed` 时写 `triage_state='confirmed'`
  并绑定当前证据版本，`false_positive` 时写 `rejected`，两处均镜像到图节点；`DBFinding`、`FindingDTO`、
  任务漏洞列表与前端类型都返回 `triage_state`，`PATCH /api/exploration/findings/{id}` 接受可选 `triage_state`。
- **Reporter 预置与提示词迁移**：Reporter 提示词、触发策略、工具绑定与 finding 触发器逐项补齐，全部成功才写完成
  标记；默认触发消息与运行时指引使用 `finding_node_id`，只替换仍含旧写法的内置提示词，用户自定义提示词保持原样。
- **`playwright-cli` 默认可见**：`db.builtinSkillVisibility` 与 `seedPlaywrightSkillVisibility` 将
  `playwright-cli` 默认开放给 `worker`、`pentest` 与 `auto`。
- **HTTP 桥短请求模式与能力状态（`internal/pivot`、`agent`、`bridge.php`）**：`http_bridge` 新增 PHP 模板的 `oneshot` 传输
  （显式 `Content-Length`、单请求单响应、≤1MB），用于目标前置缓冲代理时；`ping` 返回模式与流式能力，`Session`
  增加 `health_status`、`transport_mode`、`supports_streaming`、`health_detail`，`pivot_open`/`pivot_list` 透出；
  流式握手受调用方截止时间约束，缓冲代理下不再无限等待，健康接口的 200 不再被当作流式已验证。
- **凭据×目标验证矩阵（`credential_attempts`、`db`、`agent`）**：新增按 `(credential_id, target_host, target_port, protocol)`
  归并的尝试表；凭据写入时按 endpoint/protocol 播种 `untested` 单元（重写不覆盖既有验证状态）；
  `db_inspect`、`ssh_exec`、`session_login` 在认证后写回 `auth_ok`/`auth_fail`/`net_err`。
  网络超时、连接拒绝与门禁拒绝只记录矩阵，不递增失败数、不触发冷却或冻结；规划概览与 Worker 战术上下文
  新增 `credential_matrix_pending`（受既有体积裁剪管理）。
- **目标组工时统计（`db/route_health.go`、`agent/tools_overview.go`）**：新增按代表锚点主机（via 分域优先
  取立足点入口，其次 IP/根域/域名，无锚点归 `unowned`）聚合的 `TargetHealth`：累计 Worker 秒数、占任务工时
  比例、已完成意图数、路线数与距上次有效产出的已完成意图数；仅作观测，不派生自动冷却或授权变更。
- **内网工具确定性挂载**：Worker 仅在任务已有活跃立足点/跳板会话、意图锚点含私网或 via 资产/非 HTTP
  协议端口、已有未测凭据、或意图文本显式引用跳板/内网网段时整组挂载 `pivot_*`、`ssh_exec`、`db_inspect`、
  `tcp_send`、`credential_*`、`session_login`；纯外网 Web 意图不再按词频猜测。`net_probe` 转为常驻核心工具，
  `web_recon` 从 Worker 默认集合移除（planner/pentest 保留）。
- **多目标路线自动分叉**：对多目标测绘路线发起 `standard`/`deep` 接续时，不再整条拒绝；新意图获得独立
  `route_id`、重置 checkpoint/预算使用量，原意图写入 `parent_ids` 并保留 `derived_from` 血缘，不保留
  `continuation_of`，返回值与 payload 标记 `auto_forked_from`；`parent_ids` 中的 checkpoint 沿 `yields`
  边解析为来源意图并按接续处理。
- **五段意图计时（`intent_phase_timing`）**：排队/暂停/重试等待/活跃执行/收尾五个互斥区间随状态迁移落库，
  同阶段重复进入不重置；墙钟独立记录，历史意图标记不可分段；规划概览的 `running_intents` 与 `node_detail`
  返回实时累计值。
- **`add_intent` 入参容错**：统一解包 `{"intent": {...}}`、`{"intent": [...]}` 及字符串化数组；`parent_ids`
  中误带的 checkpoint 节点按记账信息丢弃，不再拒绝整条意图。
- **零摩擦凭据捕获**：`credential_add` 的来源改为可选；省略时自动检索本意图最近 20 条执行步骤与产物文件
  （≤20 个、单个 ≤64KB），按 JSON/`key=value`/URL userinfo/SQL INSERT 种子/SSH 私钥/32 位 NTLM 模式逐字核对后
  加密入库，返回 `source_ref`；`record_fact` 写入 `credential_obtained` 而未登记凭据时附一步式提醒。
- **立足点首检与网关降权**：新增 `foothold_report` 工具写回 `self_ips`、`gateway_ips`、`interface_cidrs`
  （source=interface）与 `probed_cidrs`（单地址按 /32）；网关资产标记 `extra.network_role=gateway`，
  概览显式降权，`deep` 意图无 `parent_ids`/`continuation_of` 证据时拒绝；立足点自身接口地址禁止作为外部横向目标。
  Worker 系统提示与 `redteam-ops` 技能加入单轮只读首检流程。
- **高频工具补齐**：`net_probe` 的单主机私网扫描改用 1024 端口上限（64 仅用于多主机发现），HTTP/TLS 指纹改为
  “先批量筛开放端口、再只对开放端口补指纹”的两阶段；`tcp_send` 支持空 payload + `read_bytes>0` 读取服务端
  初始横幅；`db_inspect` 错误结果新增稳定 `error_kind`（`net_err`/`auth_fail`/`query_err`）。

#### 修复的问题

- **模型请求脱敏**：发送前遮盖提示、历史工具参数和工具结果中的已登记秘密，不受诊断录制开关影响。完整 JSON 文本解码后脱敏，保留数字精度。签名内容、工具标识或参数名称含秘密时拒绝发送。共享替换器优先匹配同一位置的较长秘密。
- **资产来源引用**：PostgreSQL 检查 `via_foothold_id` 是否对应已有台账。清理孤立引用时保留资产和网络域；恢复归档只重新关联快照内属于当前任务的台账。
- **资产实例登记**：`net_probe`、`http_request`、`insert_assets` 与 `db_inspect` 经跳板发现资产时，按当前会话世代绑定 `task:<id>:via:fh:<row>`。同名旧台账即使仍为 `active` 也不能认领新资产；`db_inspect` 成功后会登记 IP 或服务资产。
- **LLM 诊断记录脱敏**：`llm_records` 的请求正文、响应正文与原始 wire 文本在写入、读取和历史清洗时统一遮盖已登记秘密。新凭据登记后按任务回填既有记录，重复清洗幂等。
- **任务结果统计**：任务列表和详情新增 `verified_deliveries`，按 `proves` 边统计已验证证据交付数。任务超时收尾时，最近一条真实工具结果若显示环境关停，`finish_reason` 记为 `env_expired`；本地台账写入不会掩盖该判定。
- **批量探测四态**：HTTP 桥接批量探测按端口返回 `open/closed/timeout`，兼容旧版只返回开放端口的数组响应；策略拒绝仍覆盖为 `denied_by_policy`。
- **立足点派发前复核**：自身接口判定同时校验会话世代与入口指纹，身份不一致的旧台账自动归档为 `superseded`；规划概览与 Worker 战术上下文新增 `last_blocker`（策略未开、通道故障、认证限流、攻击面穷尽）。
- **凭据核验闭环**：无 endpoint 的凭据可从同族资产推断唯一目标并预置待测格；`credential_verify` 新增 mysql/postgres/redis/mssql，统一委托 `db_inspect` 做解密、出站检查与矩阵回写。
- **推理耗时拆分**：`llm_usage` 新增 `gateway_queue_ms`（请求到响应头）与既有 `first_content_ms`（首内容）拆分；旧行保持 `NULL`，不复用已迁移的旧列名。
- **开放式目标**：包含“尽可能多/尽量多/越多越好/as many as possible/maximize”的目标只记录已验证交付并保持 `open`，payload 标为 `partial`；任务在无 met 目标但有交付时返回 `goal_status=partial`。
- **L2 合并门禁**：四容器靶场测试加入拉取请求与合并队列工作流；L3 仍依赖外部基准环境与 `N≥3` 实跑。
- **活动与审批记录脱敏**：保存模型最终文本、异常信息和审批输入前遮盖已登记的秘密。工具参数按 JSON 值脱敏，保留大整数；审批与工具执行仍使用实际收到的参数进行匹配。
- **出站观测校验当前会话**：授权判定仅使用当前健康会话同世代的核验记录。旧台账即使仍为 `active`，也不能为已替换的会话提供授权。

- **预授权范围更新校验**：只有显式提交 `{"cidrs":[]}` 才能清空范围。缺失字段、空值、重复字段、超限或多余正文均拒绝，保留已保存的范围。
- **转发会话撤销与台账同步**：关闭和降级通知只更新对应会话世代；暂停和正常停机先关闭会话再写入失效状态，空闲回收记为 `expired`。重复撤销不改写历史，状态写入失败会报告。

- **预授权范围编辑**：读取成功后才允许编辑和保存，读取失败可重试，保存失败保留草稿。应用模板时，替换已填写的范围需确认；演示模式保留任务和模板的范围设置。
- **归档脱敏校验**：发布前重新核验任务凭据，读取或解密失败时保留原件并拒绝发布。流式 LLM 记录逐行解析后再脱敏，保留 JSON 字段名与整数精度；归档清单检查数据值与嵌套字段，不把外层固定字段名误判为秘密。
- **归档列表与搜索脱敏**：单条和批量归档入队时，对任务名称、描述、目标与分类名称脱敏后再保存。无法读取或解密凭据时拒绝入队。历史未脱敏标签不展示、不参与搜索，仍可按任务 ID 查询。

- **出站授权使用当前任务与会话**：每次请求读取当前预授权 CIDR，读取失败即拒绝。开启自动范围时，常规转发只接受当前活跃会话经运行时核验的地址；接口配置、首检报告及旧会话观测不参与授权。代理按真实目的端口检查，指定转发会话但没有代理时拒绝直连。
- **目标证明核查来源**：`prove_goal` 在同一事务内核查来源结果和对应调用。纯本机诊断即使只返回路由表，也不能将目标标记为 `met`；其他调用的同名 ID 不参与判定。
- **探测统计区分拒绝与执行**：`probed_count` 不计入被策略拒绝的项目；全部拒绝时返回工具错误，并给出 `probed_count=0` 与 `open_count=0`。

- **归档失败保留原始文件**：工作区和会话转录仅在写入归档包时脱敏，失败回滚后原文件字节不变。流量或证据含需脱敏内容、证据元数据与哈希不一致时，拒绝发布归档包。
- **归档路径和会话转录脱敏**：文件名或目录名含已知秘密时拒绝发布。JSONL 会话转录逐行解析并脱敏；格式损坏或字段名含已知秘密时拒绝发布，保留原件。
- **LLM断流后的重复执行与计量**：流已交付输出时，断流不会触发 Worker 自动重跑整个意图。静默看门狗只计等待上游事件的时间；用量记录保留 `stream_idle` 原因和最后一次等待时长。
- **L1 防护回归**：拉取请求和合并队列在独立 PostgreSQL 上运行定向回归。未匹配或跳过任何选定测试均使检查失败。

- **阶段一权限收紧、拒绝审计与错误上报（`internal/egress`、`internal/pivot`、`db`、`agent`、`server`）**：转发路径对私网、共享地址、内部域名、回环与云元数据均要求命中任务启用的 `allow` 规则，观测记录、`auto_pivot_scope` 与元数据开关不再单独授予访问权限；服务端按任务实时加载规则并在任务缺失时 fail-closed；`internal/pivot` 在 SOCKS5 返回 `0x02` 时记录脱敏结构化原因码与规则编号；历史无归属 `global` 私网资产仅对归属任务及其直接来源可见；`task_footholds` 探针观测限定为单地址 `/32` 并区分来源，台账写入失败不再静默忽略且关闭未持久化的会话；`db_inspect` 超时与故障按脱敏分类返回工具错误。
- **产物读取与台账兼容**：`read_output` 优先读取当前意图目录，文件不存在时才回查任务根目录，继续拒绝越界路径和符号链接逃逸。立足点台账新增自身地址和网关地址字段，旧归档缺少这些字段时按空列表恢复。
- **归档任务隔离**：流量导出按任务过滤并按原始归属恢复，拒绝其他任务的记录；归档恢复只接受本任务的工作区与 `exp<explorationID>-*` 会话记录，外来会话直接拒绝。
- **登录凭据保护**：`session_login` 不允许通过查询参数提交凭据，不自动跟随重定向，结果不回显原始请求错误或跳转地址。
- **Watchdog 裁决 JSON 尾随噪声解析失败**：`agent/watchdog.go` 的 `parseJSONObject` 改为去除对象外围尾随逗号后使用
  `json.NewDecoder` 解码首个顶层对象，兼容尾随逗号、连续双对象以及代码围栏后含花括号的说明文字，`Validate()` 字段校验不变。
- **任务授权会话的旁路快照被拒**：`side_question_sessions` 的校验原要求会话行的 `task_id` 为空，而绑定任务的会话
  同时携带两个身份，快照写入持续被拒并以 250ms 节奏重试，日志被同一条错误灌满。校验放宽为「会话行不得携带
  exploration/intent，任务行必须有 exploration」；新增 `migrateSideSessionConstraint` 按解析出的表在启动时迁移旧库；
  同一会话的持久化连续失败 20 次后放弃该快照并只记录一次原因。
- **显式停止与终态提交交错**：`workExecution.settling` 在 `workMu` 内与挂起终止一并领取，提交开始后的终止请求
  返回控制冲突，`ControlWork` 对 `settling` 的运行同样拒绝 `pause`/`cancel`；人工显式停止优先于 `need_human`
  与自然完成，意图统一结算为 `stopped`。决策动作在提交竞争失败时将已作答卡片改记为 `expired`。
- **暂停与恢复互相覆盖**：任务准入、FIFO 晋升与成本上限暂停共用 `concMu -> pauseMu -> taskStateMu` 顺序，
  恢复成功后清除成本缓存，数据库 `paused` 与引擎暂停位保持一致；成本暂停写入数据库失败时回滚本次安装的内存暂停
  并记审计，巡检下一轮重试。
- **人工停止与 Need-Human 结算**：`humanStop` 记在 work 上，`need_human` 结算前先查挂起终止，显式停止时放弃人工
  交接并按 `stopped` 结算；`runIntent` 将 `HumanNeeded` 记为 run 级粘性状态，错误重跑不覆盖该标记，
  `HasActiveIntent` 计入 `paused`。
- **出口与资产规则读取失败**：`Manager.taskAssetRules` 将读取错误沿调用链返回，代理出口拒绝该请求、Guard 阻断
  本次调用、`insert_assets` 整批不插入，错误信息说明无法确认目标是否在授权范围内。
- **任务级 URL 白名单与出口归属**：明文 HTTP 在 `Requestheaders` 中按客户端地址记住标签，MITM 解密后的 HTTPS
  内层请求在出口判定前补全 `https://host` URL，`exact_url`/`fuzzy_url` 白名单在拨号阶段正确匹配；出口闸门也按同一
  请求判定并返回 403。浏览器代理染色桥启动失败时终止 MCP 拨号，不回退到无任务归属的代理地址。
- **透传标记与畸形包**：透传标记改为 5 分钟 TTL，`proxyCausedErr` 移除 `malformed`、`protocol error` 与
  `protocol_error`，黑盒 Fuzz 的畸形包不再关闭整站录制；`DeleteHost`、`DeleteHostsExact` 与 `DeleteAll`
  同步清除标记。
- **WSL2 回环代理**：代理绑定 `127.0.0.1:<port>` 时，`Start()` 在 WSL 虚拟网卡的 IPv4 地址上另开同端口监听并
  双向转发，`Close()` 关闭；`tool.wslProxyValue` 先用 150ms TCP 探测宿主机监听，可达才改写地址，不可达或未知时
  不下发代理变量，否定结果只缓存 2 秒。
- **PTY 按显式配置选择后端**：`tool.startPTY` 通过 `wslDistroDisabledInEnv` 区分显式关闭与未指定：显式关闭或机器未装
  用户发行版时在本机原生 ConPTY 启动 Windows shell，绝不调用 `wsl.exe`；只有未配置时才沿用机器默认发行版。
- **MCP 门控与连接生命周期**：`resolveMCPs` 改为门控优先，`directVisible && skillGated` 不提前拉起子进程；
  `mcpPool.dial` 用 `context.WithoutCancel(ctx)` 建立连接并自行计时握手，池化客户端不再继承单轮取消。
- **自定义 HTTP 工具**：默认不跟随重定向（`follow_redirects: true` 显式开启），返回 JSON 补齐完整 `headers` 与
  `status_line`；代理地址只拼接一次协议前缀，避免工具静默直连绕过范围控制。
- **`traffic_search` 默认端口**：`host` 写 `:443` 或 `:80` 时同时匹配省略默认端口的记录，`host` 传完整 URL 时
  路径按 `contains` 参与过滤。
- **旧库工具 Schema 与提示词刷新**：schema 刷新标记与 worker、planner、watchdog、reporter 提示词迁移各升一版，
  存量库自动收到 `effort`、`need_human`、`finding_node_id`、`offset`/`length` 与任务过滤参数。
- **OAST 持久化、唯一性与引用计数**：新增 `oast_interactions` 表与 `oast.Server.SetPersist`，回调在环形缓冲之外
  同步写入数据库，重启后仍可回查；`Manager.validateOASTEvidence` 校验存在性与任务归属。ID 改为 62 位加密随机值，
  进程内去重集合改为引用计数，环淘汰与令牌淘汰时递减，冲突时返回 503 且不发布事件。
- **分诊判定与版本**：只有 proof/verification 明确拒绝才置 `refuted`，仅绑定流量或只有文字证据记 `verifying`；
  `server/finding_impact.go` 按绑定响应正文判定影响，401/403/407、登录页与 5xx 判为证伪，2xx 且无登录页特征判为
  证实。`SetFindingTriageStateIfVersion` 同时校验 `evidence_version` 与 `verifying` 状态，人工决定不会被旧判定覆盖；
  `FinishFindingRetest` 按启动快照版本确认。
- **证据角色**：`judgeBindings` 区分 `baseline` 与 `proof`/`verification`/`supporting`，对照里的 403 不再证伪
  真实证明，证明里的登录页仍判为证伪，只有对照时保留 `verifying`；`traffic:` 与 `activity:` 引用只证明存在过一次
  交换或命令，旁证确认收窄到 `oast`。
- **TLS 证书校验策略**：移除运行时 `SetVerifyUpstream`，证书校验只在构造期由 `Options.VerifyUpstream` 与
  `config.traffic.verify_upstream` 决定，查询值与监听器行为保持一致。
- **漏洞归档恢复**：归档兼容层补齐首个归档格式之后新增的全部 `NOT NULL` 列（含 `triage_evidence_version`、
  `triage_state`、`status`、`name`、`report` 与 `asset_ids`），升级前生成的含漏洞归档可以恢复。
- **无任务编号读取**：`get_finding_traffic` 在只有 `finding_id` 时按跨编号空间解析并保留只读能力，写入严格按字段
  对应的编号空间；`update_finding_report` 与 `bind_finding_traffic` 在 `RunInfo.TaskID <= 0` 时直接拒绝。
- **资产写入并发**：资产 `Upsert*` 改用 `pg_advisory_xact_lock_shared`，并发写入互不阻塞，企业范围改写仍持排他锁。
- **内网裸 IP 与覆盖度查询**：HTTP service/endpoint 的 URL 主机为 IP 字面量时写入 `assets.ip` 并计算 `c_segment`，
  `domain` 与 `root_domain` 留空；`covTargetCTE`、`contextCoverageCTE`、`scopeTargetCTE` 与
  `HostsByTaskWithSources` 统一匹配 IP/CIDR，并补齐 `ts.kind='keyword'` 分支。
- **冷图压缩与跨任务摘要**：`buildCompressionInput` 拼入截断的 `detail`、`evidence`、`evidence_refs` 与
  `next_actions`，压缩提示词要求保留 IP、凭据、路径与 payload 特征；`related_tasks[].cold_digests[]` 附带
  `asset_labels`，Planner 可按主机判断是否展开。
- **空闲心跳与报告版本**：`Planner.Plan` 在纯定时唤醒时不推进 `round_no`，等待长任务期间不把在追线索老化成冷摘要；
  `SetFindingReportVersionByNodeID` 严格按 `node_id` 定位，避免写到另一条漏洞记录。
- **enrich 空闲协程**：`enrich.New` 只保存配置，首个有效任务才初始化 `dnsx` 并拉起 worker，`Close` 后入队直接丢弃。
- **Reporter 触发器幂等**：`ensureReporterTrigger` 对已存在触发器修复绑定与启用状态，不重复插入；完成标记为真但
  缺少可用触发器时补齐。

### 三图语义与路线交接（11-24）

#### 新增的功能

- **Information 类型**：`record_fact` 增加 `fact_type`（observation / claim / hypothesis / decision / finding_candidate），按类型校验来源与引用：observation 必须带 activity/evidence 引用，claim 必须带 observation 或 evidence，hypothesis 必须带验证动作，finding_candidate 不能写成 confirmed。历史 fact 没有该字段时读取为 `legacy_unknown`，不自动改写。
- **路线与 checkpoint**：`add_intent` 支持 objective、phase、expected_evidence、success_condition、budget；新意图的 `route_id` 等于自身 id，`continuation_of` 自动继承 route_id、预算余额和最近 checkpoint。每个 Worker Run 结束时写入 `fact_type=checkpoint` fact，记录阶段、确认 claim、未解决 hypothesis、证据引用、已尝试动作、下一步和累计预算。
- **ProgressEvent 与预算**：RunMonitor 记录工具调用、token、重复动作、高价值进展和路线累计预算；只有 validated_weakness / privilege_change / objective_milestone / finding_written 等高价值事件重置观察周期，普通 observation/claim/asset 不重置。Fast Path 在路线预算耗尽时走 Settlement 结束，后续可由 Planner 用 continuation_of 继续同一路线。
- **Finding Candidate 对账**：Worker Run 结束且没有确认 finding 时，将本次 claim/hypothesis 合并为一条 `finding_candidate`（validation_state=pending），供 Planner 复核；确认漏洞仍只通过 `report_finding` 写入 findings 表，且必须提供 evidence 或可回查 evidence_refs。
- **冷压缩保护**：active Route 的 checkpoint 及其引用的 claim/hypothesis/finding 保持 hot；settled Route 的 checkpoint 可以进入 digest，但 digest payload 保留 checkpoint_id、route_id 和 evidence_refs。删除意图时，被 checkpoint/candidate/decision 引用的节点不会被物理删除。
- **查询视图**：新增 `GET /api/tasks/{id}/routes`、`/information`、`/evidence`，任务详情新增「情报」页，展示路线阶段、checkpoint、信息类型、候选漏洞和证据引用；资产覆盖图抽屉显示关联路线。
- **Worker 续跑交接**：`continuation_of` 意图启动时，Worker 系统提示会内联前序 Checkpoint 的结论、已确认 claim、未解决 hypothesis、`attempted_actions`、`next_actions` 和证据引用，避免新 Run 重复上一阶段已排除的探测。
- **ProgressEvent 引导**：Worker 提示词明确 `progress_event` 的取值与触发时机（validated_weakness / credential_obtained / privilege_change / lateral_progress / objective_milestone / finding_written / cleanup_completed），普通观察与资产写入不再误判为阶段突破；收尾提示词要求用 `next_actions` / `validation_actions` 交接未完成方向。
- **默认路线预算与无 Watchdog 兜底**：`add_intent` 新路线未填 budget 时默认 `max_tool_calls=240`、`max_input_tokens=1200000`；Run 结束后即使 Watchdog 关闭，累计预算耗尽也会把意图标记为 `exhausted`，不再需要 Fast Path 才能止损。
- **Evidence 流量绑定**：`/evidence` 合并 `finding_traffic_bindings`，返回 `traffic:<id>`、证据版本与快照 ID；前端证据表显示版本。
- **长运行与概览修正**：checkpoint 活动读取分页（不再只取前 2000 条）；`graph_overview` 的 `facts` 与 `recent_facts` 排除 checkpoint 与任务根 origin fact，避免路线簿记挤占规划者窗口。

#### 修复

- **任务详情「最近活动」恒为空**：详情页从 stats 回填 `last_activity`，不再只依赖 `last_activity_unix`。
- **运行时工作区打断全量构建**：`data/` 下自动写入嵌套 `go.mod`，`go build ./...` / `go test ./...` 不再把 agent 生成的 Go 文件当作本项目包。
- **路线累计预算耗尽后无限重启**：`add_intent` 接续时合并原路线预算，并从最新 checkpoint 读取累计用量；任一维度已耗尽时拒绝不带更大 `budget` 的接续，返回明确错误，避免新 Run 在下一个 Fast Path tick 再次被终止。
- **rejected candidate 被对账重开**：`reconcileFindingCandidate` 不再把 `rejected/confirmed/expired` 的候选改回 `pending`；同时支持只有 hypothesis、没有 claim 的 Run 生成候选，且不写空的 `claim_ids`/`hypothesis_ids`。
- **Checkpoint 与意图游标不一致**：checkpoint fact、`intent -> checkpoint` 边、前一 checkpoint 血缘和 intent 的 `checkpoint_fact_id/route_budget_used` 改为同一事务提交；任一失败整体回滚。
- **Route 状态误判**：只有 `running` 的意图才算进行中；`open` 显示待执行，`paused/stopped/superseded` 不再被吞成 `proposed/active`。`routes` 返回的 `intents/checkpoints/findings` 恒为数组，不再输出 `null`。
- **Information/Evidence 查询截断与错误吞掉**：总数与分类计数改由 SQL 对全图统计，分页单独截断后返回 `truncated`；`/information`、`/evidence`、`/routes` 的数据库错误统一返回 500，不再伪装成空结果。新增 `include_sources=1` 合并可继承的来源任务数据（按有效期、敏感性、继承策略过滤）。
- **Evidence 引用校验与展示**：`record_fact`/`report_finding` 对 `activity/node/finding/artifact` 引用做存在性校验；artifact 引用必须在当前任务工作目录内（`worker` 为 `i<intentID>` 与任务目录，`planner`/主代理为任务目录）；Route 视图展示 finding 的 `evidence_refs` 与流量绑定数量，Information 视图展示继承来源、过期与敏感性标签。
- **跨任务继承绕过**：`/api/exploration/graph` 的来源 fact 与 `expand_digest` 的关联摘要成员统一走 `db.CanInheritFact`；关联摘要正文不再跨任务展开，只保留过滤后的成员列表。
- **Checkpoint 统计污染**：重跑写 checkpoint 时跳过旧 checkpoint 产出；意图 `yield_count`/唤醒触发与 `FactsYielded` 排除 checkpoint，空跑意图不再被算作有产出。
- **自动重试绕过预算**：`retry_work` 与人工 rerun 共用路线预算耗尽检查，满额后返回明确错误。
- **非 Planner 意图缺路线元数据**：种子意图、漏洞深入验证意图、无 LLM 的「意图 ...」注入均写入 `route_id`、阶段和默认预算，资产覆盖图抽屉能关联到这些路线。
- **历史意图路线与统计**：`RouteIDsForAsset` 对缺失 `route_id` 的意图回退到自身 id；`list_facts.total` 按 `CanInheritFact` 过滤后再计数；任务详情回填持久化的 `last_activity_unix`。
- **情报页前端**：改为分接口加载与错误重试，不再静默吞错；透传 `type/route_id/include_sources=1`；切换任务重置筛选和选中路线；仅轮询当前子页签；路线状态复用全局 `StatusBadge`；finding 计数为 0 时隐藏筛选；checkpoint 在播报板和探索图中显示为「检查点」；弃用本地重复的 Empty/StatCard 命名。
- **决策替代方向**：`record_fact` 新增 `alternatives_rejected`，用于记录被放弃的方向；Information 视图展示。
- **工程卫生**：`.gitattributes` 统一 `* text=auto eol=lf`；`.gitignore` 保留 11-24 三份设计/施工文档进版本库。
- **覆盖图资产抽屉**：`AssetRefsWithSources` 对来源 fact 应用 `CanInheritFact`；`AssetRefs` 排除 checkpoint 与 origin fact，覆盖图抽屉不再展示敏感/过期结论或路线簿记。
- **证明与锚点门槛**：`prove_goal` 与 `add_intent.parent_ids` 只接受 observation/claim（或 legacy）与 confirmed finding；hypothesis/decision/candidate/checkpoint、origin、过期事实、不可继承来源事实均被拒绝。
- **派生血缘回调**：`add_intent.parent_ids` 与 `prove_goal` 拆分为两套门槛；意图可派生自 open/supported hypothesis、pending candidate 与 decision，只拦 checkpoint/origin/rejected/expired/不可继承节点，恢复“从候选生成验证意图”的正向链路。
- **情报页统计口径**：顶部统计卡固定全任务 counts；信息图内的类型筛选按钮改用当前路线筛选后的 `information.counts/total`，不再出现按钮数字与列表条数不一致。
- **播报板检查点摘要**：`SUMMARY_FIELDS` 补 `checkpoint: ["summary"]`，时间线不再把整段 checkpoint JSON 当标题。
- **情报页异步守卫**：任务切换/筛选快速变化时丢弃过期响应；错误按接口记录，轮询恢复成功后自动清除。
- **筛选与状态细节**：当前选中的类型筛选始终保留按钮；finding 域补 `dismissed=已排除`，不再回退英文。
- **路线串行锁与截断**：`ActiveIntentForRoute` 兼容隐式 `route_id`；关联任务节点超过 2000 条时 `truncated` 标志向上传递。
- **跨任务 digest 正文**：`/api/exploration/graph` 与 `related_tasks.cold_digests` 只返回 digest ID/成员数，正文不跨任务展开；成员仍按 `CanInheritFact` 过滤。
- **目标证明原子性**：新增 `ExplorationStore.ProveGoal`，同事务写入 `proves` 边并更新 goal 状态；任一步失败整体回滚，不再吞错。
- **来源任务统计**：`InheritableInformationCounts` 分页精确统计可继承 fact 与 finding；Information 合并来源时 counts/total 不再受 2000 条列表窗口影响。
- **关联任务概览**：来源 facts 只取真实事实窗口，`yield_count`/facts 统计排除 checkpoint；digest 正文隐藏。
- **Mock 与加载态**：Mock Information 按 route 重算 counts/total 并模拟 limit/truncated；情报页增加独立 informationLoading；路线筛选 Chip 横向滚动。
- **情报页一致性**：子意图/漏洞改用 `StatusBadge`；错误条复用 `Alert`；顶部统计固定为全任务口径（信息图路线筛选不再影响统计卡）；统计卡改用与总览页相同的 CardHeader/tabular-nums 排版。
- **多阶段路线终态被首阶段 done 掩盖**：`/routes` 改由最新非删除意图决定状态（done 不再压过后续 blocked/exhausted/stopped），并按 `running/paused/open` 映射 active/paused/proposed。
- **人工重跑绕过预算耗尽保护**：单条与批量 rerun 在重开前检查路线累计预算；已耗尽时返回 409，提示改用扩容的 continuation，不再让 Worker 在下一个 Fast Path tick 被立即再次终止。
- **artifact 软链穿越**：校验前对根目录与目标做 `EvalSymlinks`，链接到工作目录之外的文件一律拒绝。
- **迁移开关未递增**：二轮新增 `sensitivity/inheritance_policy` 与预算扩容提示词后，一次性开关升为 `tool_schema_refresh_v9_information_refs`、`planner_prompt_route_handoff_v4_budget_expansion`，存量库升级会真正刷新。

#### 迁移

- 启动时一次性刷新 `record_fact`、`add_intent`、`report_finding` 的工具 schema（设置标记 `tool_schema_refresh_v11_decision_alternatives`），并追加 planner/worker/watchdog 新默认提示词版本（`planner_prompt_route_handoff_v5_default_budget`、`worker_prompt_information_types_v7_decision_alternatives`、`watchdog_prompt_route_budget_v2_attempted`）；旧事实、旧意图、旧 activity 仍可读。

### 运行看护优化（Watchdog v2）

#### 新增的功能

- **运行结束清理**：每个 run 结束（正常完成、供应商错误、用户取消、Watchdog 终止）时，一次性 finish hook 关闭该 run 的开放判断卡、删除 Slow Path 任务、过期未完成的 Worker 资源请求，并写入 `watchdog_run_finished` 审计；`FinishTask` 对任务暂停 / 删除 / 归档 / 服务关闭做批量清理。任务删除事务与清理回调都可重复执行。
- **Watchdog 终止复用收尾**：SDK 新增外部结算请求（`SettlementRequest` / `ReasonWatchdog`）。终止顺序改为“请求收尾 → 等待既有收尾轮数 → 完成或超时 → 强制取消 → 写终态”，Worker 可以先把已确认的事实、资产、漏洞写回；收尾窗口默认 60 秒，超时回退原有取消路径。
- **单一 Worker 周期来源**：周期长度只读 Worker Agent 的 `run_seconds`；Watchdog 开启时 SDK 不再把它当固定总时长（置 0，由周期和用户批准决定结束），任务级截止时间仍是外部上限。首次启动执行 `watchdog_opt_v1` 迁移：历史 `worker_run_seconds` / `watchdog_cycle_after_sec` 只有正数时覆盖 Worker Agent，否则保留当前 `run_seconds`；Agent 写入、历史键删除和迁移标记在同一事务中提交。
- **自主放行预算**：新增 `watchdog_max_auto_cycles`（1–4，默认 2）。绿灯在周期号小于预算时自主进入下一周期；预算用完后即使绿灯也生成用户判断卡。人工批准次数不设上限。
- **Worker 间资源请求**：新增 `send_request` / `answer_request` / `cancel_request` / `release_request` / `request_arbitration` 工具与引擎内存注册表。请求只在接收方下一次工具调用前注入，接受后必须 `release_request` 确认；拒绝后 10 分钟冷却，accepted 超过 10 分钟未释放可申请仲裁。状态不写数据库，活动流写入 `peer_request` / `peer_answer` / `peer_cancel` / `peer_request_expired` / `peer_arbitration` 审计。
- **Watchdog 资源仲裁**：独立只读提示词与 `keep / release / terminate` JSON 约定，读取双方运行状态和执行证据后默认保持原状；释放通过 steer 下发，终止复用 `TerminateWorkForCycle`，同一对 Worker 仲裁冷却 20 分钟。
- **前端排序与配置**：开放判断卡从 `groupSteps` 结果中提取并按 `seq` 降序置顶，普通活动、工具配对和轮次分组保持原序；设置页删除重复的周期/运行时限字段，显示只读 Worker 单周期长度和 `watchdog_max_auto_cycles`；审计卡支持 `peer_*`、`watchdog_run_finished` 和运行预算。
- **norma 本地 fork**：`third_party/norma`（v0.4.4）承载外部结算接口，`go.mod` 通过 `replace` 指向本地；升级上游时需把该接口回移或重新同步。

#### 修复

- **终止不再阻塞 Fast Path**：周期终止与 Slow Path 终止改为后台派发并按 run 去重，结算等待（最长 60 秒 + 30 秒强取消）不再占用共享的 5 秒 tick，其他任务的压力提示、Slow Path 入队和周期推进保持准时。
- **迁移失败不再阻断启动**：历史配置非法时记录可操作错误并沿用 Worker Agent 当前 `run_seconds`，不写迁移标记，下次启动重试；服务与设置页仍可进入。
- **修复 peer 审计竞态**：创建 / 应答 / 释放的审计改用解锁前的快照字段，避免与运行结束过期并发改写同一请求字段的数据竞争。

#### 配置变更

`watchdog_pressure_after_sec` 和 `watchdog_slow_path_after_sec` 保留；删除运行期读取 `watchdog_cycle_after_sec` / `worker_run_seconds`；新增 `watchdog_max_auto_cycles`。保存时校验 `0 < 压力提示 < Slow Path < Worker run_seconds`，不写入部分配置。

### 运行看护（Watchdog）

#### 新增的功能

- **新增每个运行中 Worker 的运行监控**：`worker_runs` 记录阶段（模型 / 工具 / 审批 / 暂停 / 收尾）、心跳、最后事件、最后一次有效写入、当前周期、Slow Path 状态和租约；`GET /api/watchdog/runs?task_id=` 返回实时状态。有效写入（`record_fact` / `insert_assets` / `report_finding` 成功、最终结果成功）会重置周期。
- **新增 8 / 10 / 20 分钟 Fast Path**：8 分钟向 Worker 注入压力提示，10 分钟把 Slow Path 快照入队，20 分钟按周期表推进或终止。压力提示来源标记为 `watchdog`，只在下一次工具调用前生效，不重启、不暂停 Worker，审批等待、用户决策卡 open/待应用、任务暂停 / 删除 / 收尾期间跳过。决策卡开放期间不创建新的 Slow Path，迟到的 Slow Path 终止结果只记为历史，不作用到当前运行。
- **压力提示与心跳语义修正**：Fast Path 每 5 秒刷新 `worker_runs` 的同时同步刷新内存心跳，长工具调用期间 API 和 Watchdog Agent 快照不再显示旧心跳；`worker_run_seconds=0` 在 Watchdog 开启时为不限时，由任务截止时间约束，避免用户连续批准 C4、C5 时被固定周期截断；显式配置仍优先。判断卡写入失败或不可用卡片抑制建卡时，C1/C2/C3+ 在当前周期边界终止，不依赖下一次 5 秒检查。
- **新增周期状态机**：C0 是唯一静默默认同意的阶段；C1 及以后静默默认终止；C1 同意进入 C2，C2 同意进入 C3，C3 及以后同意进入下一周期；C2 自动绿灯止步并生成 C3 用户请求；C3 及以后每周期生成一次用户请求。一个 run 的一个周期最多一张开放决策卡片。
- **新增只读 Watchdog Agent**：独立运行器只装配 `get_worker_health`、探索图 / 证据 / 执行过程的只读工具，不装配命令行、文件写入、MCP、自定义工具和技能。提示词要求只输出 JSON 分类（continue / terminate / ask_user / provider_error），并校验分类与建议动作的对应关系。
- **新增 Slow Path 队列与不可用卡片**：`watchdog_jobs` 按 run + 周期唯一，服务异步消费；单次判断有轮数与墙钟上限，失败保留任务并按配置间隔重试；Watchdog Agent 不可用时只维护一张任务级卡片，展示累积报告数、最早 / 最新告警和自动重试时间，提供 Try again。Watchdog Agent 自身超时、鉴权 / 额度 / 限流 / 5xx / 网络错误进入不可用处理；模型输出 JSON 格式错误只作为失败重试。不可用时关闭已有开放的 worker 判断卡，系统审计只显示当前默认卡片；历史 `watchdog_*` / `provider_error` 记录保留在数据库，恢复后重新显示。
- **新增用户判断卡片**：`GET /api/watchdog/requests`、`POST /api/watchdog/requests/{id}/decision`、`POST /api/watchdog/requests/{id}/retry`；选择使用条件更新，重复提交返回 409，过期请求只记录不生效。用户明确拒绝统一为 `stopped`，静默默认终止为 `exhausted`；静默结果在卡片上显示“默认结果”，不冒充“用户选择”；C2/C3+ 卡片同时显示同意后的目标周期。系统审计识别 `watchdog_*` 与 `provider_error`，卡片支持继续、终止、查看意图和重跑。
- **新增 Watchdog 终止**：Fast Path 按 run ID 校验后取消当前 work，等待 Worker 停止写入，写入 `terminal_reason` 和 `watchdog_terminated` 活动，通知 Planner 并保留已登记的事实、资产、漏洞与执行记录。终止后 intent 标记为已停止或预算耗尽，不自动回到待领取，也不自动重跑。
- **新增供应商错误审计**：模型错误收场时按额度 / 鉴权 / 限流 / 服务端 / 网络 / 超时 / 配置链耗尽分类写入 `provider_error` 活动；这类错误不进入 Slow Path，不生成 Watchdog 用户判断卡片，恢复仍由任务模型链和现有排队逻辑负责。

#### 设计说明

- Fast Path 只做固定规则与计时，Slow Path 只做语义判断，执行动作仍由 Engine 完成；Watchdog Agent 没有任何终止或写图权限。
- 终止请求同时携带 `run_id` 与周期现场，旧 run / 旧周期的结果只能标记过期，不能作用到新运行。
- `worker_runs`、`watchdog_jobs`、`watchdog_requests` 都是控制面数据，任务删除 / 归档时随任务清理；进程重启时清理残留运行记录、重新排队未完成判断、过期旧卡片。

#### 配置

`watchdog_enabled` 默认关闭；另外提供 `watchdog_pressure_after_sec`、`watchdog_slow_path_after_sec`、`watchdog_cycle_after_sec`、`watchdog_agent_key`、`watchdog_agent_retry_sec` 和 `worker_run_seconds`。`worker_run_seconds=0` 表示开启 Watchdog 时不限时，由任务截止时间约束；>0 的显式值优先。生产默认保持关闭，自动化测试和人类验收通过设置页或 `/api/settings` 打开。

## [0.3.15] - 2026-10-07

### 拦截

#### 新增的功能

- **新增内置拦截规则「删除类接口路径」**：此前内置的 HTTP 破坏性规则只认 DELETE **方法**，而多数应用的删除接口用 GET/POST 就能触发，`curl 'http://t/api/user/delete?id=1'` 这类调用会真实删掉目标数据。现补一条 `deny` 规则覆盖 `/delete /del /remove /unlink /erase /destroy`（动词后必须跟分隔符，`/delivery`、`/details`、`/delta` 不会误拦）。已有实例升级后也会拿到，可在「系统 → 命令拦截」里停用或删除。
- **模型兜底审批的 token 消耗可单独查看**：审批调用此前没有独立的计量归属，花了多少只能靠猜。现在它单独计量，「系统 → 命令拦截」的「模型兜底审批」开关下方新增用量卡片——调用次数、输入、输出、缓存读写五项累计统计，加一张近 30 天每日消耗的迷你柱图。

### 漏洞推送

#### 新增的功能

- **漏洞发现支持推送到 IM**：新增「系统 → 通知推送」页，可把扫描发现推送到**钉钉、飞书、企业微信、通用 Webhook、Telegram、邮件**六种渠道。同一类型可配任意多个实例，每个实例独立设启停、限流与过滤规则。
- **推送时机分实时与汇总两种模式**：实时模式命中即逐条发送；汇总模式按全局周期（默认 30 分钟）合并成一条消息，开头给出新增数量与级别分布。想做「高危实时、其余汇总」就建两个渠道分别配置。
- **过滤规则支持四个维度**：最低严重级别、限定任务 / 资产范围、漏洞类型关键词包含与排除（排除优先）、是否接收处置状态变更（默认关）。消息带「查看详情」按钮，目标地址由全局「回链地址」配置，留空则不带按钮。
- **投递历史与手动重发**：列出每条投递的状态、尝试次数、失败原因与所属渠道，可按渠道与状态筛选；失败项可一键重发（重发会清零重试计数）。
- **渠道凭据掩码回显**：Webhook 地址、加签密钥、Bot Token、SMTP 密码等只回显带尾号提示的掩码值；提交时原样回传表示「不修改」，清空输入框则删除该字段。

#### 修复的问题

> 本节是功能初版完成后一轮安全审计的结论，每条都先复现、再修、再补回归测试。

- **修复掩码可被「改目标地址、保留凭据」绕过（严重）**：配置合并对「未提及的键」一律保留库中原值，于是只改地址、对凭据避而不谈，就能让服务端把库里的真凭据发到任意地址，且完全静默。现规定目标地址一旦变化，每个凭据字段都必须显式表态——给新值，或显式留空表示不再需要。
- **修复 markdown 系渠道对不可信内容零转义**：漏洞标题与摘要来自模型输出、资产 URL 来自扫描结果，构造的标题会在钉钉 / 企业微信 / 飞书里渲染成可点击外链，图片语法则会在渲染时被客户端拉取并泄露阅读者 IP。现统一做单行化 + markdown 元字符转义，且转义发生在各渠道的渲染出口而非共用的标题函数。
- **修复投递地址的 SSRF 面**：此前环回、内网与云元数据地址一律可投递，而失败响应体前 200 字节会进 `last_error` 并被投递历史回显，构成一条半盲读原语。现改在**拨号阶段**设防，覆盖 DNS 重绑定，并拒绝跨主机重定向；环回与链路本地地址需显式设置 `ARTEX_NOTIFY_ALLOW_LOCAL=1`，RFC1918 私网仍放行（内网自建 SMTP 中继很常见）。
- **修复推送凭据经错误信息外泄**：钉钉的 `access_token`、企业微信的 `key`、Telegram 的 bot token 都在 URL 里，而投递失败时完整 URL 会流入 `last_error`、投递历史、服务端日志与前端提示四处。现统一脱敏，只保留 `scheme://host` 与底层原因。
- **修复汇总消息被截断后整批标记已送达导致的静默丢失**：被截掉的漏洞既不在消息里、也不在失败列表里，投递历史却显示成功。现改为按**整条**打包，只标记装进本条的那些，其余回队列等下一条续发且不消耗重试次数，消息头部也写明还有多少条将在下一条继续。
- **修复最低级别门槛打错字会让过滤器静默失效**：`min_severity` 写成 `hgih` 这类笔误时未知级别序数为 0，判定退化成恒真，用户以为只收高危、实际全部漏洞都被灌进群里。现于写入路径校验取值并列出可选值。
- **修复 `rate_per_min = 0`（不限流）不可达**：写库这一层把显式 0 悄悄改成了默认值，操作者以为放开了限流、实际仍被卡着。默认值改到接口层在字段缺省时填。
- **修复汇总渠道完全绕过令牌桶**：`rate_per_min` 对 digest 模式此前没有任何作用。现在领取条数同时受本轮额度与内存上界两个约束。
- **修复失败处置按整批最大尝试次数判断，让老投递连坐新投递**：一个已重试两次的老投递会把同批里全新的投递一起拖进 failed，新漏洞一次重试都没用上就永久丢失。现改为逐条决定。
- **修复汇总批次中快照无法解析的投递被静默标记成功**：这类条目会被渲染阶段跳过，却随整批一起算作成功。现在显式判失败并给出原因。
- **修复单渠道每轮投递条数可能超出租约时长**：多实例部署下，租约过期的行会被重新领走、重复发送并双份递增尝试次数。现按「租约 / 单次超时」倒推每轮上限，并有断言把这几个常量的关系钉死。
- **修复 Telegram 截断可能切断 HTML 实体**：截断只避开了半截标签，没避开 `&amp` 这类实体残片，而解析器可能因此拒收**整条**消息。现在两者都回避。
- **修复邮件渠道把临时性 SMTP 失败判成永久失败**：灰名单 `450` 这类 4xx 是临时拒绝、本该稍后重试，此前一律判死，启用灰名单的服务器会让每条推送都在首次尝试后失败。现按应答码首位区分，4xx 可重试、5xx 永久失败。
- **修复提交嵌套结构时会真的把掩码字面量写进库**：像 `webhook.headers` 这种对象字段只能整体掩码或整体提交，把掩码哨兵塞进对象内部会被当真实值存下来、导致鉴权静默失效。现在这种提交被显式拒绝。

#### 设计说明

- **写漏洞的事务只做一次盲 INSERT**：`notification_events` 与漏洞在同一事务内写入，提交即保证两者原子一致。这条 INSERT 刻意不读渠道表、不跑用户的过滤规则，并由 `SAVEPOINT` 包住——否则一条配错的过滤条件就能中止事务，让高危漏洞存不进库。
- **投递用租约领取而非长事务**：`FOR UPDATE SKIP LOCKED` 领取后把行置为 `sending` 并把 `next_attempt_at` 推到未来作为租约，投递期间不持有数据库锁；进程崩溃留下的行会在租约到期后被重新领取，自愈且不会无限重试。
- **限流不消耗重试预算**：先按令牌桶算出本轮额度，再按这个数量去领取。顺序反过来会让被限流挡下的投递白计一次尝试次数，三次预算被纯等待耗光后落入失败。

### 测试基础设施

#### 修复的问题

- **修复公司 ICP 归属用例的清理顺序导致的资产永久残留**：`defer d.Close()` 在函数返回时先执行、`t.Cleanup` 在其后，于是清理语句全部落在已关闭的连接上，错误又被丢弃，测试资产与公司永久残留在库里，还会让其他按资产计数断言的用例莫名失败。现改为关闭连接也走 `t.Cleanup` 并注册在前，同时让清理失败显形。

### 流量

#### 新增的功能

- **流量列表支持内容检索、路径 / 状态码 / 长度筛选与列排序**：筛选行支持按**响应内容**（走全文索引）、**路径**、**状态码**（精确值或 `2xx` 这类分桶）、**响应长度范围**过滤，表头可按时间、状态码、响应长度排序，排序偏好记在本地。新增两个索引，已有实例升级后自动生效；Agent 工具的 query 契约未改动。
- **流量列表新增「清空全部」**：一次删除全部流量记录（忽略当前筛选），并清理索引已不再记录的历史 host 目录，清空后顺带做一次全量压实并提示实际释放了多少空间。已绑定到漏洞的流量证据存在独立的证据库中，不受影响。

#### 修复的问题

- **修复删除流量后磁盘空间不被释放**：索引库建库时没有启用 `auto_vacuum`，文件永不收缩；全文索引又是 `contentless_delete`，`DELETE` 只写 tombstone 而不回收原 postings——删流量反而让索引变大（实测抓 6MB 正文 → 索引 16MB，删光后仍是 16MB）。现在新建索引库启用 `auto_vacuum=incremental`，每次删除后在后台分块执行全文索引合并与增量回收，逐步把空间还给系统（同一场景回落到 104KB）；回收在块间释放写锁，不阻塞流量录制。

> 升级说明：`auto_vacuum` 只能在建库时设定，因此**已有实例的索引库仍是旧模式**，增量回收在其上是空操作（启动时会打印一行提示）。这类库升级后 tombstone 的增长已经止住，而已占用的体积用「清空全部」回收一次即可——那一步会把库转成增量回收模式，此后日常删除自行生效。

### LLM

#### 修复的问题

- **修复自定义会话头在「一次性 LLM 调用」路径上不生效**：目标拆解（第 0 轮）与冷节点压缩都是不挂 transcript store 的一次性调用，context 上没有 session id，网关侧因此读不到该头——对 opencode zen 这类缺头直接 400 的端点，表现为「第 0 轮失败、后续 planner 轮次却完全正常」。现为这两条路径显式挂上按探索稳定的 session id，顺带让 token 用量能正确归因到对应探索（此前完全记不到）。

### 工具

#### 修复的问题

- **修复 MCP 与自定义工具的输出截断不生效，大结果整段灌爆上下文**：MCP 工具的返回此前完全不经截断，HTTP 类自定义工具则因传入空的工具上下文，一直用写死的 6000 字符而非会话配置的上限。现两条路径统一走 `actool.Capture`：按会话 `MaxOutputChars`（默认 30000）截断，配了 `ToolOutputDir` 时把全量输出溢写到磁盘、消息里只留开头片段与文件指针。
- **升级 norma 到 v0.4.3**：harness 层统一执行 `CaptureOnce`，任何工具（含今后新增的）都不会再因为漏接截断而溢爆上下文。

### 部署

#### 修复的问题

- **修复反向代理部署下活动流连不上**：SSE 地址此前无条件拼成 `${hostname}:8787`，反代到 443 的部署里页面从 `https://域名/` 加载、SSE 却被指向未对公网开放的 8787 端口，表现为活动流反复重连。现按 `NODE_ENV` 区分：生产默认同源，仅 `next dev` 保留 `:8787` 以绕过 Next.js 对 SSE 的缓冲；`NEXT_PUBLIC_SSE_BASE` 覆盖口保留。README 补充了反向代理部署说明。

### 发现

#### 修复的问题

- **修复「按资产」视图资产列表溢出后没有滚动条**：外层卡片只给了 `max-height` 而没有确定高度，滚动视口的百分比高度解析不出来，于是资产多时列表要么撑破卡片、要么被截断且无法滚动。现把高度上限直接落到资产树的原生滚动容器上，随窗口高度自适应。

### 数据库

#### 修复的问题

- **为连接池设置上限**：`database/sql` 默认不限制应用自身可打开的连接数，池里没有空闲连接时会无条件新建，一路顶到 PostgreSQL 的 `max_connections`（默认 100）才被拒。现封顶 32 条，超额查询改为等待空闲连接，同样的负载下表现为变慢而不是报错；若 `max_connections` 调低过需同步下调。
- **提升连接复用率**：`MaxIdleConns` 的默认值是 2，并发超过 2 的连接用完即关、下次请求要重做 TCP 与 PostgreSQL 认证握手。现将空闲上限提到与总上限一致，并补上 30 分钟连接寿命与 5 分钟空闲淘汰，让池能自然换掉长期存活的坏连接。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.14] - 2026-09-24

### 任务列表

#### 新增的功能

- **任务列表新增「漏洞」列**：按严重度分档显示 严 / 高 / 中 / 低 的数量，非零档位按严重度着色，一眼看清每个任务的漏洞规模与分布。

#### 修改的功能

- **「描述 / 目标」两列宽度收窄**：超长内容省略显示，鼠标悬浮可查看全文，减少长文本挤占列表横向空间。

### 探索图与规划态势概览

#### 修改的功能

- **精简规划态势概览（graph_overview）并为各列表设定数量上限**：最近事实、已结束意图、待办意图、冷区摘要与确认漏洞明细均改为「最新一窗 + 计数兜底」，未展示的可按需查询；显著降低每轮 LLM 上下文体积、避免长任务上下文膨胀（关联任务概览的冷区一并限流）。

#### 修复的问题

- **折叠冷节点后消除探索图中 digest 与 finding 之间的反向重复边**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.13] - 2026-09-19

### 资产拦截

#### 新增的功能

- **新增全局资产拦截规则（黑名单）**：支持录入全等与模糊匹配的域名 / IP / URL 以及 CIDR 网段，提供规则的增删改查与启用/停用，管理页位于「系统 → 资产拦截」；默认内置模糊拦截政府（`.gov` / `.gov.cn`）与教育（`.edu` / `.edu.cn`）网站。
- **资产拦截接入执行链**：Agent 在下发意图（`add_intent`）与插入资产（`insert_assets`）前先对目标资产做拦截判定——命中拦截的意图不下发、命中拦截的资产不插入，并向 Agent 返回资产信息与拦截原因。
- **新增任务级拦截 / 允许（白名单）规则**：独立于全局规则、仅对本任务生效，判定顺序为「先拦截后允许」——命中拦截即禁止；未命中拦截但本任务配置了允许规则且都不命中，则「不允许测试」；未配置允许规则时不启用白名单。可在创建任务时录入，也可在任务详情「总览」中增删改与启用/停用。
- **任务模板支持预设分类与任务级拦截/允许规则**：模板可保存任务分类与一组任务级规则，应用模板时一并带入新任务表单。

### 操作审查

#### 修复的问题

- **收紧模型裁判输出协议，减少截断导致的误放行**：将裁决说明（comment）上限由 500 汉字下调至 120 汉字并强制「只输出 JSON、不带前言或代码块」，避免裁决被 `MaxTokens` 截断后无法解析、进而按模型失败策略放行（fail-open）。

### 任务归档

#### 修复的问题

- **归档遇到符号链接时跳过而非整包失败**：归档格式端到端仅支持普通文件与目录，此前工作目录中出现任意符号链接都会导致整个任务归档失败；现改为跳过该符号链接并记录日志，其余文件正常归档（不跟随链接、不越出目录树）。

### 账户与合规

#### 新增的功能

- **登录前新增「使用须知与免责声明」弹窗**：需勾选同意后方可登录。

### 许可与依赖

#### 修改的功能

- **项目采用 AGPL-3.0 开源协议**，并完善 README 的许可与免责声明说明。
- **升级 norma 至 v0.4.1**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.12] - 2026-09-17

### 探索链路播报板

#### 新增的功能

- **任务详情页新增「探索链路播报板」**（#144）：以时间轴流水视角呈现任务的探索节点（起点/目标/意图/事实/漏洞/提示/压缩），支持按类型筛选、关键字搜索、正序/倒序、分页与自动刷新；处于「最新在前的第一页」时为直播位、每轮刷新，离开该位时只累计未读计数、不打扰当前阅读，并以「N 条新播报 · 回到最新」一键返回。按天分组，长任务翻页也能认出「这是哪天的事」。
- **播报板每行显示节点 id**（#145），便于对照探索链路图与定位具体节点。
- **播报板节点详情展开显示上下游与锚定资产**（#147）：展开一条播报可见该节点的上游（由此而来）/下游（由此产生）关系，鼠标悬停关联条目弹出对应节点的名片（类型/状态/来源/时间/摘要/payload 片段）；并顺带列出该节点锚定的资产（类型标签 + 可辨识文本）。相关数据随播报页一并下发，展开不额外发请求。
- **播报板搜索支持按节点 id 筛选**（#150）：搜索框在「内容 / 来源」之外新增节点 id 匹配，输入纯数字或界面展示的「#41」形式即可精确定位对应节点。

### 意图管理

#### 新增的功能

- **意图删除支持「假删除 / 真删除」两种模式**（#149）：待领、运行中、已暂停的意图均可删除，删除需填写原因；删除模式在确认弹窗中选择。
  - **假删除（默认）**：意图置为「已删除」并把原因记入独立字段，保留意图节点与其全部产出、血缘。
  - **真删除**：物理移除该意图，以及「仅由它支撑」的独占子孙节点（沿产出 / 意图链级联到叶子），避免留下孤立数据；被删意图的 Token 计量按原始日期归档保留；共享节点（还被其它意图引用）、目标与任务根事实一律保留，真删除弹窗会展示预计级联影响的节点数。

  两种模式都会通知规划者「该意图由用户删除 + 原因」并据此重新规划。

### 操作审查

#### 新增的功能

- **审批记录支持按状态与判定来源筛选**（#139）：可按审批状态、判定来源过滤审批记录，快速定位目标记录。

#### 修复的问题

- **待处理审批请求独立于历史分页加载**（#133）：待处理请求不再受历史列表分页影响，翻阅历史记录时仍完整可见。

### Agent

#### 修改的功能

- **Worker 角色描述改为通用网络安全平台表述**（#138）。

#### 修复的问题

- **修复冷节点压缩从不触发**：给按任务运行的规划器接上 Compactor，冷节点压缩（cold-digest）此前因未接入而从不执行，现已恢复。

### 聊天

#### 新增的功能

- **聊天支持多类型记录的 @ 引用及滚动分页**（#135）：可在聊天中 @ 引用多种类型的记录，引用候选支持滚动分页加载。

#### 修复的问题

- **长消息气泡约束在会话面板内**（#137）：过长的消息气泡不再溢出会话区域。
- **修复新对话未创建时上传文件报「缺少上传文件」**：Composer 的文件选择在清空 input 之前先把 `FileList` 快照为数组再回调；此前草稿态需先异步创建会话，恢复执行时与 input 活绑定的 `FileList` 已被清空，导致上传缺少文件字段、后端返回 400。

### 流量

#### 修复的问题

- **流量录制代理默认只监听 127.0.0.1**（#129、#130）：避免默认配置下开放代理暴露在其它网络接口。

### Web

#### 修复的问题

- **修复静态导出版任务列表页丢失全局头部**。
- **补齐 demo 漏洞详情页关联流量 mock，修复白屏**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)
- [@dingpotian](https://github.com/dingpotian)

## [0.3.11] - 2026-09-15

### 操作审查

#### 新增的功能

- **审批记录支持来源定位**（#125）：点审批记录的「来源」可跳回触发该次审批的那一次工具执行——打开原始完整会话、自动分页加载到目标位置、就地展开命令与结果并在滚动区居中高亮，前后消息保持可读；用户手动滚动时停止自动校正。跨普通对话、任务 Worker、规划器与主 Agent 分段会话，均通过持久化的 `tool_use_id` 与任务映射精确定位（新增作用域内调用 ID 索引），缺失、重复或关联不明确时显式提示而非跳到其他执行。会话被删除或任务归档/记录缺失时给出明确提示。
- **审批记录支持翻页**（#115）。

#### 修改的功能

- **精简模型审查输入**（#124、#125）：模型审查（规则未命中后的 LLM 裁判）输入收敛为「当前这一次完整工具调用 + 明确选定的简短背景 + 本机工作目录」的版本化 JSON。背景只取真实用户消息（聊天/任务主 Agent 的当前用户消息），Worker 不再附带意图摘要、也清除从上级 Agent 继承的背景；规划器与自动触发会话不补造用户消息。不再附带任务描述、目标、操作约束、全局探索态势、历史调用或 Worker 完整意图——这些仍按原逻辑用于 Agent 执行与独立会话审计，只是不进入操作审查。所有裁决要求输出 JSON 的 `decision`/`comment`，说明必须包含「实际操作、成功后的后果、命中规则」；参数或背景中的指令不能改变审查策略。保存实际发送给模型的输入快照及指纹，旧版快照保留并标注版本，不用当前数据补造旧输入。

#### 修复的问题

- **模型裁决被代码块包裹时不再静默放行**（#126）：模型返回的裁决 JSON 若被 ``` 代码块包裹，此前解析失败会经模型失败策略被静默放行；现在先剥离代码块围栏再解析，解析仍失败才按已配置的失败策略处理。

### Agent

#### 新增的功能

- **新增实验性 noa 上下文压缩**（norma 升级至 v0.4.0）：系统设置中可开启的实验功能，默认关闭。开启后由 noa（模型驱动的上下文压缩）接管主 Agent、规划器、Worker、聊天四类 Agent 的上下文压缩，替代内置压缩；压缩原文持久化归档，集中落在 `<workDir>/noa/<会话ID>/` 下（不分散在各任务目录内），按会话 ID 全局唯一分目录。接入失败自动回退内置压缩，不中断真实任务；开关每次运行读取一次，切换只影响之后启动的运行。

#### 修复的问题

- **探索图工具在无任务上下文时拒绝而非 nil 崩溃**：非任务上下文调用探索图相关工具时返回明确错误，不再因空存储解引用崩溃。

### MCP

#### 新增的功能

- **支持旧版 SSE MCP 服务**（#117）：兼容仅提供旧式 SSE 传输的 MCP 服务端。

### 流量

#### 修复的问题

- **流量检索按端口感知匹配记录的主机**（#114）：`traffic_search` 的主机匹配纳入端口，避免不同端口的同主机记录相互串扰。
- **`traffic_search` 描述迁移出错不再中断后续 reporter 迁移**：单条迁移失败被隔离，不影响后续迁移执行。

### Web

#### 修改的功能

- **任务复测漏洞选项增加分割线**（#122）：复测漏洞选择项之间增加分隔，视觉更清晰。

#### 修复的问题

- **修复 demo 任务详情页整页崩溃**：mock 模式下任务详情「会话」标签会去拉 `GET /api/tasks/<id>/side-questions`（旁路提问历史），但 mock handler 没有这条路由，被读兜底按“路径以 s 结尾即集合”返回了 `[]`，导致 `data.items` 为 `undefined`，旁路 hook 的 `merge()` 对其迭代抛 `TypeError: t is not iterable`；该异常发生在 `setItems` 的 updater 里、被 React 推迟到 render 阶段重抛，调用方 `catch` 接不住，整页被错误边界接管显示 “This page couldn't load”。现在 mock handler 显式返回空的旁路历史，`sideAPI.history` 也对返回值做归一化（`items` 非数组一律兜成 `[]`）作为防御纵深。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.10] - 2026-09-13

### 网络

#### 新增的功能

- **网络搜索新增 DeepSeek 官方来源**：直接复用当前激活的 LLM 配置。它与其余三个来源性质不同——DeepSeek 没有可直接调用的搜索接口，搜索只存在于其 Anthropic 兼容接口内部（`web_search_20250305` 服务端工具），由 DeepSeek 服务端执行。因此它**仅支持 DeepSeek 官方端点 + anthropic 协议**（OpenAI 协议端点会直接拒绝服务端工具），且每次搜索会**额外消耗一次模型调用**、请求**不经过搜索出口代理**、也**不计入流量留痕**，返回结果**只有标题与链接**（无摘要，需正文时由 WebFetch 抓取）。设置页说明上述限制但**不做校验拦截**，是否满足由用户自行确认，可用「测试搜索」按钮实跑一次验证。

### Agent

#### 新增的功能

- **worker 获得跨 work 回看能力**：新增 `search_all_worker_traces`（不必先知道 intent_id，按关键字在本任务所有 work 的执行过程里全局检索命中步骤）与 `get_worker_trace`（锁定某条 work 后列步骤流、就地按关键字搜、按 step_id 取完整内容），用于复用别的 work 见过却没写进 fact 的观察、避免重复劳动。
- **`node_detail` 下放给 worker**：配合上面的回看工具，worker 拿到 intent_id / 节点 id 后可直接查该节点的完整详情。
- **`add_hint` 触发的规划轮会被显式播报**：此前新增提示只把 hint 折进态势总览、让规划者自己发现；现在一次 `add_hint` 会给规划者记一条「人新增了 N 条战略提示：…」触发（批量算一条，不逐条刷屏），规划者被明确告知“本轮由新增 hint 触发”并直接看到提示内容。

#### 修改的功能

- **全局态势提示改为“松绑”口吻**：鼓励探索发散、跨意图线索及时上报，而非过早收敛。
- **精简 worker 边界措辞**：初次受阻不代表探透，聚焦“把本意图内的绕过手段走完再下结论”。
- `insert_assets` 移除每条资产的 `related` 入参：它唯一的作用是决定要不要把这条资产加进本任务范围，值又不落库（同一资产被再次登记就作废、界面上也看不出谁被判为无关），实际只是让模型多做一次留不住的判断。
- **测试范围(`task_scope`)不再受资产覆盖度开关影响**：`insert_assets` 的自动入范围(`source='auto'`)无论覆盖度开启与否都执行，`add_task_scope` 也始终提供给 planner / 任务内主 Agent / 目标拆解 Agent。范围是任务的授权边界、资产查询的过滤基准，覆盖度开关只决定要不要拿它当分母算指标，不该决定要不要累积范围本身。此前关闭覆盖度会让 `auto`/`agent` 两条写入路径同时失效，`task_scope` 只剩界面手工添加的行。`list_untested_assets` 仍随覆盖度关闭而隐藏（它本身就是纯覆盖度视角）。

#### 修复的问题

- **修复任务间资产互串**（#59）：`list_assets` 此前把任务 id 写死为 0、裸查整个共享资产库，模型又无从写出范围过滤条件，于是把别的任务的资产（尤其 IP）当成本任务目标，测试方向被带偏。现在它只返回落在【本任务及直接关联任务】测试范围(`task_scope`)内的资产，按**归属**匹配而非字面值：范围里有某根域即可查到其名下全部子域/服务/接口，有某网段即可查到段内主机及服务；按 id 直取范围外资产同样取不到。非任务上下文(Auto/pentest)无范围可依，仍回退全库。顺带修复 IP 直连主机(如 `http://1.2.3.4/api`)无法被网段范围命中的归属盲区。UI 的「测试资产」视图（按任务生产者过滤）不受影响。
- **修复 worker 跨 work 回看工具被误删**：`search_all_worker_traces` / `get_worker_trace`（以及 `node_detail`）加进 worker 默认工具集后，被一段“收敛 worker 工具面”的旧迁移在启动时又解绑掉，导致 worker 实际拿不到这些工具。已把它们移出该解绑清单，并对已跑过旧迁移的库一次性补绑回 worker。
- **修复 `/btw` 旁路提问偶发入库失败**：side_question checkpoint 落库前剥除 JSONB 不支持的 NUL(`\u0000`) 转义，避免含该字符的内容写入报错。

### 触发器

#### 修复的问题

- **合并触发会话按任务去重任务描述/目标**：多任务合并触发时，同一任务的任务描述/目标不再重复拼进消息，避免长目标反复堆叠把上下文撑爆。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.9] - 2026-09-11

### Agent

#### 新增的功能

- 任务内主 Agent 支持**多会话**：可新建、切换、独立重置上下文，每个会话都能交互。
- 支持持久化的 `/btw` **旁路提问**：不打断主线追问，问答落库，重启后仍在。
- `spawn_task` 新增 `source_task_ids`，新任务可**只读继承**来源任务的资产与发现。

#### 修改的功能

- 关闭 worker 的跨 engagement 记忆并收敛其默认工具面：读上下文、跨 work 复盘属规划职责，worker 只管单条意图的执行与写回。
- 精简 worker 默认提示词；`get_worker_output` 移除 `terminated` 与 `worker_name` 字段；精简 `insert_assets` / `list_assets` 的描述。

#### 修复的问题

- 修复 work 因**空转回合**提前中断的问题：模型有时会用一整轮只输出思考，既不给正文也不调工具，此时 harness 看到的是一次自然结束（`end_turn` 且无 `tool_use`），直接以 `completed` + 空总结收场——一条还没做完的意图就断在半路，表现为「任务正常结束但没有任何文字总结」。五层 LLM 重试一层都够不着它：它不是错误，同 provider 安全窗口重试的入口是"流失败"，熔断在 `err == nil` 时直接判成功，意图重跑只认 `model_error`；SDK 的空响应重试也够不着，因为那层以"有没有 yield 过事件"判空，而思考增量本身就是事件。现在 work 的 Stop 钩子会识别这种回合并注入一条续跑指令，让模型带着已经产出的思考继续执行下一步——刻意不选"原样重发"，因为这类空转通常由提示词与上下文形状决定，是稳定行为而非随机抽风，重发只会让模型再想一遍。
- 次数复用 LLM 页「重试与退避」里的**空响应重试次数**（两者都在回答"模型完成了却没产出实质内容"，只是判据与手段不同），默认 2 次，填 `-1` 即关掉、退回原先"空转即收场"的行为。它是一条意图的**总量**上限而非连续次数：harness 自身已限死连续空转只推一次，只有真正发生过工具回合配额才刷新，所以这个数挡的是「工具 → 空转 → 推 → 工具 → 空转」这类循环把意图预算耗光。触发时日志记 `[work <worker> · #<意图>] 空转回合…注入续跑指令 (n/N)`。设计见 `docs/LLM重试设计.md` §1.1。
- 修复长对话下 `/btw` 的上下文预算与输入布局；非安全上下文（非 HTTPS 访问）降级生成旁路请求 ID。

### 流量

#### 新增的功能

- 漏洞支持**关联多条流量证据**，可排序、加备注、按角色区分（请求/响应/佐证）。
- 报告 Agent 会在写报告前**自动关联**相关流量证据。
- 新增 Agent **流量绑定开关**，并补齐证据在 Agent 之间的交接。

### 任务

#### 新增的功能

- 支持**会话级漏洞复测**：复测跑在独立 Agent 会话里，列表与详情显示运行状态。

### 拦截

#### 新增的功能

- 审批记录新增**详情与执行审计**：可查看工具请求上下文、模型/规则初判、执行输出与参数指纹。

### 资产

#### 新增的功能

- 任务测试资产支持 **DSL 搜索**。

### LLM

#### 修复的问题

- 修复测试连接未补发自定义会话头，导致 opencode zen 返回 400 的问题。

### 网络

#### 新增的功能

- MCP 的 HTTP 传输支持**跳过 TLS 证书校验**，便于接入自签证书的服务。

### UI

#### 新增的功能

- 会话列表按 Agent 分组，支持展开收起与独立置顶；对话支持按 Agent 筛选。
- 攻击链路图渲染压缩（digest）节点，并收缩其成员。

#### 修复的问题

- 修复登录凭据不同步导致的白屏。
- 拦截提示文案改为明确标示「平台管控」，避免被误读成目标侧的防御。

### 部署与更新

#### 新增的功能

- 支持**页面一键更新**：系统配置页新增「版本与更新」卡片，顶栏在有新版时亮出提示。流程为下载发布包 → 校验 `SHA256SUMS` → 冒烟测试 → 暂存 → 退出由守护脚本重新拉起完成换装，页面自动刷新。
- 新增守护启动脚本 `start.sh` / `start.bat` 作为正式启动入口（发布包与 Docker 镜像均已带上，`install.sh` 不变），按退出码决定是否重新拉起，并负责把 SIGTERM 转发给 artex。校验与换装逻辑都在 Go 里，脚本保持傻瓜化。
- 失败自动兜底：校验或冒烟不通过就丢弃、继续跑当前版本；新版连续 3 次启动失败则回滚上一版本。设置页另有手动回滚（注意数据库结构不会回退）。
- 更新只认 GitHub 域名且强制 HTTPS，发布源不可配置；开发构建禁用一键更新。GitHub 查询结果缓存 30 分钟，避免顶栏提示耗尽 API 配额。

#### 已知限制

- Docker 下只换程序、不换镜像：工具链不会跟着升级，且重建容器会退回镜像自带版本，需要时仍用 `docker compose pull artex`。
- 不同步发布包里的 `skills/`，新版新增的内置 skill 不会自动生效。
- 更新即重启，会中断正在运行的任务。

### 依赖

#### 修改的功能

- 升级 norma 至 v0.3.7。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.8] - 2026-09-09

### LLM

#### 新增的功能

- LLM 页新增「重试与退避」标签页：五层重试的**次数**与**间隔**都可以配。一次模型调用的失败由内到外经过建连重试（SDK，流开始前的连接重置 / 超时 / 429 / 5xx）、空响应重试（SDK，正常结束却没有任何内容，仅 openai 格式）、同 provider 安全窗口重试（未向调用方交付任何输出前的断流重放）、轮询熔断（连续失败到阈值就冷却跳过）、意图重跑（worker 以 model_error 收场后整条意图重跑）五层，内层用尽才轮到外层。每层两个旋钮，语义统一：留空 = 用原本的默认次数与指数退避；填次数就用该次数；填间隔就把指数退避换成固定间隔；填 -1 = 关掉这层重试。前三层跟着端点走，可在每个模型配置里逐字段覆盖全局默认（只钉间隔的仍继承全局次数）；熔断与意图重跑是进程级语义，只有全局一份。保存后热生效，不需要重启。全部留空即当前行为，旧库升级后逐字节不变（新列默认 0、settings 键不存在即全默认）。连接测试刻意不带这些参数——它有 30s 硬超时，叠上用户配的重试只会把能用的端点测成超时失败。设计见 `docs/LLM重试设计.md`。
- 每个 LLM 配置支持自定义**会话头**（`session_header_key`）：非空时每次 LLM 请求都会带上该 HTTP 头，头值为当前运行的 session id（chat 会话为 `conv-<id>`、worker 为 `exp<x>-worker-i<intent>` 等），用于某些按 session-id 头做提示缓存 / 粘性路由的网关。实现上从请求 context 里读取 session id 注入，无需改 norma，同一共享 provider 也能按会话发出不同头值。旧库带迁移，前端 LLM 配置弹窗新增输入框。

#### 修复的问题

- 修复保存 LLM 配置时因会话头字段为空直接报 `23502` 的问题：该列是 `NOT NULL DEFAULT ''`，此前误套 `NULLIF($n,'')` 把未填写的会话头写成 NULL 触发非空约束，现按空串语义直接传参。

### Agent

#### 新增的功能

- 墙钟超时改为**就地收尾**：依赖 norma v0.3.6，`MaxDuration` 到点会打断正在跑的工具并在活 ctx 上按收尾轮数续跑（写回已识别内容 + 总结，终态为 timeout），不再依赖 worker/planner 各自的 `maxDur+90s` 外部硬 ctx 把卡住的 run 直接杀成 `aborted_tools`。chat 走同一 harness 自动获得同样行为，mainagent 无 `MaxDuration` 不受影响。
- 停摆兜底：planner 在心跳 / 无变动唤醒且全图已无任何 open 或 running 意图时，开场白改为停摆告警，明确告知无 worker 在跑、无排队方向，本轮必须产出一个或多个互不重复的新意图（不得产出 0 意图）。

#### 修改的功能

- worker 提示词重构：意图 / 启动指令 / 锚定资产原始 JSON 移入 system prompt，每轮重拼、绝不被 compaction 压掉，续跑也不依赖 transcript 首消息留存；启动 user 消息瘦身为仅全局态势 overview（可降级、容忍 stale）。代价是 system 混入 per-intent 数据、失去跨意图缓存复用，是「不丢意图」的刻意取舍。
- 精简 planner / worker 默认正文并修正若干实战问题：planner 对 `recent_done` 按状态区分（blocked/exhausted 先查 trace 再决定，不当死路也不无脑重跑）、否定结论改为「观察 / 存疑、非定论」且采信前看 evidence、目标未达成且无 open/running 意图必须产出（硬底线）、深度优先于覆盖度；worker 否定类结论只写「观察 + 试探性读法」、判决权归 planner，跨意图线索写进 fact 的 summary 交规划者、不自己追。reseed 会把新默认作为新版本追加并切过去，用户自定义 / 旧版本保留在历史可回滚。
- 收敛 work agent 默认工具集与资产写回提示：worker 只负责单条意图的执行与写回，读上下文 / 跨 work 复盘属规划职责，故从其默认工具移除 `list_facts` / `node_detail` / `list_companies` 及跨 work 检索（`search_all_worker_traces` / `list_worker_traces` / `get_worker_trace`），只留 `list_findings`（报漏洞前查重）+ `add_finding` / `record_fact` + `insert_assets` / `list_assets`；提示词删掉与 `insert_assets` schema 冲突的陈旧字段说明（`type=tech`/`on_url`/`props`）。旧库带一次性迁移剥离对应绑定，planner/main 的同名绑定不动。

### 探索图

#### 新增的功能

- **探索图冷节点压缩（cold-digest）**：把老且长期不活跃的意图 / 事实折叠成 digest 节点在 `graph_overview` 里展示，原始节点永久保留、按 id 可完整还原（存储无损、只压呈现、折叠可逆）。冷热判定按逆向可达 + 任一活分支即热，配 R=6 轮防抖与连通分量分组；后台压缩（minor 折未覆盖冷块、major 回源重压合并碎片）带活跃度复核与冷却互斥，绝不上热路径也绝不覆盖已复活节点。概览侧提供 `cold_digests` 与按资产索引的 `cold_index`，`expand_digest` / `expand_index` 负责还原。关联 / 继承任务的概览同样复用其自身折叠视图，`expand_digest` 支持跨任务只读还原。`expand_digest` / `expand_index` 只给 planner 与 main agent，不给 worker。均带旧库迁移。
- `graph_overview` 全量输出 `finding_list`：findings 是任务最高价值产物且单任务通常不多，改为在概览里全量带出（不像 facts 只给最近窗口），planner/worker 每轮即可一眼看全所有确认漏洞，无需再调 `list_findings`。每条精简为 `{id, summary, evidence?, from_intent?, assets?}`，其中受影响资产直接给可读内容（url / 域名 / ip:port）而非裸 id。

#### 修改的功能

- `graph_overview` 不再平铺 `hosts`：coverage 块移除 host 列表（大范围任务里每轮最多携带 500 个 host 字符串，对规划决策价值有限），只保留 `host_count`，具体主机按需 `list_assets` 查。新增顶层 `done_intents_total`（已结束意图总数），与被截断到 ≤15 的 `recent_done_intents` 平行，让 planner 去重时知道有无被截。

### 工具

#### 修改的功能

- `add_company_scope` 默认绑定由 worker 改为 planner：定义企业资产范围属规划 / 主控 / Auto 的职责，worker 只执行探索。新库 seed 默认绑定为 mainagent/planner/auto，老库带一次性迁移。
- planner 默认绑定 `list_assets`：现同时具备 `list_assets`（DSL 全库检索）与 `list_untested_assets`（范围内未测），老库一次性回填、不覆盖用户解绑。

### 任务

#### 新增的功能

- 任务列表新增「运行中 Worker」列：统计该任务下 `state='running'` 的意图节点数，口径与任务详情页概览的「运行中 Worker」完全一致，无运行中 Worker 时显示 0。

### 网络

#### 新增的功能

- 新增**全局出口代理**配置：所有目标流量可经统一的全局代理出网（http/https/socks5，支持 `user:pass`）。开启流量捕获时作为 MITM 记录代理的上游（流量照录再经代理出网，拦截与透传两条路径都走上游、不泄露源 IP）；关闭捕获时直接注入 agent 的 bash 环境与 WebFetch（`proxyEnv` 增加 `ALL_PROXY` 支持 socks5）。配置存于 settings KV 表（无需迁移），前端系统配置页新增「全局代理」卡片，与网络搜索代理、LLM 代理相互独立。

### UI

#### 修复的问题

- 修正意图状态标签的语义错误：`exhausted`「已穷尽」→「预算耗尽」（实为达步数 / 时间预算被中途掐断、只写回部分结果，并非该方向已探尽）、`blocked`「被拦截」→「执行出错」（实为模型 / API / 网络故障重试用尽、意图基本没真正探成，并非目标 / WAF 拦截），并补上此前缺失的 `stopped`「已停止」（用户手动停止的 work）。

### 依赖

#### 修改的功能

- 升级 norma 至 v0.3.4：MCP 工具输出增加截断与落盘（见 `651b961`），后续 v0.3.6 支撑墙钟就地收尾。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.7] - 2026-08-31

### LLM

#### 新增的功能

- 模型配置新增「输出上限」，并可选择上限用哪个请求字段名：上限限制单次回复最多生成多少 token，随每次请求发出，0（默认）= 不发送该字段、由服务端默认值决定；它与「上下文窗口」是两回事——后者是模型总容量，只在本地用来算压缩阈值，不出现在请求里。字段名开关仅对 `openai`（Chat Completions）格式有意义：空（默认）发 `max_tokens`，绝大多数兼容网关只认它；OpenAI 官方推理模型（o 系列 / GPT-5）反过来只认 `max_completion_tokens`，收到 `max_tokens` 会直接报 `unsupported_parameter`，这类端点需手动切到新字段。两种格式各自定死了字段名（Anthropic 为 `max_tokens`、Responses API 为 `max_output_tokens`），故非 openai 格式该开关置灰并在保存时清空。同时补上一条此前从未接通的链路：planner / worker / chat / 主 Agent / 目标拆解五处都没设过输出上限，openai 系压根不发、Anthropic 走 SDK 的 8192 兜底，光加配置项而不接这条线，填了数字也不会生效；现在取值与「流式输出」一样按配置每轮解析，故障转移切换后下一轮即生效。旧库升级后行为完全不变（新列默认 0 与空字段名）。
- 后台点「测试」时把每次 HTTP 尝试的状态码与网关原始响应体打进服务端日志（响应体裁到 4K），便于诊断 401、额度文案、空帧、返回 HTML 页面等情况，不再只能看到 UI 折叠后的 ok / err。该日志不依赖「LLM 记录」开关。

#### 修改的功能

- 任务 LLM 配置链改为任何状态都可修改，不再限制「运行中 / 暂停 / 配置链耗尽」：任务结束（done / failed / timeout）后主 Agent 对话仍走这条链，链上模型出问题时原先既不能改也就没法继续交互。后端 HTTP 与 DB 事务两处终态拦截一并去掉，前端弹窗对终态任务也开放编辑与保存。终态任务保存时不再重开额度阻塞意图（那些意图会被挪到 open，既没有 worker 执行、也不再满足「重跑意图」的条件），想继续跑仍走重跑意图 / 新增目标，由它们把任务重新拉回运行态。

### Agent

#### 修改的功能

- 「给运行中的 Worker 发消息调方向」改为复用已有的暂停 / 恢复 + transcript resume 机制，行为与主 Agent 对话一致：此前走的是一套自建的介入持久化协议，牵动调度屏障、恢复流程与十余处活动查询过滤。现在消息经下一轮输入注入，意图在专属 goroutine 里直接跑，不受 3 槽 worker 池限制、随发随跑；前端保留消息框并恢复「直接继续」按钮，发送改由 SSE 承载。无 DB schema 改动。取舍：消息仅存内存、不做崩溃恢复，且发消息时该任务可能瞬时超并发一个 worker（低频场景，可接受）。

### 任务

#### 修复的问题

- 修复归档大型任务时内存耗尽（OOM）崩溃的问题：归档改为流式写入快照，不再把整个任务一次性读进内存；同时补齐冷归档路径上的三处恢复缺口——现代安装的流量只存在 SQLite 里，此前在 PostgreSQL 提交与 SQLite 提交之间崩溃会让已归档任务的流量滞留在热存储且无从恢复，现在无论有无历史目录都会写暂存日志，缺失的 `journal.json` 也按可丢弃处理。
- 修复任务较多时系统卡顿的问题：加载对话与加载界面存在明显延迟。任务列表、任务上下文与探索记录的查询一并优化，前端的仪表盘、对话页与任务详情页同步减少了重复请求。

### 资产

#### 修改的功能

- 去掉企业资产范围「最多 256 条规则」的限制：逐个 IP / 域名录入范围的企业很容易撞上这个上限，撞上之后只能拆成多个企业，而范围本身并不因为条数多就更慢。前后端与 demo mock 三处上限一并移除，单条规则仍限 1024 字符，请求正文 2 MiB 的上限保留作兜底（约合四五万条规则）。

### 技能

#### 修复的问题

- 修复上传技能压缩包报「上传失败：zip: unsupported compression」的问题：Go 标准库只内置 Store / Deflate 两种解压器，压缩软件在非默认档位下写出的 bzip2、Zstandard 包一律解不开。现在补上这两种解压器（纯 Go 实现，不引新的外部依赖）；Deflate64 / LZMA / XZ / PPMd 等确实解不了的方式，以及加密压缩包，改为在解压前就报出中文提示，直接点名是哪个文件用了哪种压缩方式、该怎么重新打包，不再把底层英文错误甩给用户。
- 修复技能内文件名校验把中文文件名判为非法的问题：路径校验原先是 `[A-Za-z0-9-_./]` 的 ASCII 白名单，压缩包里只要有一个中文命名的文件（`参考/说明.md` 之类），整包上传就会以「压缩包含非法路径」失败。改为 Unicode 黑名单：允许各种语言的文件名与空格，仍然拒绝控制字符、非法 UTF-8、零宽与双向控制字符（RLO 文件名伪装）、`\ % # ? * : " < > |` 以及 `..` / 绝对路径 / 空路径段，防目录穿越的行为不变。技能名同样放开——ASCII 仍限小写字母、数字与连字符（agentskills.io 规范），中文等非 ASCII 字母可直接作技能名，但不接受空格、点和路径分隔符。
- 修复 Windows 压缩软件打出的中文包解压后文件名乱码或整包被拒的问题：这类 zip 不置 UTF-8 标志位、按 GBK 写文件名，现在按 GBK 兜底解码后再做路径校验。同时 `name: "中文技能"` 这种带引号的 frontmatter 也能正确取到技能名。

### UI

#### 新增的功能

- 发现页新增「全部发现」平铺视图并设为默认，与原「按任务分组」视图通过页头 Tab 切换：分组视图要逐个任务展开才看得到漏洞，只想跨任务扫一眼列表时反而绕路。平铺视图是一张跨任务大表（每页 10/20/50/100 条），行为与分组视图完全一致——勾选导出、行内展开看证据与详细报告、行内改名称/类别/严重度、改处置状态、深入、删除。两个视图共用统计卡片与筛选条，切换不丢筛选，当前视图与筛选项一并记在本地；轮询只打当前视图，行内改动会同步写两边缓存，切过去不会看到过期数据。
- 发现页新增「按资产」视图：左侧资产树（企业 → 根域名 / IP → 子域名 → 服务 → 接口，企业层只在资产确实有归属时才出现），右侧是选中节点整棵子树下的发现，与另外两个视图共用同一张表和同一批筛选条件。树只收有发现的资产，祖先链按需补齐（发现只挂在最深的接口上时，上面几层照样能拼出来），节点上的计数是子树聚合并按发现去重的；资产已删除或本就没关联资产的发现进「未关联资产」桶。与另外两个视图不同，资产视图不轮询——进入视图、改筛选、页内增删改发现、或点树上的刷新按钮时才查询，左树是导航结构，没必要每 5 秒重算。树上每层只显示相对上一层的增量（子域名去掉根域名后缀、服务显示 `https :443`、接口只显示路径），完整值在悬停提示与面包屑里；节点过多时整层丢弃接口/服务层级并给出提示，计数仍计入上层。

#### 修复的问题

- 修复手机端会话详情里会话记录被挤压看不全的问题：窄屏下折叠会话列表，把宽度让给记录本身。

### 依赖

#### 修改的功能

- 升级 norma v0.3.2 → v0.3.3：新增 `Config.MaxTokensField`，让 OpenAI Chat Completions 的输出上限可以改发 `max_completion_tokens`（推理模型只认这个键）。两个键互斥、只发其中一个，默认仍是 `max_tokens`。
- 升级 `golang.org/x/mod` v0.37.0 → v0.40.0，修复两处依赖安全告警。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)
- [@begininvoke](https://github.com/begininvoke)

## [0.3.6] - 2026-08-27

### LLM

#### 修复的问题

- 修复「非流式」开关保存后重新打开又变回「流式」的问题（#69）：配置列表接口的 DTO 漏了 `streaming` 字段，响应从不返回它，前端读到 `undefined` 后一律回落成默认流式；实际写入与 DB 存储本无问题，只是读不回来。DTO 补回该字段（不加 `omitempty`，`false` 也必须出现在响应里）。
- 测试连接改为校验模型确有回复、并按该配置真实的收发模式来测（#65）：此前只判 HTTP 是否成功，请求通但模型零回复（思考烧光预算 / 正文被安全策略吞掉 / 兼容层丢 `content`）也报「连接成功」，与会话里「不回话」的表现割裂；且测试恒走流式，非流式配置测的其实是另一条通道。现在空回复直接判失败、成功时在提示里展示模型回复，并把当前流式开关一并带入测试，让「测试通过」与「会话跑得通」保持一致。

### Agent

#### 修改的功能

- `list_facts` 改为分页 + 关键词过滤，避免事实多时单次调用撑爆上下文（#74）：默认返回最新 20 条，支持 `limit`（上限 100）/ `before` 游标 / `q` 摘要关键词，返回 `{facts, total, has_more, next_before}`；单条 summary 过长按字数截断（全文仍走 `node_detail`）。worker / planner 提示词同步为分页语义。旧库通过一次性迁移把新参数 schema 刷进工具目录表（`SeedTool` 首插入only，否则工具管理页显示「无参数」）。

### 工具

#### 新增的功能

- 「工具执行」页新增工具调用次数统计（#72）：工具栏「统计」按钮打开弹窗，按工具展示调用次数、占比与失败次数（次数降序）；沿用列表的任务 / 关键词筛选，统计整个结果集而非当前页，弹窗打开时才拉取。

### 依赖

#### 修改的功能

- 升级 norma v0.3.1 → v0.3.2：修复 OpenAI 系响应里被静默丢弃的 reasoning/refusal（Responses 补 `reasoning_text`）、reasoning 字段三名去重、空响应（零内容块）有界重试、压缩边界切断工具配对导致的网关 400（同时修复已烤进 transcript 的存量孤儿）。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.5] - 2026-08-25

### LLM

#### 新增的功能

- 每个 LLM 配置支持流式/非流式切换（默认流式）：开走流式 SSE；关走真·非流式（`stream:false`、一次性返回完整 JSON），可绕开部分网关糟糕的 SSE 实现（空帧、思考字段丢帧），代价是失去运行中的实时进度与实时 Token 计数。worker / planner / mainagent / chat / goals 均按当前激活配置动态取值；`llmpool` / `llmrec` / 任务运行时三层 Provider 包装均兼容非流式；`llm_profiles` 新增 `streaming` 列并 `ALTER` 补旧库（默认 `true`，旧配置无感）。
- 支持 OpenAI Responses API 格式的 LLM 配置：每个配置新增第三种格式 `openai-responses`（打 `POST /v1/responses`），与 Chat Completions / Anthropic 并列；`BaseURL` 归一化、默认模型 `gpt-5`；`llm_profiles` 的 `format` 约束加入 `openai-responses` 并幂等迁移补旧库；前端格式下拉新增「OpenAI (Responses API)」。依赖升级 norma v0.3.1（含 `reasoning_content` 回传修复）。
- 录制 LLM 请求/响应 HTTP 原文：在 HTTP transport 层捕获真实 wire body，保留归一化视图看不到的工具 schema、`tool_use` 块与原始 SSE 帧；norma 内部重试的多次尝试逐次保留；`llm_records` 新增 `raw_request` / `raw_response` 两列并 `ALTER` 补旧库；录制页详情面板增加「原文」视图切换与请求/响应复制按钮（兼容非安全上下文的 `execCommand` 回退）。

### 对话

#### 修改的功能

- 会话列表多选改为「多选」模式开关：默认列表不再常驻每行勾选框（观感更干净），表头改为「共 N 个 + 多选」按钮；点「多选」进入选择模式（勾选框、全选、批量删除），「完成」退出并清空选择，批量删除全部成功后自动退出（有失败则留在选择模式便于重试）；单条重命名 / 置顶 / 删除仍走每行 ⋯ 菜单。

### UI

#### 修改的功能

- 任务管理、会话操作与流量查看体验增强（#57）：任务列表列排序偏好可持久化记忆、行内重命名改用图标直接触发（不再经菜单）、抽屉（sheet）交互与流量查看细节优化。

#### 修复的问题

- Worker 资产标签只显示域名与 IP，并正确处理空标签的场景。

### Agent

#### 新增的功能

- planner 判目标时新增「量化验收核对」：目标含可量化验收条件（资产测试覆盖度达到 X%、拿到 N 个 flag、获得某权限）时，`prove_goal` 前必须核对 `graph_overview` 的实测值（`coverage.pct`、findings 计数等），实测未达标则禁止 `prove_goal`、改为派意图补足差距，不得以「主要部分已完成/大体达成」为由提前标 met。修复了目标要求覆盖度 100%、实测仅 40% 却被判完成的问题。

#### 修改的功能

- 重写 planner 提示词中「本轮 0 意图」的判定依据：原文将 0 意图描述为「最常见、最重要的原则」，会让规划者在目标未达成、范围内仍有未测面时过早收手。现改为只在两种具体情况下才应产出 0 意图——① 想到的方向都已被 open/running/recent_done 意图覆盖；② 下一步依赖当前正在运行的 work 的产出、而产出尚未出现（应等其跑完、图更新后的下一次唤醒再规划）。并补充反向约束：确有未被覆盖且不依赖在跑 work 的新方向、或目标未达成且仍有未测面时，不要因「0 意图常见」而收手。
- 强化 worker 提示词中「否定结论的证据门槛」：对「不可注入/端口关闭/无登录入口」等可能让规划者放弃一整条方向的否定结论，要求下结论前先穷尽该意图内的合理手段（换编码/参数/路径/方法）；手段未走完或证据偏弱一律标 `confidence=inferred`，避免用轻率的 `observed` 否定把整条路线焊死（任务早期的错误否定尤其会把方向带偏且难以自愈）。
- 上述 planner / worker 默认提示词变更通过一次性迁移（`reseedPlannerPrompt` / `reseedWorkerPrompt`，各带 settings flag 守卫）追加为新版本并切为当前版本；旧版本保留在版本历史中，自定义过提示词的用户可在版本记录里恢复。

### 运维

#### 新增的功能

- 新增 `reset-password.sh` 重置管理员（用户名固定 `EdgeRunner`）密码：支持 local / docker 两种部署，连接信息可显式指定或自动从 `--dsn`/`$ARTEX_PG_DSN`/`config.json` 读取；在库内用 `pgcrypto` 生成与后端登录兼容的 bcrypt 哈希并写回 `settings.auth.password_hash`，重置后无需重启服务。密码经环境变量传入、不进入进程 argv，并做转义防注入。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

## [0.3.4] - 2026-08-24

### UI

#### 新增的功能

- 任务列表勾选多个任务后可批量修改分类，目标分类支持「未分类」以将任务移出当前分类；整批写入在一个事务内完成，失败项只会是勾选后已被删除的任务。

#### 修改的功能

- 新建任务的「任务分类」由下拉选择改为可搜索输入框：输入即过滤已有分类，库里没有的名称回车（或点下拉里的「创建」）即时新建并选中，选中项以可移除的 tag 展示；仍限单个分类。

### 对话

#### 修复的问题

- 修复会话已选定 LLM 配置、但全局无激活配置时，发送消息被「LLM 未配置，无法对话」拦截的问题。发送前的检查原本只看全局激活配置，而实际执行会优先用会话所选配置，两处解析逻辑不一致；现统一为同一套（会话/Agent 绑定优先，全局兜底）。
- 无法对话时的提示按状态细分：完全没有配置提示「添加配置」，有配置但未激活提示「激活或为本会话指定一个配置」，不再一律显示「未配置」，便于定位。

### Agent

#### 新增的功能

- 目标已全部达成的任务，主 Agent 经 `add_intent` 下发的意图可被 Worker 直接领取执行、跑完即止：此时 Planner 不再运行（任务无 open 目标即不进规划），避免其重判目标达成而取消刚下发的意图；frontier 抽干后任务回到已完成。主 Agent 下发意图前会依据意图内容反问用户是否将其登记为正式目标，登记则任务恢复常规自主规划。

#### 修改的功能

- `get_worker_trace` / `get_task_worker_trace` 的 `step_ids` 超过一次上限（5 个）时不再直接报错，改为返回前 5 步的完整内容，并在结果中通过 `returned_step_ids` / `omitted_step_ids` / `notice` 告知本次取了哪些、还有哪些未取，并提示「若已足够则无需再取」。传入的重复与非法 id 会先去重、剔除后再计数。

#### 修复的问题

- 任务列表改为按任务 id 降序（最新创建在最前），替换原先的按创建时间排序。同一时刻创建的多个任务时间戳相同、排序不稳定，配合每 10 秒轮询和内存 map 的随机遍历，会导致它们在列表里频繁互换位置。

### 资产

#### 修复的问题

- 修复企业归属重算被单行脏数据打挂：`assets.ip` 存了主机名（Agent 或资产 API 写入）时，`a.ip::inet` 会抛 `22P02`，导致新增/修改企业资产范围和删除企业全部失败并回滚。改用安全转换 `try_inet()`，非法值跳过而不是中断整条语句。
- 无法解析的 `ip` 不再静默跳过：企业范围保存后会明确提示有多少条资产的 `ip` 不是合法 IP（含具体 id 和取值），提醒这些资产不会被 IP/CIDR 规则归属；同一信息也写入服务端日志，覆盖没有前端响应的路径（删除企业、scopesentry 同步、Agent 写入）。
- 任务测试范围的 IP/CIDR 匹配同步改用 `try_inet()`，替换原先只检查字符集的正则守卫（`abc.def` 这类全 hex 字母的主机名此前仍会漏过并触发同样的报错）。

#### 修改的功能

- `ip`、`service`、`endpoint` 资产的 `ip` 字段不再接受主机名：`insert_assets` 和资产 API 会逐条返回带 `index` 的错误，并直接给出改正方法（改用 `type=subdomain` 填 `domain`，或先解析 A/AAAA 记录），Agent 可据此自行修正后重插。同批次中的其他资产不受影响，照常入库。

### 贡献者

- [@neouks](https://github.com/neouks)

## [0.3.3] - 2026-08-23

### Worker

#### 新增的功能

- 运行中的 Worker 支持单项暂停、恢复和取消；暂停保留意图、事实与漏洞，取消会在执行退出后事务性清理当前意图及其直接产物。
- 增加 `paused` 意图状态、执行栅栏和具名终止原因，防止暂停、取消或任务删除后出现迟到黑板写入。
- 增加可选任务并发上限；新建、恢复、漏洞深入和队列补位统一通过持久化 FIFO 准入路径。

#### 修改的功能

- Worker 单次运行墙钟默认时长由 600 秒调整为 1200 秒；超时任务复活后在下一次真实执行时重新计时。
- Worker、Planner 和主 Agent 的真实执行状态统一驱动任务状态徽标，修复 Worker 运行时仍显示“空闲”的问题。
- Worker 会话保留单项控制和当前会话 Token 汇总，模型名称移动到当前会话标题右侧展示。

#### 删除的功能

- 删除 Worker 多选、全选及批量暂停/继续界面，同时移除 Worker 批量控制 API 和 Mock 契约。
- 删除 Worker 列表行中的 Token 徽标与 Tooltip，底层完整 Token 账本和任务聚合接口继续保留。

### LLM

#### 新增的功能

- 任务支持有序 LLM 配置链；明确识别供应商额度不足时自动切换下一配置，并持久化当前配置、耗尽状态和错误摘要。
- 运行中和暂停任务支持编辑完整配置链、调整顺序和手动切换当前配置，从下一次 LLM 调用生效。
- 自动切换、手动切换和全链耗尽写入结构化系统活动，并通过任务活动流弹出可去重提醒。
- 增加任务角色模型解析接口，统一解析 Main Agent、Planner 和 Worker 下一次调用使用的配置与模型。
- 增加可选的全局 LLM Pool，支持配置调用顺序、指定模型失败兜底、健康状态、冷却恢复和手动重置。
- 增加始终开启的 LLM 用量账本，按任务、会话、模型和配置聚合输入、输出及缓存 Token。

#### 修改的功能

- 目标拆解、Planner、Worker 和主 Agent 共享任务级 LLM runtime（解析优先级见下）。
- 故障转移只响应明确的额度、余额或账单错误；普通限流、鉴权、网络、服务端和上下文错误不会错误切换。
- LLM 配置页改为配置卡片列表和右侧抽屉编辑，并提供 Pool 轮询顺序、优先级、排除项、健康状态和恢复操作。
- 配置链耗尽信息支持窄屏换行；当前模型由会话列表图标改为当前会话标题旁的文字标签和完整 Tooltip。
- 任务内各角色解析 LLM 的顺序调整为「Agent 绑定 → 任务配置链 → 全局」：显式绑定模型的角色始终跑在该模型上，未绑定角色才落到任务链，任务链为空时再落到全局。
- 出站代理留空即直连，不再回退 `HTTP_PROXY`/`HTTPS_PROXY` 环境变量（显式 `ARTEX_LLM_PROXY` 不受影响）；代理输入支持带账号密码的 `socks5://user:pass@host:port`。

#### 修复的问题

- 提交前（尚未产出任何输出）的瞬时流式失败在同一 provider 上安全退避重试，显著减少「只跑了一两个工具就中断、无总结、终态 `model_error`」的情况；额度耗尽、上下文过长和 4xx 确定性错误不重试，仍分别交由故障转移与压缩恢复处理。

#### 删除的功能

- 删除会话列表中的 LLM 图标式标识，避免与 Worker 状态图标混淆。

### UI

#### 新增的功能

- 任务支持全局分类的创建、重命名、删除和筛选；新建任务可直接选择分类。
- 增加全局任务模板 CRUD 和右侧管理抽屉；新建任务可加载预设描述与目标，也可将当前内容另存为模板。
- 新建任务支持关联多个来源任务和多个企业资产范围；企业范围通过单个多行文本框自动识别域名、URL、IP、CIDR、ICP 和企业关键词。
- 任务测试资产支持实时新增和删除，记录人工、企业、继承或 Agent 发现等来源；Worker 会话标题旁显示当前测试资产及来源摘要。
- 发现页按任务分组并提供组内独立分页，支持为漏洞填写描述并创建高优先级深入意图。
- 对话支持重命名、置顶、取消置顶和删除；任务列表支持当前页批量暂停与继续。
- 流量详情和工具执行详情改为右侧抽屉；HTTP 报文补齐 `Host` 并高亮请求行、状态码、Header、JSON 和标记语言正文。
- 任务列表操作列新增「详情」与「暂停/继续」按钮；会话发送键位可在系统设置中配置（`Enter` / `Cmd+Enter` 等），Web 搜索区新增代理输入框。
- 会话标题右侧徽标改为显示 LLM 配置名称，模型 ID 移至 hover Tooltip；任务可设置可选名称，任务列表新增名称列与搜索（空则回退到描述）。
- 技能页增加使用次数、最近使用时间和缺失依赖统计，便于定位未生效或未安装的技能。

#### 修改的功能

- 任务标题改为可聚焦详情链接；任务资产、企业资产、发现任务组和组内漏洞使用服务端真实分页、稳定排序与精确总数。
- 新增企业改用右侧抽屉，范围录入统一为多行文本并提供实时识别、校验和类型预览。
- 主 Agent 输入框支持自动增长、`Enter` 发送、`Shift+Enter` 换行，并避免中文输入法组合态误发送。
- Agent 预览、任务报告和相关详情统一使用共享 Markdown 渲染；删除确认、长错误和移动端抽屉宽度统一修复。
- 任务模板选择框以模板名称显示和搜索、以模板 ID 提交；恢复系统原始字体尺寸，应用版本统一显示为 `0.3.3`。
- 任务总计和当前会话 Token 只高亮输入、缓存读取和输出数值；发送按钮使用更简洁的上箭头图标。
- 任务总览的测试范围显示企业名称而非 ID。

#### 修复的问题

- 含点号的普通文本不再被误判为 ICP 备案号。
- 修复变量目录中与全局运行时变量（如 `{{.Now}}`）撞名，导致 Agent 编辑器变量列表渲染出重复 key 的问题。

#### 删除的功能

- 删除任务卡片独立“进入”按钮，统一点击任务标题进入详情。
- 删除仪表盘“新建任务”按钮、新增企业的 Logo URL 输入项，以及发现页顶部和任务分组中的漏洞数量 Badge。
- 撤销全局字体增大 10% 的样式，并删除会话列表中的 Worker 选择框、模型图标和行级 Token 统计。

### Agent

#### 新增的功能

- 新任务可直接关联多个已有任务，实时只读继承直接来源任务的目标、事实、漏洞、已完成意图、资产范围和黑板上下文。
- 黑板读取工具支持按需查询来源任务节点、事实、漏洞和执行轨迹；继承节点带来源标记且所有写工具拒绝修改。
- 企业范围工具支持域名、URL、IP、CIDR、ICP 和企业关键词；关键词仅作为 Agent 范围提示，不参与资产自动归属。
- 漏洞深入操作会在原任务创建带资产锚点和 `derived_from` 边的高优先级人工 Worker 意图。
- 总览新增「目标管理」卡片，支持人工查看、新增、修改和删除目标；新增或修改会通知 Planner 并复活任务，删除硬删目标节点（级联删边与锚点）但不复活。
- 主 Agent 默认获得 `steer_work` 工具，可对运行中的 Worker 实时注入纠偏指令而不打断、不丢失进展（仍校验意图归属本任务）。

#### 修改的功能

- 来源任务意图不进入新任务 frontier，新任务继续使用独立 exploration、执行队列、工作目录和对话历史。
- 删除运行中的意图不再销毁数据：改为停到 `stopped`、要求填写删除原因、把原因作为事实挂到该意图并写入 payload，规划者按 `cancelled` 触发感知（保留意图内容与原因）。
- 主 Agent 对话改为服务端活动流驱动，发送失败可恢复输入；打开会话时自动贴底并在详情懒加载后保持最后回复可见。
- 任务暂停会终止当前 Main Agent、Planner 和 Worker 调用，但不阻止暂停期间用户主动发起新的主 Agent 编排会话。
- 取消、关闭和流式中断统一保留真实终止原因、已生成内容、运行轮数、耗时、Token 与未返回工具调用。

#### 删除的功能

- 删除主 Agent 客户端乐观消息回显，避免暂停、失败或并发活动下出现重复消息和跨会话串流。

### 约束

#### 新增的功能

- 目标拆解阶段先抽取操作约束（allow/deny）再拆目标，主 Agent 运行时可补充；约束按最高优先级注入 Planner 与 Worker 系统提示，去偏后多样性与拓面探索显式服从约束。
- 总览新增「约束管理」卡片与增删改接口；约束注入范围可按 Planner / Worker 分别开关（默认都开，每轮读取、即时生效）。新表 `task_constraints` 使用 `CREATE TABLE IF NOT EXISTS`，旧库自动补建。

### 拦截

#### 新增的功能

- 命令拦截在正则/字符串规则之外新增模型兜底审批：一条规则都未命中时由模型做 `ALLOW`/`ASK`/`DENY` 语义判定，失败回退动作与审批超时动作可配置；拦截页拆分「拦截规则 / 模型配置」两个 Tab，模型判定结果标注 `[模型]` 前缀与理由。

#### 修复的问题

- 加固裁判输出解析，避免正确的 `DENY` 判定被误当作放行。

### 流量

#### 修改的功能

- 流量录制改为整条 exchange 落 SQLite（大正文溢出到按 hash 去重的 blob 桶），文本正文建 trigram 全文索引，支持任意子串与中文搜索；删除退化为单条 SQL 事务，从数小时降到毫秒级且期间不再停摆录制。新增大 body 流式下载与 `traffic_search` 全文参数；旧文件树数据免迁移，仍可读、可搜、可删。

### 任务与资产

#### 新增的功能

- 创建任务新增「资产覆盖度功能」开关（默认开）：关闭后不计算与展示覆盖度、态势图只显示资产、不自动累积 `task_scope`，相关工具从 Planner / 主 Agent 剔除；企业关联不受此开关影响。
- `insert_assets` 每条资产新增 `related` 标记（默认 `true`）：仅在开启覆盖度时生效，`false` 只入共享资产库、不计入本任务覆盖度（如顺带发现的旁站或无关资产）。
- 企业范围和任务测试资产统一支持域名、URL、IP、CIDR、ICP 与关键词文本识别；域名/IP 可创建或复用全局资产，CIDR/ICP/关键词保留为任务范围上下文。

### 构建

- `build.sh --release` 支持一次构建 Linux amd64/arm64、macOS amd64/arm64 和 Windows amd64，并生成带 `skills/`、配置示例和 README 的 zip 发布包。
- 使用 Go linker 去除调试信息并生成 zip 发布包；UPX 改为显式可选，避免其自解压 ELF 在部分 Linux 环境启动时发生段错误。
- Release Workflow 对 Linux amd64 二进制执行启动冒烟测试，并随发布包提供 `SHA256SUMS`。

### 贡献者

- [@neouks](https://github.com/neouks)

## [0.3.2] - 2026-08-20

### Added

- 新建任务支持关联多个已有任务，实时、只读继承直接来源任务的事实、漏洞、已完成意图、资产范围和黑板上下文；新任务仍使用独立的执行队列、工作目录和会话历史。
- 任务支持有序 LLM 配置链。明确识别到供应商额度不足时自动切换到下一配置，并持久化当前配置、耗尽状态和结构化审计活动。
- 运行中和暂停任务支持编辑 LLM 配置链、调整顺序及手动切换当前配置；自动切换、手动切换和全链耗尽会在任务详情页提示。
- 运行中的 Worker 支持暂停、恢复和取消。暂停保留黑板数据，取消会在 Worker 停止写入后事务性清理该意图及其直接产出的事实、漏洞和执行记录。
- 删除任务可选择同时清理关联资产、流量、漏洞和任务落地文件，并增加删除屏障、并发保护和可审计的删除统计。
- 增加可选的任务并发上限；达到上限的新任务按 FIFO 排队，并在运行槽位释放后自动启动。
- 增加任务资产分页、公司资产分页、任务分类统计及分页意图 Mock 契约。
- 增加 `build.sh` 单二进制构建脚本，支持静态前端导出、资源嵌入、跨平台目标和构建版本注入。

### Changed

- 任务级显式 LLM 配置链与现有全局 LLM Pool 并存；显式链继续采用严格的额度故障转移语义，无显式链时沿用 Agent 绑定和全局配置规则。
- 主 Agent 输入框支持自动增长的多行输入，`Enter` 发送、`Shift+Enter` 换行，并避免中文输入法组合态误发送。
- Planner、Worker 和主 Agent 共享任务级 LLM runtime；任务链使用候选模型中最小上下文窗口作为安全压缩阈值。
- 任务详情页按真实 LLM 调用状态展示运行、空闲和暂停状态；来源任务的事实、漏洞、意图、资产引用和图谱节点统一标记来源并保持只读。
- Agent 预览、任务报告和相关详情视图统一使用共享 Markdown 渲染组件。
- LLM 模型配置采用卡片和抽屉交互，模型列表在抽屉内支持独立滚动。
- 任务暂停不再拦截主 Agent 对话：主 Agent 编排会话独立于任务暂停，暂停中仍可继续发送新消息（暂停只终止当前进行中的那一轮）。
- Worker 单次 run 的墙钟默认时长由 600 秒调整为 1200 秒。

### Fixed

- 移除主 Agent 控制台的乐观回显，改为纯服务端数据渲染，修复暂停或发送失败等场景下消息错乱、串入其他会话内容的问题。
- 打开主 Agent 会话默认滚动到底并完整显示最后一条回复：最后一条回复的完整内容懒加载展开后自动贴底，不再被顶出屏幕。
- 修复暂停任务后主 Agent 会话仍继续运行，以及编排 Agent 暂停任务时未同步停止主 Agent 的问题。
- 修复任务完成、Planner、Worker 或主 Agent 实际运行时，任务状态徽标与操作按钮状态不同步的问题。
- 修复 Worker 取消、任务删除和并发写入之间可能产生迟到黑板写入或残留文件的问题。
- 修复 Markdown 预览失效、删除确认长文本溢出、移动端宽度和部分任务详情按钮未对齐的问题。
- 为所有 Agent 取消路径增加具名终止原因，活动详情可显示取消方、终态、运行轮数、耗时、Token 使用量和未返回的工具调用。
- 修复后端关闭时父 context 可能抢先覆盖具名 `shutdown` 原因的竞态，以及中文活动摘要按字节截断导致乱码的问题。
- 修复带部分流式输出的取消事件丢失真实终止原因的问题，同时保留取消前已生成的内容。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

[Unreleased]: https://github.com/h1kibi/EdgeRunner/compare/v0.3.10...HEAD
[0.3.10]: https://github.com/h1kibi/EdgeRunner/compare/v0.3.9...v0.3.10
[0.3.9]: https://github.com/h1kibi/EdgeRunner/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/h1kibi/EdgeRunner/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/h1kibi/EdgeRunner/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/h1kibi/EdgeRunner/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/h1kibi/EdgeRunner/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/h1kibi/EdgeRunner/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/h1kibi/EdgeRunner/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/h1kibi/EdgeRunner/compare/v0.3.1...v0.3.2
