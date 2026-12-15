<div align="center">

# 边缘行者（EdgeRunner）

AI 自主渗透测试系统（Go 后端 + Next.js 前端）


🌐 **在线 Demo**： [https://artex-demo.vercel.app/](https://artex-demo.vercel.app/)

</div>

---

## 截图预览

> 完整交互见[在线 Demo](https://artex-demo.vercel.app/)。

| 仪表盘（总览 / Token 消耗 / 活动流） | 任务列表 |
| :---: | :---: |
| ![仪表盘](screenshots/dashboard.png) | ![任务](screenshots/tasks.png) |

| 任务 · 执行过程（会话 / 工具调用） | 探索链路 |
| :---: | :---: |
| ![执行过程](screenshots/sessions.png) | ![探索链路](screenshots/graph.png) |

| 发现 | 资产 |
| :---: | :---: |
| ![发现](screenshots/findings.png) | ![资产](screenshots/assets.png) |

| 资产覆盖图（力导向布局 · 已测高亮 · 节点折叠展开） |
| :---: |
| ![资产覆盖图](screenshots/assets_test.png) |

| 流量录制 | 人在环路对话 |
| :---: | :---: |
| ![流量](screenshots/traffic.png) | ![对话](screenshots/chat.png) |

| Agent 管理 | LLM 配置 |
| :---: | :---: |
| ![Agent](screenshots/agents.png) | ![LLM](screenshots/llm.png) |

| 拦截审批 | 后端日志 |
| :---: | :---: |
| ![拦截](screenshots/intercept.png) | ![日志](screenshots/logs.png) |


---

## 审批记录详情

全局「审批记录」、任务内「拦截审批」及对话中的审批卡片均支持展开查看详情。展示结构参考
[AegisHook 的审批详情组件](https://github.com/RuoJi6/AegisHook/blob/main/web/src/components/CallDetail.vue)，沿用边缘行者的组件和主题：


## 资产同步（ScopeSentry）

支持从 [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) 直接同步资产数据，免去重复收集：

- 在「**资产同步**」页填 ScopeSentry 的地址与 API Key，接入数据源；
- 按**项目**或**任务**维度选择要同步的目标与资产类型（域名 / 子域 / IP / 端口 / 站点 / 端点…）；
- 一键导入并按公司资产范围归并，直接进入边缘行者的资产图供 agent 探索使用。

---

## 安装

> 依赖数据库 **PostgreSQL 16+**（编译时启用 ICU，数据库编码 UTF8）；探索需配置 **LLM**（`ANTHROPIC_API_KEY` 或 `OPENAI_API_KEY`，也可在 UI 里配）。

### PostgreSQL 要求

边缘行者使用 PostgreSQL 作为唯一持久化存储，支持的运行环境为：

- **PostgreSQL 16 及以上**。CI 与 `docker-compose.yml` 使用 `postgres:16-alpine`；认证矩阵与迁移的定向测试同时在 PostgreSQL 16 与 18 上执行。
- **编译时启用 ICU**（`--with-icu`）。官方 `postgres:16-alpine` / `postgres:16` 镜像已包含。
- **数据库编码为 UTF8**。

认证身份预算由 `credential_cell_identity()` 使用 `und-x-icu` 根排序规则折叠大小写。缺少 ICU 时，程序在应用 schema 前失败并报告缺失的排序规则、当前 provider 与安装方向；不会回退到数据库默认排序规则或连接 locale，因为那会让同一登录身份按调用路径归入不同预算单元格。

自建 PostgreSQL 先检查：

```sql
SELECT collprovider FROM pg_collation WHERE oid = to_regcollation('und-x-icu'); -- 期望 i
SHOW server_encoding; -- 期望 UTF8
```

源码编译需配置 `--with-icu`，可用 `pg_config --configure` 确认；最小化发行包若不包含 ICU，需更换发行包或自行编译。数据库已存在但编码不是 UTF8 时，需用 UTF8 重建后再启动。

### 方式一：一键安装脚本（推荐）

```bash
git clone https://github.com/h1kibi/EdgeRunner.git
cd EdgeRunner
./install.sh
```

脚本会：检测 / 自动安装 Docker → 让你选 **① 全部 Docker** 或 **② 本地编译运行**：

- **① 全部 Docker**：填一个 Postgres 密码（可回车随机）→ 自动写 `.env` → `docker compose up -d`。
- **② 本地运行**：选数据库（连已有 / 用 Docker 起一个）→ 生成 `config.json` → `go` 编译内嵌单二进制 → 启动。

装好后打开 **http://localhost:8787**（首次进入 `/setup` 设置管理员密码）。

### 方式二：Docker Compose（手动）

```bash
git clone https://github.com/h1kibi/EdgeRunner.git
cd EdgeRunner
cp .env.example .env          # 填 POSTGRES_PASSWORD、可选 ANTHROPIC_API_KEY
docker compose up -d          # 拉取 h1kibi/edgerunner 镜像 + postgres
# → http://localhost:8787
```

镜像已含常用工具（ripgrep/curl/vim/npm/nmap…）；`./skills` 与 `./data` 以绑定挂载持久化。

远程 MCP 可在系统设置中选择 `http`（Streamable HTTP）或 `sse`（旧版 SSE）。
旧版 SSE 服务通常使用 `GET /sse` 建立事件流，再通过服务返回的
`/message?sessionId=...` 接收 JSON-RPC 请求；配置时将 URL 填为 `/sse`，请求头按
`Authorization=Bearer <token>` 填写。

### 方式三：下载预编译二进制（Releases）

到 [Releases](https://github.com/h1kibi/EdgeRunner/releases) 下载对应平台的 zip，解压后得到 `edgerunner`（Windows 为 `edgerunner.exe`）+ `start.sh`（Windows 为 `start.bat`）+ `skills/` + `config.example.json`：

```bash
cp config.example.json config.json   # 填好 database 连接
./start.sh                           # → http://localhost:8787
```

> 请用 `start.sh` / `start.bat` 启动，而不是直接跑 `./edgerunner`。它是个守护脚本：程序退出后按退出码决定是否重新拉起，**页面上的[一键更新](#方式一页面一键更新推荐)靠它完成换装**。直接运行 `./edgerunner` 时更新完就不会被拉起了。
> 后台常驻：`nohup ./start.sh >edgerunner.log 2>&1 &`。

### 方式四：从源码编译单二进制

```bash
# 1) 前端静态导出
cd web && npm ci && npm run build:static && cd ..
# 2) 拷进内嵌目录
cp -r web/out server/webui/dist
# 3) 编译（-tags embedui 才内嵌前端）
CGO_ENABLED=0 go build -tags embedui -o edgerunner ./cmd/edgerunner
./start.sh
```

### 方式五：构建跨平台 Release 压缩包

`build.sh` 会先构建并嵌入前端，再使用 Go linker 去除调试信息，并将发布文件压缩为 zip。Release 模式默认生成 Linux amd64/arm64、macOS amd64/arm64 和 Windows amd64 的 zip 包：

```bash
./build.sh --release
# 产物：dist/edgerunner-0.3.3-*.zip
```

UPX 自解压二进制可能与部分 Linux 内核、虚拟化环境或安全策略不兼容，因此默认不启用。可用 `ARTEX_TARGETS` 自定义目标；确认目标运行环境兼容时，可显式传入 `--upx` 进一步缩小二进制：

```bash
ARTEX_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

---

## 更新升级

> 升级只换程序、不动数据：Postgres 数据卷 `pgdata`、`./data`（jwt.key / SQLite 等）、`./skills` 都会保留。**数据库迁移无需手动执行**——`edgerunner` 每次启动会幂等重跑 `schema.sql`（含 `ADD COLUMN` / `CREATE INDEX IF NOT EXISTS`），即“重启即迁移”。升级前仍建议先备份 `./data` 与数据库。

### 本仓库的私有 Release 更新源

页面一键更新固定从 [h1kibi/EdgeRunner Releases](https://github.com/h1kibi/EdgeRunner/releases) 检查和下载版本。克隆或通过 Git 更新源码也使用 `h1kibi/EdgeRunner`；原项目的 Go module 路径保持不变。

这是私有仓库。请为运行边缘行者的后端进程设置 `ARTEX_UPDATE_GITHUB_TOKEN`，令牌只需本仓库的 **Contents: read** 权限。令牌由后端用于查询 Release 和下载附件，不发送给浏览器，也不要提交到 Git。

```bash
# 先在当前 shell 或服务环境中安全设置 ARTEX_UPDATE_GITHUB_TOKEN
./start.sh
```

本地直接启动时，`start.sh` 不会自动读取 `.env`；必须将变量导出到进程环境。Docker Compose 部署则可在未纳入 Git 的 `.env` 中填写该变量，并重建 edgerunner 容器；镜像需要包含本分支的更新代码，旧版镜像不会因此切换升级源。

需要先在本仓库发布非 draft、非 prerelease 的正式 Release，并附上 `edgerunner-<版本>-<os>-<arch>.zip` 和 `SHA256SUMS`，页面才能提供可安装更新。仓库里只有源码时还不能在线升级。现有 Release 工作流会在推送 `v*` tag 时为当前仓库生成这些附件。

### 方式一：页面一键更新（推荐）

在 **系统配置** 页（侧边栏「系统配置」→ `/system/settings`）的**版本与更新**卡片里，可以直接检查并安装新版本，无需登录服务器。

点「更新」后：下载当前平台的发布包 → 比对 Release 的 `SHA256SUMS` → 用 `-h` 冒烟测试新二进制 → 暂存为 `edgerunner.new` → 程序退出，由 `start.sh` / `start.bat` 重新拉起并完成换装。页面会自动等到新版本上线后刷新。

- **失败不会留下坏程序**：校验或冒烟不通过就丢弃暂存件、继续跑当前版本；换装后的新版若连续 3 次启动失败，会自动回滚到 `edgerunner.old`（失败的那个留作 `edgerunner.failed` 供排查）。
- **随时可回退**：上一版本保留为 `edgerunner.old`，卡片上有「回滚到上一版本」。注意数据库结构不会回退。
- **更新会中断正在运行的任务**——更新即重启，请在空闲时进行。
- **开发构建不给更新**：版本号是 `dev` 或 `git describe` 带后缀时禁用，避免正式版覆盖掉本地调试的二进制。
- **Docker 下只换程序、不换镜像**：镜像里的 playwright / nmap 等工具链不会跟着升级，且 `docker compose up -d` 重建容器后会退回镜像自带的版本。要连镜像一起升级仍请用 `docker compose pull edgerunner && docker compose up -d edgerunner`。
- 访问 GitHub 需要代理时，在同一页面配置**全局代理**即可，更新链路会走它。更新只从 GitHub 域名下载并强制 HTTPS。

### 方式二：一键更新脚本

```bash
cd EdgeRunner
./update.sh
```

脚本先可选 `git pull` 拉取最新代码，再让你选 **① Docker 更新** 或 **② 本地编译更新**（与 `install.sh` 对应）：

- **① Docker**：可指定目标镜像 tag（回车沿用 `.env` 的 `ARTEX_TAG`，缺省 `latest`）→ `docker compose pull` → `docker compose up -d`（换新镜像重启即自动迁移）。
- **② 本地**：重建前端静态产物 → 重新编译 `./edgerunner`（完成后重启进程生效）。

### 方式三：Docker Compose（手动）

```bash
cd EdgeRunner
git pull                       # 更新 compose / 脚本（可选）
# 指定版本：在 .env 设 ARTEX_TAG=v0.2.0；不设则用 latest
docker compose pull edgerunner
docker compose up -d edgerunner     # 换新镜像重启 → 自动迁移 schema
docker image prune -f          # 清理旧镜像（可选）
```

### 方式四：预编译二进制（Releases）

到 [Releases](https://github.com/h1kibi/EdgeRunner/releases) 下载新版本 zip，停掉旧进程后覆盖 `edgerunner` 与 `skills/`（保留你的 `config.json` 与 `data/`），重启即可：

```bash
cp -r <解压目录>/skills ./ && cp <解压目录>/edgerunner ./
./start.sh
```

### 方式五：从源码编译

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o edgerunner ./cmd/edgerunner
# 重启 ./start.sh
```

---

## 配置

**数据库**（`config.json`，或用环境变量 `ARTEX_PG_DSN` 覆盖）：

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM**：`export ANTHROPIC_API_KEY=sk-...`（或 `OPENAI_API_KEY`），也可在 UI 的「LLM 配置」页填写。
可选：`ARTEX_LLM_PROVIDER` / `ARTEX_LLM_MODEL` / `ARTEX_LLM_BASE_URL` / `ARTEX_LLM_PROXY`。

**并发**：每个任务的 work agent 数在「系统设置」里配置（默认 3）。

**常用参数**：`./start.sh -addr :8787 -proxy :8788`（`-addr` 前端+API，`-proxy` 流量录制代理）。启动脚本会把参数原样透传给 `edgerunner`。

**执行环境（Windows）**：未显式配置 `wsl_distro` 或 `ARTEX_WSL_DISTRO` 时默认使用本机 PowerShell（优先 `pwsh.exe`），统一配置无 BOM UTF-8 编码、静默进度条、去 `curl`/`wget` 别名与进程树超时清理；需要 Linux 工具链时可通过 `config.json` 的 `"wsl_distro"` 或 `ARTEX_WSL_DISTRO=<distro>` 显式指定发行版（支持按需 `wsl -d <distro>` 调用）。

**内置 OAST**：服务开机自动启动 HTTP 与 DNS 带外回调监听（`oast_generate` / `oast_poll`），或通过 `config.json` 的 `oast` 字段指向外部 `interactsh` 服务。

**跳板与认证矩阵**：`pivot.idle_timeout_seconds` 控制无活动连接跳板的回收时间（默认 1800 秒）；`credentials.lockout_threshold`、`credentials.cooldown_seconds`、`credentials.max_attempts_per_target` 控制凭据熔断阈值、冷却时长与单凭据×单目标尝试上限（默认 2 次 / 1800 秒 / 5 次）。

**空间测绘（CyberMap）**：网络空间测绘由外部 CyberMap 服务提供。可在「边缘行者」中的 CyberMap Agent 配置页填写服务地址与 Token 并保存（立即生效，无需重启），也可在 `config.json` 配置 `cybermap.base_url`、`cybermap.token`、`cybermap.timeout_seconds`（默认 20），或设置环境变量 `CYBERMAP_BASE_URL`、`CYBERMAP_SERVICE_TOKEN`、`CYBERMAP_TIMEOUT_SECONDS`。FOFA、Shodan、Hunter、DayDayMap、Censys 的供应商密钥只保存在 CyberMap 服务侧；未配置时不发起查询。左侧栏「空间测绘」提供独立的 CyberMap 对话测绘页面，支持被动资产发现、主机画像、统计与导出，「导出记录」可查看、刷新和下载导出文件；Agent 配置页可查看和调整 CyberMap 服务配置。任务中的空间测绘通过 CyberMap 检索并只生成候选，保留范围判定与人工批准/拒绝，批准不创建资产、意图或漏洞；查询审计与候选会保存 CyberMap 返回的 provider job 标识和关联查询记录编号，Planner 与 MainAgent 默认可用原生薄工具 `cybermap_search` 发起被动查询，结果只进入候选列表，不自动加入任务范围或授权，也不创建资产、意图或漏洞。

**代理池与外部工具**：系统设置页支持多条上游代理、健康探测、按失败或定时轮换及任务暂停/恢复；存在激活条目时优先于全局代理，代理凭据加密保存并在 API 中掩码返回。任务内同一主机写操作使用修改租约，默认 TTL 900 秒，可由 `ARTEX_STATEFUL_LEASE_TTL_S` 调整。系统工具页的「外部工具体检」只读检查基础环境、网络/Web、内网/AD/隧道、白盒与辅助 CLI 是否可用，不安装或修改 PATH；规划者 `graph_overview` 以 60 秒缓存的 `host_tools` 精简摘要展示缺失与可用计数，仅作态势提示。

### 反向代理部署（HTTPS / 只开放 443）

前端和 API/SSE 都由同一个后端端口（默认 `:8787`）提供，实时活动流默认走**同源**地址，因此**无需配置 `NEXT_PUBLIC_SSE_BASE`**，公网只开放 443、把 8787 留在内网即可。

SSE 是长连接 + 持续推送，反代**必须关闭缓冲**，否则浏览器能连上却收不到事件（表现为活动流一直转圈）。Nginx 示例：

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        # SSE 关键项：关缓冲、长超时、HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

> 仅当 SSE 需要走与页面不同的来源（如独立子域）时，才在**构建期**设置 `NEXT_PUBLIC_SSE_BASE`（该变量在 `next build` 时固化进静态包，容器运行时再设无效）。

---



## 开发

### 手动漏洞复测

任务详情的「复测」页签可分页选择本任务的漏洞、查看历次结论和证据，并手动发起复测。启动后保留当前页签，显示转圈图标和「复测中」；确认修复后同步更新漏洞状态。

在漏洞列表每行操作区点击「复测」，或在漏洞详情的「漏洞复测」区域点击「发起复测」，填写可选的修复版本、测试条件或限制，系统会创建独立的复测 Agent 会话，启动后保留当前页面。列表的平铺、按任务分组和资产视图均支持该入口；复测运行时显示转圈图标和「复测中」，需要查看时点击进入对应会话，结束后恢复「复测」。复测无需重新启动原扫描任务，结论分为「仍可复现」「已修复」「无法确认」，每次的结论、证据和会话链接保存在漏洞详情中。

新版后端首次启动会预置可编辑的「漏洞复测」（`retester`）Agent，可在 Agent 管理中配置提示词、LLM、运行预算和工具。默认使用其绑定的 LLM，未绑定则使用全局激活配置。复测会话成功完成且结论为「已修复」时，系统自动将漏洞处置状态改为「已修复」；执行中、失败、停止或其他结论保留原状态。原始证据和报告始终保留。也可在状态下拉菜单中手动选择「已修复」。同一漏洞正在复测时复用已有会话，停止、失败或服务重启后可重新发起。

本版历史记录通过漏洞详情和会话查看，暂未纳入漏洞报告导出或任务归档包，也未自动关联流量包。演示模式只生成明确标注的模拟记录，不请求真实目标。

### 本地运行与测试

```bash
./dev.sh    # 后端(:8787) + 流量代理(:8788) + 前端 next dev(:5173) → http://localhost:5173
```

- 后端：`go run ./cmd/edgerunner`（不带 `-tags embedui` 则不内嵌前端）
- 前端：`cd web && npm run dev`（`/api` 反代到后端，带热更新）
- 测试：`go test ./...`
- Mock 预览（无后端）：`cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## 系统技术架构

边缘行者是一套 **LLM 多 agent 驱动的自主渗透系统**：Go 单体后端（内嵌 Next.js 前端）+ PostgreSQL，agent 能力由 [`norma`](https://github.com/Autumn-27/norma) SDK 提供（`agentcore` / `tool` / `permission` / `harness` / `memory` / `transcript`）。

系统底层以**共享资产图 + 任务独立探索图 + 证据存储**为基础模型，并在其上构建 **Route Graph / Information Graph / Evidence Layer** 三个正交视图；围绕图模型提供**按角色投影裁剪**、**`effort` 分档与路线双层止损**、**进程内 `http_request` + 本机/WSL 自适应执行**、**非 HTTP 工具输出自动核验**、**worker 间过程级信息交换**与 **planner 多轮共享 todolist 稳定攻击链路**。

### 总体分层

```mermaid
flowchart TB
  subgraph FE["前端 Next.js（go:embed 内嵌单二进制）"]
    UI["仪表盘 · 任务 · 发现 · 复测 · 资产 · 覆盖图 · 情报三图 · 流量 · 工作空间 · 系统配置"]
  end
  subgraph SRV["server（Go net/http）"]
    API["REST /api/*　JWT 鉴权　SSE"]
    ENG["engine 调度循环"]
    MGR["Manager　任务/引擎/store 生命周期"]
  end
  subgraph AG["agent（norma SDK）"]
    GO["goals　目标分解 + 提取约束/范围"]
    PL["planner　规划者（12KB 战略索引视图）"]
    WK["worker ×N（4KB 战术切片 + http_request / Bash）"]
    MA["mainagent　人在环路"]
    RT["retester / reporter　复测与报告"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["资产图　assets / companies / task_scope"]
    EGRAPH["探索图　exploration_nodes / edges / anchors / activity"]
  end
  subgraph SUB["支撑子系统"]
    PROXY["流量记录代理　MITM + CA + 标签染色"]
    OAST["内置 OAST　HTTP / DNS 带外回调"]
    GUARD["guard / intercept　工具审批与拦截门"]
    TRIAGE["Auto-Triager　流量 / OAST / 工具输出核验"]
    ENR["enrich / skills / MCP / Watchdog"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  WK -->|"Bash / http_request"| PROXY
  WK --> OAST
  WK --> GUARD
  WK --> TRIAGE
  WK --> ENR
  ENG --> ENR
  PL -.-> ENR
```

| 层 | 职责 |
| --- | --- |
| **前端** | Next.js 静态导出，`go:embed` 内嵌进单二进制；可视化任务/资产/探索链路/覆盖图/Route-Information-Evidence 三图、漏洞复测与人在环路对话 |
| **server** | `net/http` 路由 + JWT 鉴权 + SSE；`Manager` 托管任务、引擎、OAST、流量与 DB store 的生命周期 |
| **engine** | 每任务一个 `plannerLoop` + N 个 worker goroutine；意图领取、`effort` 轮数与周期映射、超时/暂停/Settlement 收尾 |
| **agent** | goals / planner / worker / mainagent / retester / reporter，`ToolSet` 暴露图工具与进程内 `http_request` |
| **db** | 资产图与探索图的 Postgres 存储实现（pgx 原生类型绑定）；`RouteHealth` 聚合、冷节点摘要与启动幂等迁移 |
| **支撑** | `:8788` 记录型 MITM 代理（`(task_id, intent_id)` 染色）、内置 HTTP/DNS OAST、审批拦截门、三通道漏洞自动核验、异步资产补全、Watchdog 看护 |

### 双图内核与三图正交视图

系统底层保持两张物理关联图，并在其上暴露三个正交只读逻辑视图：

- **资产图（Asset Graph，全局共享）**：跨任务同一份的资产真值库。节点为 `root_domain / subdomain / ip / service / app / endpoint`，归属公司；父子关系与去重键由程序计算，支持 `ScopeSentry` 同步、`task_scope` 范围锚定与 `untested_targets_sample` 未测缺口统计。
- **探索图（Exploration Graph，每任务独立）**：记录一次任务的推理与执行轨迹。节点为 `goal / intent / fact / finding / hint / digest`，通过 `spawns / derived_from / yields / proves` 形成有向血缘链，`exploration_anchors(node_id, asset_id)` 将节点与资产绑定。

```mermaid
flowchart LR
  subgraph EG["探索图（每任务独立 · 推进链）"]
    direction TB
    G["goal 目标"]
    I1["intent 意图 A"]
    F1["fact 事实 / checkpoint"]
    I2["intent 意图 B"]
    FD["finding 漏洞"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["资产图（全局共享 · 真值库）"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

围绕模型写入与引擎消费的边界，三图视图按「模型极简写入、引擎深度消费」组织：

1. **Route Graph（投入与止损账本）**：
   - 新意图的 `route_id` 等于自身 ID，`continuation_of`（支持整数或 `"#id"` 字符串写法，并自动过滤误传的 `checkpoint` 父节点）继承同一路线与最新 `checkpoint`；`checkpoint` 原子记录已确认结论、未决假设、已尝试动作 `attempted_actions`、建议动作 `next_actions` 与累计消耗。
   - **运行档位 `effort` 取代模型数字预算**：`add_intent` 暴露 `probe`（35 轮 / 0 个 Watchdog 自主周期）、`standard`（80 轮 / 1 周期，默认）与 `deep`（130 轮 / 2 周期），由引擎与 Watchdog 确定性换算单棒轮数与放行周期，不再依赖模型手算 Token。
   - **路线双层止损与重激活**：`db.RouteHealth` 单次 SQL 聚合 `total_runs`、`consecutive_dry_runs`、`runs_since_finding`、`worker_seconds` 与 `autonomy_status`（`active` / `suspended_dry` / `parked_stagnant`）。纯自治路线在接续同一路线时依次接受两道门禁：**两振无高价值产出挂起**（`suspended_dry`）与 **4 棒无新漏洞（或 2 棒满 40 分钟）且任务仍有未测目标时冷却让位**（`parked_stagnant`）；解锁仅接受跨路线凭据/提权事实或共享目标资产的新外部证据，人工参与路线无条件豁免。
2. **Information Graph（认知结论与极简写回）**：
   - `fact_type` 支持 `observation` / `claim` / `hypothesis` / `finding_candidate`（历史节点保留 `decision` 与 `legacy_unknown` 读取兼容），通过 `sensitivity` 与 `inheritance_policy` 控制跨任务继承隔离。
   - `record_fact` 仅 `summary` 必填，省略 `fact_type` 默认写入 `observation`，附属字段缺省时自动补齐或平滑降级；省略 `intent_id` 依次回退至批量默认值、`ownerNode` 与 `RunInfo.IntentID`，`100%` 自动建立 `intent --yields--> fact` 边与最近 `tool_result` 来源关联。
   - 入口统一工具（`agent/input_norm.go`）在边界一次完成字符串化 JSON 数组解包、`#id` / `node:id` 宽松编号解析与 `artifact:` 工作目录相对路径归一化。
3. **Evidence Layer 与三通道自动核验**：
   - 原始证据由 `:8788` 录制流量（`traffic:<id>`）、内置 OAST 带外回调（`oast:<id>`）、任务目录文件（`artifact:<path>`）与 PostgreSQL `activity` 执行台账（`activity:<id>`）保存。
   - **Auto-Triager 确定性门禁**：写入时拒绝纯版本号、登录页 200 与无证据推测；后台核验钩子按「绑定流量快照（`golang.org/x/net/html` 识别并排除纯登录表单）→ 内置 `oast:` 回调 → 真实 `activity` `tool_result` 与任务产物原文子串匹配」三条路径晋升 `confirmed`，仅文字编造的漏洞维持 `verifying` 且不得用于 `prove_goal`。

任务详情的「情报」页统一展示路线列表（含 `routeAutonomy` 状态徽章、工时与距上次漏洞棒数）、信息节点与证据可用性；`GET /api/tasks/{id}/routes`、`/information`、`/evidence` 返回对应投影。

### 按角色差异化视图投影与执行底座

- **Planner 宏观战略索引（硬上限 `12 KB`）**：`Planner.Plan` 与 `graph_overview` 共用 `plannerOverviewData()`（`agent/tools_overview.go`），保留全部 `goals`、人工 `hints`、`open/running` 前沿队列与 `finding_list`，同时将 `routes` 压缩为单行账本并附带 `untested_targets_sample`（未测资产样本）、`reusable_credentials`（可复用凭据）与 `variant_targets`（同指纹兄弟资产），超过 `12,288` 字节时按预设优先级确定性裁剪。
- **Worker 单点战术切片（上限 `4 KB`）**：`Worker` 启动时仅注入前序 `checkpoint` 交接摘要、`renderWorkerTacticalContext` 构造的目标/提示/锚定资产局部事实/可复用凭据切片，与全量无关路线隔离；有效压缩窗钳制在 `96,000` Token（单步工具内联上限 `12,000` 字符）。
- **原生执行与进程内 `http_request`**：
  - Windows 默认运行于宿主本机 PowerShell（优先 `pwsh.exe`），初始化无 BOM UTF-8 与移除 `curl`/`wget` 别名；前台命令超时直接清理整棵子进程树而不遗留后台进程；需要 Linux 环境时支持 `config.json` 显式配置 WSL 发行版并按需映射路径。
  - 新增进程内 `http_request` 工具（`agent/http_tool.go`），按 TLS 校验策略与 CA 修改时间池化复用标准 `http.Transport`（Keep-Alive 连接池），请求 context 携带 `(task_id, intent_id)` 染色代理地址，Cookie 通过任务级 Netscape `cookies.txt` 与 `curl -b/-c` 互通，超长响应写入任务产物目录并回传 `artifact_path`，全链路受 `Guard` 拦截规则与范围门禁管控。

### 引擎与意图生命周期（一次探索的闭环）

引擎是**事件驱动**的闭环：图一变就唤醒 planner，planner 派意图，worker 领意图执行并写回，写回又触发下一轮——直到目标被证明（`prove_goal`）。

```mermaid
sequenceDiagram
  autonumber
  participant EV as 图变更 debounce
  participant P as planner
  participant FR as frontier 意图队列
  participant W as worker
  participant PX as 记录代理 / OAST
  participant DB as 双图 + activity

  EV-->>P: 唤醒
  P->>DB: 读取 12KB 战略索引(routes / 未测样本 / 凭据 / 变体)
  P->>FR: 派 0..N 个意图(effort + asset_ids + 接续止损门禁)
  Note over P,FR: 无新方向或满载时产 0 个意图
  W->>FR: claimNext 领一条意图
  W->>DB: 获取 4KB 战术切片 + 路线 checkpoint + 目标资产
  W->>PX: http_request / Bash(本机或WSL) / shell_open / OAST
  PX-->>W: 响应(代理染色留痕 + Cookie 持久化 + CA 验证)
  W->>DB: record_fact(自动血缘) / insert_assets / report_finding(后台核验)
  DB-->>EV: 图变更
  EV-->>P: 再次唤醒(闭环)
```
### 运行看护（Watchdog）

Watchdog 是独立于 planner/worker 的**运行看护层**：它不决定攻击方向，也不替代 Engine 的生命周期，只回答一个问题——**这个正在运行的 intent 是否还在有效推进？**

它分成三层：

| 层 | 作用 | 是否调用模型 |
| --- | --- | --- |
| **RunMonitor** | 记录每个 run 的阶段、心跳、最后一次有效写入、周期和计数 | 否 |
| **Fast Path** | 每 5 秒执行固定规则：压力提示、Slow Path 入队、周期边界处理 | 否 |
| **Slow Path** | 读取只读证据，输出 `continue / terminate / ask_user / provider_error` | 是，只读 Agent |

三个控制面表各自独立：

- `worker_runs`：运行中的实时阶段、心跳、周期和租约；
- `watchdog_jobs`：Slow Path 判断队列，按 run + 周期唯一；
- `watchdog_requests`：用户判断卡和 Watchdog 不可用卡。

#### 有效推进与周期重置

`record_fact`、`insert_assets`、`report_finding` 成功，或最终结果成功，都会被视为有效写入，并重置当前周期。这样持续产出事实、资产、漏洞的 Worker 不会被累计运行时间误杀。

Fast Path 默认节奏：

| 时间 | 动作 |
| --- | --- |
| 8 分钟 | 向 Worker 注入一次压力提示，只在下一次工具调用前生效 |
| 10 分钟 | 组装最近执行证据，入队 Slow Path |
| Worker 周期长度（默认 20 分钟，取 Worker Agent 的 `run_seconds`） | 进入周期状态机；必要时创建用户判断卡或终止 Worker |

#### 周期状态机

`watchdog_max_auto_cycles`（系统默认兜底 `2`，范围 0–4）与意图 `effort` 共同决定一个 run 内 Watchdog 可以**自主放行**的绿灯周期总数 `N`（`probe` 为 `0`，`standard` 为 `1`，`deep` 为 `2`）。有效写入会把当前计时周期重置为 C0，但不会恢复已消耗的自主预算；人工批准也不消耗该预算：

| 当前 run 已自主推进次数 | 绿灯 | 用户同意 | 用户拒绝 | 用户静默 |
| --- | --- | --- | --- | --- |
| `< N` | 进入下一周期并消耗一次预算 | 进入下一周期 | `stopped` | C0 的请求默认进入下一周期，其余 `exhausted` |
| `>= N` | 生成下一周期请求 | 进入下一周期 | `stopped` | `exhausted` |

周期号仍用于审计和用户默认规则；有效写入、恢复、审批退出只重置当前周期状态，不重置 run 总预算。一个 run 的一个周期最多一张开放决策卡；人工批准次数不设上限。

#### 用户判断卡与不可用卡

- 用户判断卡显示当前周期、目标周期 `C{n+1}`、默认规则、倒计时和运行现场；
- 用户明确拒绝记为 `stopped`，静默默认终止记为 `exhausted`；
- 卡片开放期间不再注入新的压力提示，也不创建新的 Slow Path；
- 迟到的 Slow Path 结果只记为历史，不会作用到新周期；
- Watchdog Agent 不可用时只维护一张任务级默认卡，关闭已有开放的 Worker 判断卡；系统审计当前只显示默认卡，历史记录仍保留在数据库；
- Agent 自身超时、鉴权、额度、限流、5xx、网络错误进入不可用处理；模型 JSON 格式错误只重试，不误报为不可用。

#### 终止与审计

- 终止必须同时匹配 `run_id` 和当前周期，避免旧结果杀掉新运行；
- 终止优先请求 SDK 进入现有 `Settlement` 收尾：Worker 获得有界收尾轮次、隐藏 Bash 等工具，先把已确认的事实/资产/漏洞写回，再由引擎写入终态；收尾窗口超时或 SDK 未配置收尾时回退为强制取消；
- 运行结束（正常完成、供应商错误、用户取消、Watchdog 终止）都会通过一次性的 finish hook 关闭该 run 的开放判断卡、Slow Path 任务和未完成的 Worker 资源请求，并写入 `watchdog_run_finished` 审计；
- 已登记的事实、资产、漏洞和执行记录保留；
- Planner 收到终止事件，但不会自动重跑同一意图；用户可手动重跑；
- 周期重置会清理该 run 的旧 Slow Path job，避免旧唯一键吞掉新周期判断；
- 当前为**单实例运行模型**：任务删除/归档清理控制面数据，activity 审计保留。

#### 配置

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `watchdog_enabled` | `false` | 总开关，默认关闭 |
| `watchdog_pressure_after_sec` | `480` | 当前周期内的压力提示 |
| `watchdog_slow_path_after_sec` | `600` | 当前周期内的 Slow Path 入队 |
| `watchdog_max_auto_cycles` | `2` | 未指定 `effort` 时的默认自主放行周期数，范围 0–4 |
| `watchdog_agent_key` | `watchdog` | Slow Path / 仲裁使用的只读 Agent |
| `watchdog_agent_retry_sec` | `300` | 不可用自动重试间隔 |
| Worker Agent 的 `run_seconds` | `1200` | **唯一周期长度来源**；Watchdog 开启时它表示单周期长度，SDK 不再把它当固定总时长。可在「Agent 管理」修改 |

保存时校验 `0 < 压力提示 < Slow Path < Worker run_seconds`。历史设置 `worker_run_seconds` / `watchdog_cycle_after_sec` 会在首次启动时一次性迁移进 Worker Agent 的 `run_seconds` 并删除，之后设置页只显示一个周期来源。任务级 `timeout_seconds` 仍是外部截止时间，`max_turns` 保持独立限制。

配置位于「系统 -> 系统配置 -> 运行看护（Watchdog）」。系统审计页会展示压力提示、慢速判断、周期推进、用户判断、终止、运行结束、Worker 资源请求/应答/仲裁和供应商错误卡片；判断卡按新到旧置顶，普通活动保持原顺序。

#### Worker 间资源请求

同一任务的两个运行中 Worker 可以通过工具异步协调容器/槽位：`send_request` 立即返回 `request_id`，接收方在下一次工具调用前收到请求（本次工具调用被阻止，模型重新决策），用 `answer_request` 返回 `accepted`/`rejected`；`accepted` 后接收方执行释放并调用 `release_request`，请求方收到 `released` 才继续。`cancel_request` 可撤回未应答请求；拒绝后 10 分钟内不能再次向同一接收方请求。`accepted` 超过 10 分钟未释放，或请求被拒绝后，请求方可调用 `request_arbitration`：Watchdog 读取双方运行状态和执行证据后裁决 `keep / release / terminate`，同一对 Worker 的仲裁冷却为 20 分钟。请求状态只保存在引擎内存，活动流负责审计，不新增资源归属表。

### worker 间的过程级信息交换

一次深入的探索里，很多有价值的观察（某个报错、某段响应、某个隐藏参数）出现在一个 worker 的**执行过程**中，却未必被写成正式 fact。为避免重复劳动、让链路上的 worker 能站在彼此的肩膀上，worker 具备**跨 work 检索过程**的能力：

- `search_all_worker_traces(q)`：在**本任务其他 work 的执行过程**里按关键字检索（自动排除自己这条意图的步骤），命中项带 `intent_id`；
- `list_worker_traces` / `get_worker_trace(intent_id, step_ids=[…])`：先看有哪些 work 跑过，再取某个 work 具体几步的完整内容做细节交换。

这样即便探索图上还没有对应的 fact，后续 worker 也能复用他人过程中的观察——**信息在 worker 之间以“执行过程”为粒度流动**，而边界不变（每个 worker 仍只做自己领到的那条意图）。

```mermaid
flowchart LR
  WA["worker A（意图 #12）"] -->|"每步 activity"| ACT[("探索图 · activity 过程库")]
  WB["worker B（意图 #34）"] -->|"每步 activity"| ACT
  WC["worker C（意图 #56）"] ==>|"1) search_all_worker_traces(q)"| ACT
  ACT ==>|"2) 命中 A/B 的步骤（排除自己）"| WC
  WC ==>|"3) get_worker_trace(id, step_ids)"| ACT
  ACT ==>|"4) 返回完整过程内容"| WC
```

### planner 多轮共享 todolist → 稳定的攻击链路

真实攻击链往往是**有前后依赖的多步序列**（如：发现注入点 → 拿到凭据 → 横向 → 提权），一次性把这些并行派下去只会乱套。planner 因此持有一份**按任务保留、跨唤醒共享的规划待办（todolist）**：

- planner 是事件驱动的——图一变就被唤醒，但**每次唤醒是全新会话**；共享的 todolist 让它把一条串行利用链**记录一次**、然后在后续多轮里**按依赖逐步派意图**，而不是把整条链在一轮里全部前置展开；
- 每轮只对「前置步骤已完成、其依赖的 fact 已存在」的下一步派意图，并随进展更新清单（把已被 fact 满足的步骤标完成）。

```mermaid
flowchart TB
  subgraph TODO["共享 todolist（按任务保留 · 跨唤醒常驻）"]
    direction LR
    T1["1 注入点　[已完成]"]
    T2["2 取凭据　[进行中]"]
    T3["3 横向　[待前置]"]
    T4["4 提权　[待前置]"]
    T1 -.前置满足.-> T2 -.-> T3 -.-> T4
  end
  R1["第 1 轮唤醒　派意图①"] --> T1
  R2["第 2 轮（①产出 fact）　派意图②"] --> T2
  R3["第 3 轮（②产出 fact）　派意图③"] --> T3
```

于是攻击链在“事件驱动 + 无状态会话”的环境下依然**稳定推进、不重复、不错序**——这是边缘行者能自主走完多步利用链的关键。

---

## 参考

https://github.com/oritera/Cairn


## 许可与免责声明

### 开源协议

本项目采用 **GNU Affero General Public License v3.0（AGPL-3.0）** 授权，完整条款见仓库根目录的 [LICENSE](LICENSE) 文件。

这意味着任何人都可以自由使用、修改和分发本项目，但**衍生作品必须同样以 AGPL-3.0 开源**；特别地，**若你修改本项目并通过网络（如部署为在线服务）向用户提供，也必须向这些用户公开对应的完整源码**。

> ⚠️ **重要提示**：开源协议本身不限制软件的使用用途。以下的「使用限制」与「免责声明」是作者对使用者的额外约定与郑重声明，请务必遵守。

**边缘行者仅供个人学习、代码研究与本地技术验证使用，不得用于对任何线上系统或网站发起实际测试。**

### 允许使用范围

- 仅可用于**阅读、学习与研究本项目源码**，以及在**本地隔离环境**中进行技术原理验证；
- 适用于个人学习、学术研究、代码审阅等非攻击性用途。

### 禁止事项

- **严禁使用本工具对任何网站、线上服务或联网系统发起扫描、探测、利用或攻击**（无论是否获得授权、是否为自有资产）；
- 严禁将本工具用于任何实际的渗透测试、攻防对抗或生产环境；
- 严禁将本工具用于非法入侵、数据窃取、勒索、拒绝服务或任何破坏性、犯罪性活动；
- 严禁利用本工具从事违反所在国家/地区法律法规的行为。

### 合规责任

使用者须自行遵守所在国家/地区关于网络安全、数据保护与计算机犯罪的全部法律法规（在中国大陆包括但不限于《网络安全法》《数据安全法》《个人信息保护法》及相关司法解释）。**因使用本工具产生的一切法律责任与后果，均由使用者自行承担。**

### 免责声明

本项目按“现状（AS IS）”提供，不附带任何明示或默示的担保。作者及贡献者不对使用本工具（无论使用方式是否得当）所导致的任何直接或间接损失、数据丢失、系统损坏或法律纠纷承担责任。**下载、安装或使用本项目，即表示你已阅读、理解并同意上述全部条款。**
