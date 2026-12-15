# Edgerunner WebUI 更新 Docker 镜像操作指南

适用范围：在项目根目录 `E:\st\agent\Edgerunner` 更新 `web/` 前端后，快速重建主应用镜像并替换 `artex` 容器。

更新 WebUI 时只需要重建 `autumn27/artex:local` 镜像并替换 `edgerunner-artex-1`。PostgreSQL、Bolt、数据卷和数据目录继续使用现有内容，不需要重建。

## 架构与更新路径

每次修改 WebUI 后，需要完成以下步骤：

```text
web 源码
  -> npm run build:static
web/out
  -> robocopy
server/webui/dist
  -> go build -tags embedui
dist/amd64/artex
  -> docker build
autumn27/artex:local
  -> docker compose up --no-deps --force-recreate artex
edgerunner-artex-1
```

`Dockerfile.local` 只复制预编译的 `dist/amd64/artex`，不会在 Docker 构建阶段执行 `npm` 或 `go build`。因此只执行 `docker build` 不会包含新的 WebUI。

## 快速执行

在 PowerShell 7、具备 `npm`、`go`、`docker` 的 Windows 环境执行：

```powershell
Set-Location E:\st\agent\Edgerunner

# 1. 构建最新 WebUI 静态资源
Push-Location .\web
npm run build:static
$webBuildExit = $LASTEXITCODE
Pop-Location
if ($webBuildExit -ne 0) { throw "WebUI 构建失败：$webBuildExit" }

# 2. 同步 WebUI 到 Go 嵌入目录
robocopy .\web\out .\server\webui\dist /MIR /PURGE /NFL /NDL /NJH /NJS /NP
if ($LASTEXITCODE -ge 8) { throw "静态资源同步失败：$LASTEXITCODE" }
$LASTEXITCODE = 0

# 3. 交叉编译 Linux amd64 主程序并嵌入 WebUI
$env:CGO_ENABLED = '0'
$env:GOOS = 'linux'
$env:GOARCH = 'amd64'
go build -tags embedui -trimpath -ldflags '-s -w -buildid= -X main.version=dev' -o .\dist\amd64\artex .\cmd\artex
$goBuildExit = $LASTEXITCODE
Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
if ($goBuildExit -ne 0) { throw "Go 构建失败：$goBuildExit" }

# 4. 构建主应用镜像
docker build -f Dockerfile.local -t autumn27/artex:local .
if ($LASTEXITCODE -ne 0) { throw "Docker 镜像构建失败：$LASTEXITCODE" }

# 5. 只替换主应用容器
docker compose up -d postgres bolt
if ($LASTEXITCODE -ne 0) { throw "依赖服务启动失败：$LASTEXITCODE" }
docker compose up -d --no-deps --force-recreate artex
if ($LASTEXITCODE -ne 0) { throw "artex 容器更新失败：$LASTEXITCODE" }

# 6. 验证
Start-Sleep -Seconds 5
docker compose ps
curl.exe -s http://127.0.0.1:8787/api/health
curl.exe -s -o NUL -w "`nHTTP %{http_code}`n" http://127.0.0.1:8787/login/
```

`/api/health` 正常返回示例：

```json
{"ok":true,"service":"artex","version":"dev"}
```

## 分步说明

### 1. 构建 WebUI

```powershell
Set-Location E:\st\agent\Edgerunner
Push-Location .\web
npm run build:static
$webBuildExit = $LASTEXITCODE
Pop-Location
if ($webBuildExit -ne 0) { throw "WebUI 构建失败：$webBuildExit" }
```

如果修改了 `web/package.json` 或 `web/package-lock.json`，先执行 `npm ci`，再执行 `npm run build:static`：

```powershell
Push-Location .\web
npm ci
npm run build:static
Pop-Location
```

构建完成后，产物位于：

```text
E:\st\agent\Edgerunner\web\out
```

检查 `web\out\index.html` 和 `web\out\login\index.html` 的修改时间已更新。

### 2. 同步 WebUI 到嵌入目录

```powershell
Set-Location E:\st\agent\Edgerunner
robocopy .\web\out .\server\webui\dist /MIR /PURGE /NFL /NDL /NJH /NJS /NP
if ($LASTEXITCODE -ge 8) { throw "静态资源同步失败：$LASTEXITCODE" }
$LASTEXITCODE = 0
Get-Item .\server\webui\dist\index.html | Select-Object FullName,Length,LastWriteTime
```

`robocopy` 返回 `0` 到 `7` 表示复制成功或没有需要复制的文件，`8` 及以上表示失败。这里必须同步到 `server\webui\dist`，不要只保留在 `web\out`。

### 3. 编译嵌入 WebUI 的 Linux 主程序

```powershell
Set-Location E:\st\agent\Edgerunner
$env:CGO_ENABLED = '0'
$env:GOOS = 'linux'
$env:GOARCH = 'amd64'
go build -tags embedui -trimpath -ldflags '-s -w -buildid= -X main.version=dev' -o .\dist\amd64\artex .\cmd\artex
$goBuildExit = $LASTEXITCODE
Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
if ($goBuildExit -ne 0) { throw "Go 构建失败：$goBuildExit" }
Get-Item .\dist\amd64\artex | Select-Object FullName,Length,LastWriteTime
```

检查 `dist\amd64\artex` 的大小和时间已更新。`-tags embedui` 负责把 `server\webui\dist` 嵌入二进制；缺少这个参数时，容器启动后看到的是旧界面。

### 4. 构建主应用镜像

当前本地环境使用 `Dockerfile.local`，镜像名和 `ARTEX_TAG=local` 对应：

```powershell
Set-Location E:\st\agent\Edgerunner
docker build -f Dockerfile.local -t autumn27/artex:local .
if ($LASTEXITCODE -ne 0) { throw "Docker 镜像构建失败：$LASTEXITCODE" }
docker image inspect autumn27/artex:local --format "{{.Id}} {{.Created}} {{.Size}}"
```

`Dockerfile.local` 使用国内软件源和 Playwright 下载地址。若网络可以直接访问官方源，也可以改用 `Dockerfile`：

```powershell
docker build -f Dockerfile -t autumn27/artex:local .
```

### 5. 只替换主应用容器

先确保依赖服务存在且运行：

```powershell
docker compose up -d postgres bolt
```

然后只强制重建 `artex` 容器：

```powershell
docker compose up -d --no-deps --force-recreate artex
```

`--no-deps` 防止 Compose 顺带重建 PostgreSQL 和 Bolt。当前 Compose 配置中：

| 对象 | 挂载或来源 | 更新镜像是否保留 |
| --- | --- | --- |
| PostgreSQL | external volume `artex_pgdata` | 保留 |
| Bolt | external volume `artex_bolt-data` | 保留 |
| 本地数据 | `.\data` | 保留 |
| 自定义 skills | `.\skills` | 保留 |
| 浏览器侧壁纸与配置 | 浏览器本地存储及服务端数据 | 保留 |

不要执行 `docker compose down -v`，不要删除 `artex_pgdata` 或 `artex_bolt-data`。

### 6. 验证新版本

```powershell
Set-Location E:\st\agent\Edgerunner
docker compose ps
docker compose logs --tail 40 artex
curl.exe -s http://127.0.0.1:8787/api/health
curl.exe -s -o NUL -w "`nHTTP %{http_code}`n" http://127.0.0.1:8787/login/
```

预期结果：

- `edgerunner-postgres-1`、`edgerunner-bolt-1` 保持 `healthy` 或 `up`。
- `edgerunner-artex-1` 为 `Up`。
- `/api/health` 返回 `{"ok":true,"service":"artex","version":"dev"}`。
- `/login/` 返回 `HTTP 200`。
- 日志出现 `ARTEX dev backend listening on :8787` 和 `LLM configured from DB`。

检查实际挂载没有被替换：

```powershell
docker inspect edgerunner-postgres-1 edgerunner-bolt-1 --format '{{.Name}}: {{range .Mounts}}{{if .Name}}{{.Name}}{{else}}{{.Source}}{{end}} -> {{.Destination}} {{end}}'
```

预期 PostgreSQL 显示 `artex_pgdata -> /var/lib/postgresql/data`，Bolt 显示 `artex_bolt-data -> /data`。

## 常见问题

### 镜像重建了，但页面仍是旧版

按顺序检查三处：

```powershell
Get-Item .\web\out\index.html, .\server\webui\dist\index.html, .\dist\amd64\artex |
  Select-Object FullName,Length,LastWriteTime
```

三处时间都应晚于这次 WebUI 修改时间。然后确认 Go 编译命令包含 `-tags embedui`，最后重新执行 Docker 构建和 `--force-recreate artex`。

### 页面返回旧静态文件或资源缺失

检查 `server\webui\dist` 是否通过 `robocopy /MIR /PURGE` 与 `web\out` 保持一致。只执行 `npm run build:static` 不会更新 `server\webui\dist`。

### 容器启动后要求重新登录

替换 `artex` 容器会重新生成容器内的 `/app/jwt.key`，旧浏览器令牌失效，需要用原密码重新登录。密码哈希保存在 PostgreSQL 的 `settings` 表，历史和配置不会因此丢失。

### 只想验证 WebUI 是否已进入镜像

```powershell
docker run --rm --entrypoint sh autumn27/artex:local -c "ls -l /app/artex /app/start.sh"
docker compose exec artex /app/artex -h
```

再访问 `http://127.0.0.1:8787/login/` 检查页面标题是否为最新 WebUI 的标题。

## 可选：保留上一版镜像用于快速回滚

在构建新镜像前，可以给当前镜像保留一个标签：

```powershell
docker image inspect autumn27/artex:local *> $null
if ($LASTEXITCODE -eq 0) {
  docker tag autumn27/artex:local autumn27/artex:previous
}
```

如果新镜像启动失败，把上一版标签切回主标签并替换容器：

```powershell
docker tag autumn27/artex:previous autumn27/artex:local
docker compose up -d --no-deps --force-recreate artex
```

该回滚只恢复主程序镜像，不会修改 PostgreSQL、Bolt、数据目录或 skills。
