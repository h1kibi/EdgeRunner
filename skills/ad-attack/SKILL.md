---
name: ad-attack
description: 发现域控、SMB/LDAP/WinRM 服务或域账号后，执行域枚举、票据验证与权限路径确认时调用该skill。
---

# AD Attack（域环境战术验证）

本 skill 覆盖域环境的最小验证路径：域枚举、Kerberos 票据、委派、ADCS 与 DCSync 权限确认，全程受锁定策略与只读原则约束。

---

## 1. 范围与操作限制

### 授权范围

- 域、域控地址、账号与允许的验证动作以任务元数据为准。
- 只对任务列出的域控与成员主机发起查询；域信任关系只做读取，不跨域操作。
- 禁止修改域对象、组策略、证书模板与 ACL；禁止创建机器账号或票据文件写入目标主机。

### 凭据验证与锁定保护

- 提交任何域凭据前，先读取域策略的 `lockoutThreshold`、`lockoutDuration`、`lockoutObservationWindow`；读取方式为 `net_context` 或只读 LDAP 查询。
- 策略未知或阈值为 1 时不提交密码；改用已有会话、票据或哈希确认。
- 每个登录入口默认最多 3 组凭据；同一账号在任何入口的失败次数合并计算。
- 密码喷洒、账号枚举式登录一律禁止。
- 凭据只通过 `credential_verify` 提交（用 protocol 区分 http/https/ssh/数据库/smb/winrm）。

### 采样与票据

- 枚举结果只读抽样：单次查询返回上限 10 条记录，完整枚举须任务明确允许。
- Kerberos 票据只申请用于确认权限，不在目标主机保存票据文件。
- DCSync 只确认复制权限：读取目标账号的 `DS-Replication-Get-Changes` 相关 ACE，不导出域数据库。
- ADCS 只运行发现类查询，不申请证书、不修改模板权限。

---

## 2. 工具选择规则

| 工具 | 使用条件 | 约束 |
|---|---|---|
| `pivot_open` | 本地无法直连域控网段，任务允许建立通道 | 记录通道两端，用完关闭 |
| `pivot_bridge` | 需经域内 Web 主机建立 HTTP 桥通道时，按 `lang` 与 `mode` 生成桥接脚本文件、随机 HMAC 令牌与部署说明 | 令牌仅用于目标侧校验，不写入活动与报告；端口转发使用 `pivot_open` 的 `port_forward` 模式 |
| `pivot_env` | 需要读取任务注入的域、DNS 与代理配置 | 只读 |
| `net_context` | 确认域名、域控地址、当前账号与域策略 | 凭据验证前必跑 |
| `Bash` + `ingest_scan` | 用 nmap/naabu/httpx 等外部工具确认 88、389、445、5985 等端口与协议，输出经 `ingest_scan` 摄取 | 单端口单次；不做全网段扫描；外部工具缺失时才手工绑定 `net_probe` 回退 |
| `ssh_exec` | 在已控 Linux 主机执行域查询命令 | 非交互，命令与输出完整记录 |
| `db_inspect` | 只读确认域相关数据库数据 | 结果行数 ≤10 |
| `credential_verify` | 提交域凭据做受控认证核验（HTTP/SSH/数据库/smb/winrm） | 唯一入口；先查锁定策略，最多 3 组 |
| `ad_adapter` | 用任务账本 `credential_id` 调用本机 NetExec/Impacket/Certipy 做只读域枚举（SMB/LDAP 用户与组、GetADUsers、GetUserSPNs、Certipy find） | 仅只读动作；不接受明文口令；GetUserSPNs 不加 `-request`；Certipy 不申请证书、不写任意路径；输出仅为候选文本，不自动写 finding/资产/身份图，解析归档用 `identity_ingest` 或证据核对 |
| `python_exec` | 解析 LDAP 结果、票据字段与 ACE 列表 | 不用于生成攻击载荷 |
| `read_output` | 读取 `cmd-output/` 与 `tasks/<id>/shared/` 下的查询结果 | 按 `offset` 与 `lines` 分页，单次 ≤500 行 |

### 选择顺序

1. `net_context` 取得域名、域控与锁定策略。
2. 用 Bash 调用 nmap/naabu/httpx 确认协议端口并经 `ingest_scan` 摄取，再选择 `ssh_exec` 或 `credential_verify`。
3. 枚举结果经 `python_exec` 整理，票据与 ACE 只保留必要字段。
4. 证据统一用 `read_output` 分页读取。

---

## 3. 验证清单与证据要求

### 每项验证后

- [ ] 用 `record_fact` 记录：域、域控、账号、查询工具、查询语句摘要、返回条数。
- [ ] 附工具回执：`Bash`/`ingest_scan` 的端口与资产摄取结果、`ssh_exec` 的命令输出、`credential_verify` 的认证结果。
- [ ] 委派与 ACL 结论须给出被读取对象的 DN 与具体属性值。
- [ ] 票据结论须给出申请所用账号、服务主体与票据字段，不保存票据文件。

### 汇报时

- [ ] 用 `report_finding` 提交：目标域控、验证动作、观察结果、可达权限与证据编号。
- [ ] 权限路径按「起点账号 → 中间对象 → 目标权限」列出，每一步附查询回执。
- [ ] 未验证的推断单独标注，不与实测结果混写。
- [ ] 采样确认未超过 10 条记录与 5 个文件；DCSync 只记录权限判定，不附导出数据。
