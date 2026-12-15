// EdgeRunner domain model — types used across the UI.
// Derived from the functional spec (section 7: 关键数据形状).

export type TaskStatus = "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";
export type GoalStatus = "met" | "partial" | "unmet" | "not_applicable";
export type TaskFinishReason =
  | ""
  | "completed"
  | "timeout"
  | "budget_exhausted"
  | "user_stopped"
  | "emergency_stopped"
  | "manual_finish"
  | "failed";

// EngagementType decides the authorization model at task creation. The create
// form sends it explicitly; the backend rejects an omitted value.
export type EngagementType = "benchmark" | "src" | "internal" | "ad" | "cloud" | "mobile" | "binary" | "whitebox";

export interface Task {
  id: string;
  name?: string; // 可选任务名称;空/缺省=未命名,展示时回退到描述
  category_id?: number;
  category_name?: string;
  pinned?: boolean;
  pinned_at?: string | null;
  description: string;
  goal: string;
  status: TaskStatus;
  created_at: string;
  created_unix?: number; // created_at as unix seconds (run-duration calc)
  completed_at?: string; // RFC3339 finish time (done/failed); "" if unfinished
  completed_unix?: number; // completed_at as unix seconds (0/undef if unfinished)
  last_activity_unix?: number; // unix seconds of the last activity (0/undef if none)
  paused?: boolean;
  queued?: boolean;
  active?: boolean;
  in_flight?: number;
  findings?: { critical: number; high: number; medium: number; low: number }; // 已登记漏洞数(按严重度分档)
  last_activity?: string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
  engine_mode?: EngineMode;
  tokens?: TokenTotal; // whole-task token consumption
  llm_profile_id?: number; // LLM profile used; absent = default profile
  llm_profile_ids?: number[]; // ordered task-level failover chain
  active_llm_profile_id?: number; // profile used by the next LLM call
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string;
  llm_failover_reason?: string;
  source_task_ids?: string[]; // directly related tasks inherited as read-only context
  archive_blocked_by_task_id?: string; // live direct dependent that must be archived first
  company_ids?: number[]; // associated company scopes; current company assets join the task at creation
  coverage_enabled?: boolean; // 资产覆盖度功能开关(创建时定,默认开)；false=不计算/不展示覆盖度
  goal_status?: GoalStatus | string;
  finish_reason?: TaskFinishReason | string;
  read_only?: boolean;
  read_only_reason?: string;
  emergency_stopped?: boolean;
  emergency_reason?: string;
  emergency_operator?: string;
  auto_pivot_scope?: boolean;
  pivot_cloud_metadata?: boolean;
  engagement_type?: EngagementType;
  program_profile?: ProgramProfile;
}

export interface TaskCategory {
  id: number;
  name: string;
  task_count: number;
  created_at: string;
  updated_at: string;
}

export interface TaskTemplate {
  id: number;
  name: string;
  description: string;
  goal: string;
  category_id?: number | null; // 预设分类；null/缺省=无
  intercept_rules?: AssetInterceptRuleInput[]; // 预设的任务级拦截/允许规则
  authorized_cidrs?: string[]; // 预设的任务级内网预授权范围
  created_at: string;
  updated_at: string;
}

export interface DeleteTaskOptions {
  delete_assets: boolean;
  delete_traffic: boolean;
  delete_files: boolean;
  delete_findings: boolean;
  delete_llm_records: boolean;
}

export interface DeleteTaskResult {
  deleted: string;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  cleanup_warning?: string;
}

export type TaskArchiveState =
  | "archive_queued"
  | "archiving"
  | "archive_failed"
  | "ready"
  | "restore_queued"
  | "restoring"
  | "restore_failed"
  | "delete_queued"
  | "deleting"
  | "delete_failed";

export interface TaskArchiveTokenStats {
  calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface TaskArchive {
  id: number;
  task_id: number;
  state: TaskArchiveState;
  phase: string;
  progress: number;
  error?: string;
  warnings?: string[];
  format_version: number;
  sha256?: string;
  original_size: number;
  compressed_size: number;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: TaskStatus;
  category_id?: number;
  category_name?: string;
  source_task_ids: number[];
  remaining_timeout_seconds: number;
  data_counts: Record<string, number>;
  aggregate_stats: {
    tokens?: TaskArchiveTokenStats;
    skills?: Record<string, number>;
    tools?: Record<string, number>;
    findings?: Record<string, number>;
  };
  archived_at?: string;
  requested_at: string;
  created_at: string;
  updated_at: string;
}

export interface TaskArchivePage {
  items: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

export interface ArchiveBatchItem {
  id: string;
  archive_id?: number;
  ok: boolean;
  queued: boolean;
  error?: string;
}

// ---- Asset graph (global, shared across tasks) ----
export type AssetType =
  | "company"
  | "domain"
  | "ip"
  | "port"
  | "service"
  | "site"
  | "endpoint"
  | "parameter"
  | "tech"
  | "credential"
  | "data";

export type NodeState = "observed" | "confirmed" | "tombstoned";

export interface AssetNode {
  id: string;
  type: AssetType;
  name: string;
  key: string; // nkey
  value?: string;
  company_id?: string; // 归属公司资产 id；空=未归属
  state: NodeState;
  confidence: number; // 0..1
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export type AssetRel =
  | "owns"
  | "resolves"
  | "exposes"
  | "runs"
  | "serves"
  | "has_endpoint"
  | "has_param"
  | "fingerprinted"
  | "authenticates_as"
  | "reachable"
  | "has_subdomain";

export interface Edge {
  src: string;
  dst: string;
  rel: AssetRel | ExploreRel;
}

// Task asset view — server-side enriched, paginated.
export interface TaskAssetRef {
  id: string;
  name?: string;
  key: string;
  attrs?: Record<string, unknown>;
}

export interface TaskAssetItem extends AssetNode {
  techs?: TaskAssetRef[];
  auth?: TaskAssetRef[];
  params?: TaskAssetRef[];
}

export interface TaskAssetView {
  counts: Record<string, number>;
  total: number;
  items: TaskAssetItem[];
}

// ---- New unified asset model (new backend) ----
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: NewAssetType;
  company_id?: number;
  task_ids: number[];
  domain?: string;
  root_domain?: string;
  ip?: string;
  c_segment?: string;
  port?: number;
  icp?: string;
  bound_domains?: string[];
  open_ports?: { port: number; service?: string }[];
  record_type?: string;
  record_value?: string[] | string;
  bundle_id?: string;
  app_name?: string;
  category?: string;
  app_description?: string;
  app_icp?: string;
  url?: string;
  service_type?: string;
  service_name?: string;
  favicon_mmh3?: string;
  status_code?: number;
  content_length?: number;
  page_title?: string;
  technologies?: string[];
  auth?: Record<string, unknown>[];
  method?: string;
  params?: Record<string, unknown>[];
  extra?: Record<string, unknown>;
  last_seen: string;
  task_source?: string;
  task_source_summary?: string;
  task_source_node_id?: number;
  network_zone?: string;
  via_asset_id?: number | null;
}

export interface IntentAsset {
  intent_id: number | string;
  asset_id: number;
  type: NewAssetType;
  label: string;
  source: string;
  source_summary: string;
  source_node_id?: number;
  source_task_id: number;
  inherited: boolean;
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

// ---- Asset coverage graph (per task) ----
// 力导向「资产覆盖图」的一个节点。key 唯一：资产="a:<id>"、公司="c:<id>"、
// 无资产行的根域名="r:<domain>"。in_scope=false 的是仅用于连线的灰色上下文节点。
export interface CoverageGraphNode {
  key: string;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint";
  label: string;
  tested: boolean;
  in_scope: boolean;
  asset_id?: number;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
  page_title?: string;
  status_code?: number;
}

export interface CoverageGraphEdge {
  src: string;
  dst: string;
}

export interface CoverageGraphData {
  nodes: CoverageGraphNode[];
  edges: CoverageGraphEdge[];
}

// 某资产在本任务探索图里关联到的意图/事实/发现（覆盖图节点抽屉用）。
export interface CoverageAssetRef {
  id: number;
  kind: string;
  state: string;
  summary: string;
  source_task_id?: string;
  inherited?: boolean;
}
export interface CoverageAssetRefs {
  intents: CoverageAssetRef[];
  facts: CoverageAssetRef[];
  findings: CoverageAssetRef[];
  routes?: { route_id: number; phase?: string; objective?: string }[];
}

// ---- Route / Information / Evidence views ----
export interface RouteBudget {
  max_tool_calls?: number;
  max_input_tokens?: number;
  max_wall_seconds?: number;
}
export interface RouteBudgetUsed {
  tool_calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  wall_ms?: number;
}
export interface RouteIntent {
  id: string;
  summary: string;
  state: string;
  origin?: string;
  phase?: string;
  asset_ids?: number[];
  worker_seconds: number;
  worker_runs: number;
  /** 本意图的运行档位；缺省等同 standard。 */
  effort?: "probe" | "standard" | "deep" | string;
  checkpoint_fact_id?: number;
  terminal_reason?: string;
  delete_reason?: string;
  created_at: string;
}
export interface RouteCheckpoint {
  id: string;
  route_id: number;
  intent_id?: number;
  run_id?: string;
  path_phase?: string;
  summary: string;
  settlement_reason?: string;
  confirmed_claim_ids?: number[];
  open_hypothesis_ids?: number[];
  finding_ids?: number[];
  evidence_refs?: string[];
  attempted_actions?: string[];
  next_actions?: string[];
  budget_used: RouteBudgetUsed;
  created_at: string;
}
export interface RouteFinding {
  id: string;
  finding_id?: string;
  summary: string;
  severity?: string;
  vulnclass?: string;
  state: string;
  evidence_refs?: string[];
  traffic_count?: number;
}
export interface TaskRoute {
  route_id: number;
  route_kind?: string;
  objective?: string;
  phase?: string;
  success_condition?: string;
  expected_evidence?: string[];
  status: "proposed" | "active" | "succeeded" | "blocked" | "exhausted" | "paused" | "stopped" | "superseded" | string;
  /** 历史统计；运行档位看 effort。 */
  budget?: RouteBudget;
  budget_used: RouteBudgetUsed;
  /** 本路线实际生效的运行档位（probe/standard/deep）。 */
  effort?: "probe" | "standard" | "deep" | string;
  /** 已结束棒数（done/blocked/exhausted/stopped）。 */
  total_runs: number;
  /** 从最新一棒倒数的连续无产出棒数（无 finding 且无高价值 ProgressEvent）。 */
  consecutive_dry_runs: number;
  /** 人工介入路线（origin=human / 人工消息 / 人工「继续」）：豁免自治挂起与静默强杀。 */
  human_involved: boolean;
  /** 距上一次产出漏洞已结束的棒数。 */
  runs_since_finding?: number;
  /** 距上一次 objective_milestone 已结束的棒数（决定 parked_stagnant）。 */
  runs_since_objective?: number;
  /** 该路线累计的 worker 执行秒数。 */
  worker_seconds?: number;
  /** 距上一次 objective_milestone 的 worker 执行秒数。 */
  worker_seconds_since_objective?: number;
  /** 自治调度状态：正常轮转 / 连续空跑挂起 / 冷却让位。 */
  autonomy_status?: "active" | "suspended_dry" | "parked_stagnant" | string;
  intent_count: number;
  active_intents: number;
  asset_ids?: number[];
  intents: RouteIntent[];
  checkpoints: RouteCheckpoint[];
  findings: RouteFinding[];
  created_at: string;
}
export interface RoutesResponse {
  routes: TaskRoute[];
}
export interface InformationNode {
  id: string;
  kind: "fact" | "finding";
  fact_type: string;
  summary: string;
  detail?: string;
  confidence?: string;
  state?: string;
  validation_state?: string;
  alternatives_rejected?: string[];
  evidence_refs?: string[];
  source_activity_ids?: number[];
  claim_ids?: number[];
  hypothesis_ids?: number[];
  route_id?: number;
  intent_id?: number;
  run_id?: string;
  observed_at?: string;
  valid_until?: string;
  sensitivity?: string;
  inheritance_policy?: string;
  expired?: boolean;
  origin?: string;
  severity?: string;
  vulnclass?: string;
  finding_id?: string;
  inherited?: boolean;
  source_task_id?: string;
  created_at: string;
}
export interface InformationResponse {
  nodes: InformationNode[];
  total: number;
  counts: Record<string, number>;
  truncated: boolean;
}
export interface EvidenceRef {
  ref: string;
  kind: string;
  id: string;
  available?: boolean;
  source_node_ids: number[];
  source_kinds?: string[];
  evidence_versions?: number[];
  snapshot_ids?: string[];
}
export interface EvidenceResponse {
  refs: EvidenceRef[];
  traffic_enabled: boolean;
}

// ---- Pivots, Footholds & Task Credentials ----
export interface InternalNIC {
  iface: string;
  cidr: string;
  ip: string;
  source: "direct" | "probed" | string;
}

export interface TaskFoothold {
  id: number;
  task_id: number;
  asset_id: number;
  kind: "rce_shell" | "webshell" | "ssh" | "ssrf" | "db_exec" | "container" | string;
  privilege: "user" | "root" | "system" | "container" | "unknown" | string;
  internal_nics: InternalNIC[];
  pivot_name: string;
  state: "active" | "degraded" | "lost" | "expired" | "superseded" | string;
  health_note: string;
  instance_epoch?: number;
  entry_fingerprint?: string;
  last_verified_at?: string;
  source_fact_id?: number;
  created_at?: string;
  updated_at?: string;
}

export interface TaskPivotDTO {
  id: number;
  index: number;
  name: string;
  mode: "ssh" | "http_bridge" | "port_forward" | string;
  via_pivot: string;
  healthy: boolean;
  rtt_ms: number;
  started_at: string;
  active_connections: number;
  total_connections: number;
  bytes_up: number;
  bytes_down: number;
  degraded: boolean;
}

export interface TaskPivotsResponse {
  pivots: TaskPivotDTO[];
  footholds: TaskFoothold[];
}

export type CredentialKind = "password" | "token" | "cookie" | "ssh_key" | "hash";
export type CredentialHealth = "unknown" | "ok" | "failed" | "locked";

export interface TaskCredential {
  id: number;
  task_id: number;
  role: string;
  header_name?: string;
  kind: CredentialKind | string;
  username: string;
  secret_hint: string;
  endpoint: string;
  protocol: string;
  source_asset_id?: number;
  source_fact_id?: number;
  source_activity_id?: number;
  health: CredentialHealth | string;
  fail_count: number;
  cooldown_until?: string;
  last_verified_at?: string;
  created_at?: string;
  updated_at?: string;
}

export interface CredentialMatchDTO {
  credential_id: number;
  role: string;
  username: string;
  fingerprint: string;
  target_asset_ids: number[];
}

export interface TaskCredentialsResponse {
  credentials: TaskCredential[];
  matches: CredentialMatchDTO[];
}

export interface TaskCredentialInput {
  role: string;
  header_name?: string;
  kind: CredentialKind | string;
  username: string;
  secret: string;
  endpoint: string;
  protocol: string;
}

export type TaskSessionState = "active" | "expired" | "invalidated";

export interface TaskSession {
  id: number;
  task_id: number;
  name: string;
  role: string;
  tenant: string;
  credential_id: number | null;
  expires_at: string | null;
  state: TaskSessionState | string;
  cookie_file: string;
  cookie_present: boolean;
  operator: string;
  reason: string;
  last_used_at?: string;
  created_at: string;
  updated_at: string;
}

export interface TaskSessionInput {
  name: string;
  role?: string;
  tenant?: string;
  credential_id?: number | null;
  expires_at?: string | null;
  operator?: string;
  reason?: string;
  cookie?: string;
  domain?: string;
  cookies?: string;
}

// ---- Workspace file manager (workDir) ----
export interface WorkspaceEntry {
  name: string;
  path: string; // workspace-relative, forward slashes
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}
export interface WorkspaceListing {
  path: string;
  entries: WorkspaceEntry[];
}
export interface WorkspaceFile {
  path: string;
  size: number;
  binary: boolean;
  too_large?: boolean;
  content?: string;
}

// 任务测试范围的一条（覆盖度分母 + 授权边界）。
export interface TaskScopeRow {
  id: number;
  task_id: number;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword";
  company_id?: number;
  company_name?: string; // 后端 JOIN companies 解析，仅 kind=company 有值
  domain?: string;
  net?: string;
  value?: string;
  source: "auto" | "agent" | "manual";
  reason?: string;
}

export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";

// 新增企业时提交的结构化资产范围规则。
export interface CompanyScopeRule {
  kind: CompanyScopeKind;
  value: string;
}

// 资产范围写入的结果。errors 是本次提交里不合法的行；warnings 是与本次提交无关、
// 但会让归属结果不符合预期的既有数据问题（如 ip 字段存了主机名的资产）。
export interface CompanyScopeMutation {
  added: number;
  skipped: number;
  invalid: number;
  errors?: string[];
  warnings?: string[];
}

// 公司资产范围规则的一条（归属唯一真值来源）。
export interface ScopeRow {
  id: number;
  company_id: number;
  kind: CompanyScopeKind;
  domain?: string; // kind=domain 时有值
  net?: string; // kind=ip|cidr 时有值
  value?: string; // kind=icp|keyword 时可能由后端直接返回
  raw: string; // 原始用户输入，用于显示和回填
  reason?: string;
}

// 企业：type=company 的资产节点 + 图标 + 资产计数 + 资产范围规则。
export interface Company {
  id: number;
  name: string;
  logo?: string; // 远程图标 URL；空则前端用名称首字母
  asset_count: number;
  scope?: ScopeRow[];
}

// ---- Exploration graph (per task) ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "checkpoint" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers";

export interface TaskNode {
  id: string;
  type: ExploreKind;
  payload?: string;
  priority: number; // 0..10
  state: string; // GoalState | IntentState | FindingState | HintState
  origin: string;
  ts: string;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string; // 意图假删除(state='deleted')时的删除原因
  terminal_reason?: string; // Watchdog 终止/周期预算结束的原因
}

// 播报板一页:按创建顺序分页的节点 + 这一页涉及的边 + 边另一端的节点(refs,按 id 索引),
// 这样每条播报都能说清「从哪来、产出了什么」,而不用把整张图拉下来。
export interface ExplorationNodePage {
  items: TaskNode[];
  total: number;
  page: number;
  size: number;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  // 节点 id → 该节点锚定的资产(播报板展开时顺带展示,含本页节点与其邻居)。
  assets: Record<string, FindingAsset[]>;
}

export interface ExplorationNodeQuery {
  page?: number;
  size?: number;
  kinds?: ExploreKind[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
}

// 目标管理卡片用的目标(后端已把 payload 解析为 text/vulnclass)。
export interface TaskGoal {
  id: string;
  text: string;
  vulnclass?: string;
  state: string; // GoalState
  origin?: string;
  ts: string;
}

// 约束管理卡片用的操作约束(allow=允许 / deny=禁止)。
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint {
  id: string;
  kind: ConstraintKind;
  text: string;
  origin?: string;
  ts?: string;
}

export interface TaskPolicyChange {
  id: number;
  task_id: number;
  kind: string;
  operator: string;
  reason: string;
  before: string[];
  after: string[];
  created_at: string;
}

export type ProgramAction =
  | "read"
  | "write"
  | "auth"
  | "pivot"
  | "intrusive"
  | "script"
  | "mcp"
  | "persistence"
  | "exfil";

// 任务执行策略：范围、动作类别、审批、时间窗与并发上限。这个对象会随任务
// 详情返回，界面上可修改；空数组表示该维度不额外限制。
export interface ProgramProfile {
  platform?: string;
  handle?: string;
  scope?: string[];
  excluded?: string[];
  sensitive_targets?: string[];
  services?: string[];
  allowed_actions?: ProgramAction[];
  approval_required?: ProgramAction[];
  emergency_contact?: string;
  rps?: number;
  window_start?: string;
  window_end?: string;
  max_concurrency?: number;
  x_bug_bounty?: boolean;
  scope_mode?: "inherit" | "open" | "fail_closed";
  dry_run?: boolean;
}

export interface ProgramEnforcement {
  status: "enforced" | "partial" | "unavailable" | string;
  controls?: string[];
  note?: string;
}

export type TaskChannelKind = "bridge_file" | "pivot" | "listener" | "process" | "account";
export type TaskChannelState =
  | "live"
  | "local_closed"
  | "pending"
  | "active"
  | "verified"
  | "capability_unverified"
  | "degraded"
  | "expired"
  | "closed"
  | "cleanup_required"
  | "cleaned";

// 清理台账条目：目标侧会话、文件、账号与本地通道。表内不保存令牌或明文秘密。
export interface TaskChannel {
  id: number;
  task_id: number;
  kind: TaskChannelKind;
  name: string;
  state: TaskChannelState;
  location: string;
  expires_at?: string;
  last_verified_at?: string;
  capabilities: string[];
  cleanup_required: boolean;
  cleanup_note: string;
  owner?: string;
  cleanup_blocked_reason?: string;
  credential_id?: number;
  created_at: string;
  updated_at: string;
}

export interface TaskChannelSummary {
  total: number;
  active: number;
  verified: number;
  capability_unverified: number;
  expired: number;
  closed: number;
  cleanup_required: number;
  cleaned: number;
}

export interface TaskChannelsResponse {
  summary: TaskChannelSummary;
  items: TaskChannel[];
  total: number;
}

// ---- Findings ----
export type Severity = "critical" | "high" | "medium" | "low";

// 漏洞处置状态:待处理 / 处理中 / 已确认 / 已处理 / 已修复 / 误报 / 忽略 / 重复 / 风险接受。
export type FindingStatus =
  | "pending"
  | "in_progress"
  | "confirmed"
  | "resolved"
  | "fixed"
  | "false_positive"
  | "ignored"
  | "duplicate"
  | "risk_accepted";

// FindingAsset 是一个漏洞绑定的资产(已在后端预渲染 label)。
export interface FindingAsset {
  id: string;
  type: string;
  label: string;
}

// ReproductionStep 是 report_finding 保存的一步复现记录；evidence_status 由服务端
// 根据 traffic_id 是否能归属当前任务或直接来源任务确定。
export interface ReproductionStep {
  request?: string;
  response?: string;
  expected?: string;
  proves?: string;
  evidence_refs?: string[];
  traffic_id?: string;
  evidence_status?: "verified" | "unverified" | string;
}

export interface Reproduction {
  entry_point?: string;
  prerequisites?: string[];
  steps?: ReproductionStep[];
  provenance?: string;
}

export interface Finding {
  traffic_count?: number;
  evidence_version?: number;
  report_evidence_version?: number;
  report_stale?: boolean;
  id: string;
  finding_id?: string; // 独立 findings 表的行 id,状态更新的句柄(任务内旧节点可能缺失)
  case_id?: string; // 同根因归组 id;缺省=历史/未归组
  case_merge_blocked?: boolean; // 人工移出根因后阻止自动归并
  vulnclass: string;
  name?: string; // 漏洞名称;为空时展示回退到 vulnclass
  severity: Severity;
  status: FindingStatus;
  // triage_state 是自动分诊结论(confirmed/verifying/rejected),与人工处置 status 分开。
  triage_state?: "confirmed" | "verifying" | "rejected" | "stale" | string;
  triage_refs?: string[];
  triage_reason?: string;
  summary: string;
  evidence: string;
  report?: string; // 详细报告(Markdown);仅详情接口返回,列表为空
  reproduction?: Reproduction; // 结构化复现；旧数据缺省
  reproduction_status?: "complete" | "incomplete" | string;
  intent_id?: string;
  param_id?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAsset[];
  ts: string;
}

// FindingsPage 是发现列表的服务端分页响应。
export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingGroup {
  task_id: string | number | null;
  task_name?: string; // 可选任务名称;空/缺省=未命名
  task_description: string;
  task_status: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingGroupsPage {
  items: FindingGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

export interface FindingDeepenResponse {
  task_id: string;
  intent_id: string;
  state: IntentState;
  queued: boolean;
}

// FindingStats 是发现全表聚合(统计卡 + 漏洞类型下拉),服务端计算,不受分页影响。
export interface FindingStats {
  total: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
}

// FindingTaskOption 是发现页「按任务」筛选下拉的一项:有漏洞的任务(描述为空表示任务已删除,
// 前端回退展示 id)及其漏洞条数。
export interface FindingTaskOption {
  id: string | number;
  name?: string; // 可选任务名称;空/缺省=未命名
  description: string;
  count: number;
}

// FindingQuery 是发现列表分页/筛选/排序参数。
export interface FindingQuery {
  page: number;
  pageSize: number;
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  vulnclass?: string;
  task?: string; // 任务 id;"all"/空 = 不按任务筛选
  query?: string;
  sort?: "severity" | "time";
  // 资产树节点 key;选中一个节点 = 选中它的整棵子树。空 = 不按资产筛选。
  assetScope?: string;
  // 根因桶:case id 或 ungrouped;空 = 不按根因筛选。
  caseId?: string;
}

export interface FindingCaseGroup {
  key: string;
  case_id?: string;
  vulnclass: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  report_version?: number;
  report_status?: string;
  items: Finding[];
}

// FindingCaseReport 是根因组的统一报告与复核状态，和成员原始 finding 报告分开保存。
export interface FindingCaseReport {
  case_id: number;
  task_id: number;
  report: string;
  version: number;
  status: "draft" | "in_review" | "completed" | string;
  conclusion: string;
  operator: string;
  reason: string;
  created_at: string;
  updated_at: string;
}

// FindingCase 是一个任务的根因归并记录。成员发现仍保留各自的行、证据与复现，
// 合并只改 findings.case_id。
export interface FindingCase {
  id: number;
  task_id: number;
  root_cause_key: string;
  vulnclass: string;
  created_at: string;
  updated_at: string;
  findings?: Finding[];
  report?: FindingCaseReport | null;
}

// ---- Findings by asset (资产视图) ----
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";

// FindingAssetNode 是资产树的一个节点。key 形如 a:<id>(资产)、c:<id>(企业)、
// r:<domain>(库里没有资产行的根域名)、__none__(未关联资产)。
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: FindingAssetKind;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number; // 直接挂在该资产上的发现数
  total: number; // 含子孙、按发现去重
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

// FINDING_UNASSIGNED_ASSET 与后端 db.FindingUnassignedAsset 对应。
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity / sessions ----
export type ActivityKind =
  | "tool_use"
  | "tool_result"
  | "text"
  | "thinking"
  | "result"
  | "user"
  | "intent" // LLM-generated exploration objective leading a worker session (UI-synthesized)
  | "round" // planner round boundary marker (engine-emitted)
  | "usage" // live cumulative token usage (per model turn); not rendered
  | "llm_switch" // automatic/manual task-level LLM switch
  | "llm_failover" // task-level provider switch / chain exhaustion audit event
  | "intercept_request" // user-approval request from the intercept layer
  | "watchdog_pressure" // Fast Path injected the 8-minute pressure prompt
  | "watchdog_cycle" // a worker's cycle advanced or a request was generated
  | "watchdog_report" // Slow Path judgment summary and evidence
  | "watchdog_ask" // a user decision card is open
  | "watchdog_unavailable" // Watchdog Agent is unavailable; its queue is retained
  | "watchdog_decision" // the user's choice on a decision card
  | "watchdog_terminated" // Fast Path terminated one worker
  | "watchdog_run_finished" // a run ended and its control-plane leftovers were closed
  | "peer_request" // a worker asked another worker for a resource
  | "peer_answer" // the receiver answered / confirmed a release
  | "peer_cancel" // the requester cancelled; carries status cancelled
  | "peer_request_expired" // the request or one side's run ended
  | "peer_arbitration" // Watchdog judged a stuck peer request
  | "peer_arbitration_failed" // the arbitration run failed; no resource action
  | "provider_error"; // final provider failure after the task model chain gave up

// ChatAttachment 是一次上传的文件:path 相对该会话/任务工作目录(即 agent 的 CWD)。
export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string; // 绝对路径(scope=staging 暂存上传时返回;建任务前把它写进描述)
}

export interface Activity {
  seq: number;
  intent_id?: string;
  worker: string; // session owner: planner | mainagent | work#1 ...
  ts: string;
  kind: ActivityKind;
  tool?: string;
  tool_use_id?: string;
  is_error?: boolean;
  summary: string;
  detail?: string;
  metadata?: {
    llm_transition?: LLMTransition;
    watchdog?: WatchdogActivityMeta;
    peer?: PeerActivityMeta;
  };
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number; // main-agent conversation segment (present only on worker="mainagent" rows)
  // token usage (present only on kind='result')
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

// WatchdogActivityMeta is the structured payload attached to watchdog_* and
// provider_error activities. It is intentionally small: the summary/detail carry
// the human-readable text, this only drives the card fields.
export interface WatchdogActivityMeta {
  classification?: string; // continue | terminate | ask_user | provider_error
  cycle_no?: number;
  state?: string; // stopped | exhausted | blocked | answer value
  reason?: string;
  last_output_at?: string;
  phase?: string;
  facts?: number;
  assets?: number;
  findings?: number;
  request_id?: number;
  alert_count?: number;
  provider_kind?: string;
  evidence?: string[];
}

// PeerActivityMeta is attached to peer_* activities: worker-to-worker resource
// requests and Watchdog arbitration. State lives in Engine memory; this is the
// durable audit card.
export interface PeerActivityMeta {
  request_id?: string;
  from_intent_id?: number;
  to_intent_id?: number;
  from_worker?: string;
  to_worker?: string;
  request_type?: string; // release_container_slot | request_container_slot
  status?: string; // pending | delivered | accepted | rejected | released | cancelled | expired
  reason?: string;
  answer?: string;
  decision?: string; // keep | release | terminate | requested | stale | failed
  cooldown_sec?: number;
  upgrade_sec?: number;
}

export interface WatchdogRun {
  task_id: string;
  intent_id: number;
  run_id: string;
  worker_name: string;
  phase: string; // idle | llm | tool | approval | paused | settling
  phase_started_at?: string;
  heartbeat_at?: string;
  last_event_at?: string;
  last_output_at?: string;
  cycle_start?: string;
  cycle_no: number;
  pressure_sent: boolean;
  slow_path_state: string; // none | queued | running | done | failed | stale
  decision_state: string; // none | open | answered | expired
  state: string;
  tool?: string;
  facts: number;
  assets: number;
  findings: number;
  provider_error?: string;
  slow_path_class?: string;
  slow_path_summary?: string;
  max_auto_cycles?: number;
  auto_cycles_used?: number;
  auto_cycles_remaining?: number;
}

// WatchdogRequest is one system-audit card. watchdog_ask carries the user
// decision fields; watchdog_unavailable carries only the queue aggregates.
export interface WatchdogRequest {
  id: number;
  task_id: string;
  intent_id?: number;
  run_id?: string;
  cycle_no: number;
  kind: "watchdog_ask" | "watchdog_unavailable";
  status: "open" | "answered" | "expired" | "superseded" | "cancelled";
  question: string;
  evidence?: Record<string, unknown>;
  options?: string[];
  answer?: string;
  answer_reason?: string;
  answered_at?: string;
  deadline_at?: string;
  hard_deadline_at?: string;
  default_rule?: "c0_continue" | "c1_plus_terminate";
  alert_count?: number;
  first_alert_at?: string;
  last_alert_at?: string;
  auto_retry_sec?: number;
  next_retry_at?: string;
  attempts?: number;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface LLMAuditProfile {
  id: number;
  name: string;
  format: string;
  model: string;
}

export interface LLMTransition {
  mode: "automatic" | "manual" | "exhausted";
  reason: string;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface TaskLLMResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "task_chain" | "agent_binding" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
}

export interface TaskLLMResolutions {
  mainagent: TaskLLMResolution;
  planner: TaskLLMResolution;
  worker: TaskLLMResolution;
}

// ---- Agent triggers (P3 调度，仅自定义 agent) ----
export interface AgentTrigger {
  id: number;
  agent_key: string;
  enabled: boolean;
  interval_sec: number; // 定时:每 N 秒(0=不定时)
  on_finding: boolean; // 任意任务发现 finding 时触发
  on_goal_met: boolean; // 任意任务达成目标时触发
  on_task_timeout: boolean; // 任意任务超时时触发
  on_tool_call: boolean; // 选中工具被调用(执行完成)时触发
  on_task_create: boolean; // 任意任务被创建时触发
  interval_message: string; // 各触发条件的独立用户消息
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[]; // on_tool_call 选中的工具 key(至少一个)
  last_fire?: string;
}

// ---- Conversations (chat page) ----
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: "pending" | "running";
}

export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  verdict: "" | "reproduced" | "fixed" | "inconclusive";
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Conversation {
  id: number;
  running?: boolean; // live server state, returned with the conversation list
  agent_key: string;
  title: string;
  llm_profile_id?: number;
  pinned?: boolean;
  pinned_at?: string | null;
  created_at: string;
  updated_at: string;
}

// ---- Backend logs (/logs page) ----
export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; present for DB-persisted lines
  ts: string;
  level: "info" | "warn" | "error";
  tag: string;
  text: string;
}

export type SessionRole = "mainagent" | "planner" | "worker" | "system";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";

// Daily token aggregate bucket (GET /api/tokens/daily).
export interface DailyTokenBucket {
  date: string; // "YYYY-MM-DD"
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Per-worker token usage (GET /api/exploration/tokens).
export interface TokenUsage {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsage {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface BatchControlItem {
  id: string;
  ok: boolean;
  status?: string;
  queued?: boolean;
  error?: string;
}

export interface TaskCleanupItem {
  kind: string;
  name: string;
  state: string;
  location?: string;
  cleanup_note?: string;
  owner?: string;
  cleanup_blocked_reason?: string;
}

export interface TaskControlResult {
  id: string;
  paused?: boolean;
  queued?: boolean;
  status: string;
  finish_reason?: string;
  emergency_stopped?: boolean;
  restart_protected?: boolean;
  cleanup?: TaskCleanupItem[];
  cleanup_incomplete?: boolean;
  cleanup_error?: string;
  stop_error?: string; // 停止已生效，但至少一个持久化/清单/审计步骤失败
}

export interface TaskCleanupResponse {
  cleanup: TaskCleanupItem[];
  cleanup_incomplete?: boolean;
  cleanup_error?: string;
}

// 批量改分类的逐任务结果。失败只可能是任务已被删除，分类本身的写入是原子的。
export interface BatchCategoryItem {
  id: string;
  ok: boolean;
  error?: string;
}

// Whole-task (all agents) token aggregate.
export interface TokenTotal {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Global per-profile token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// One (profile, UTC day) token bucket for the dashboard's daily chart (new source).
export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

// Response of GET /api/tokens/usage — the dashboard's "new" (llm_usage) token view.
export interface UsageStats {
  by_profile: ProfileUsage[];
  daily: ProfileDayUsage[];
}

// Per-model token usage for one task (GET /api/llm/records/by-model), from the
// always-on llm_usage metering ledger. calls = number of LLM calls on this model.
export interface ModelTokenStat {
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface Session {
  id: string;
  role: SessionRole;
  title: string;
  status: SessionStatus;
  live: boolean;
  last_activity: string;
  intent_id?: string;
  source_task_id?: string;
  inherited?: boolean;
  seg?: number; // main-agent session: which conversation segment (0 = original)
}

// ---- Security ----
export interface AuditEntry {
  ts: string;
  tool: string;
  action: "allow" | "block";
  reason?: string;
  command?: string;
}

export interface Audit {
  entries?: AuditEntry[];
  attributions?: Record<string, number>;
}

// ---- Traffic ----
export interface TrafficExchange {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
}

export interface TrafficResp {
  enabled: boolean;
  proxy?: string;
  count?: number; // global total (unfiltered)
  total?: number; // rows matching the current filter (for pagination)
  page?: number;
  size?: number;
  exchanges?: TrafficExchange[];
}

// Full raw request/response of one exchange (lazy-loaded on row select).
export interface TrafficDetail {
  req: string;
  resp: string;
}

// One distinct recorded host with its exchange count (target picker).
export interface TrafficHost {
  host: string;
  count: number;
}

// ---- App settings (runtime toggles) ----
export interface Settings {
  traffic_capture: boolean;
  agent_traffic_binding: boolean; // Agent 自动绑定流量证据，默认关闭；不影响人工绑定
  llm_record: boolean; // LLM 录制开关（默认关）；关闭时不记录任何 LLM 调用
  // Web search. brave_key_set / tavily_key_set reflect whether a key is stored
  // (the values are never returned). On PUT, send the corresponding field to set/clear.
  web_search_enabled: boolean;
  web_search_backend: string; // "ddgs" | "brave-free" | "tavily" | "deepseek"
  brave_key_set: boolean;
  tavily_key_set: boolean;
  // write-only: only sent on PUT to store/clear the key.
  brave_search_api_key?: string;
  tavily_search_api_key?: string;
  // 独立出口代理(http/https/socks5)，用于访问搜索端点；与记录流量的 MITM 代理无关。空=直连。
  web_search_proxy?: string;
  // 全局出口代理(http/https/socks5，可带 user:pass)，所有目标流量走它。开启流量捕获时作为
  // MITM 上游；关闭捕获时直接注入 agent 的 bash/WebFetch。空=直连。
  global_proxy?: string;
  python_interpreter?: string; // 自定义脚本工具的 python 解释器路径(空=运行时检测)
  workers?: number; // 并发工作 agent 数(默认3)；对之后启动的任务生效
  // 任务并发上限:同时「运行中」的任务数上限。关闭=不限;开启后新建任务超限则排队,有空位自动启动。
  task_concurrency_enabled?: boolean; // 默认 false
  task_concurrency_limit?: number; // 开启后默认 5
  // 任务级等效成本上限(默认关)。开启后引擎按 llm_usage 账本折算
  // 未缓存输入 + 0.1×缓存读 + 4×输出，达到上限即停止领取新意图并暂停任务。
  task_cost_cap_enabled?: boolean; // 默认 false
  task_cost_cap_tokens?: number; // 等效成本 token 上限
  // LLM 轮询(故障转移)。默认关；开启后「未指定模型」的 agent 在当前配置不可用
  // （余额不足/key 失效/限流/服务异常）时自动切到下一个配置。
  llm_pool_enabled?: boolean; // 默认 false
  // 绑定了指定配置的 agent/任务失败时是否也转入轮询链。默认 false = 绑定即独占。
  llm_pool_bind_fallback?: boolean;
  // 操作约束注入范围(默认都开):把任务的 allow/deny 约束拼进对应 agent 的系统提示。
  constraints_inject_planner?: boolean;
  constraints_inject_worker?: boolean;
  // 实验功能:noa 模型驱动上下文压缩(默认关)。开启后平台接入的四类 agent(planner/
  // worker/主 agent/对话)由 noa 接管上下文压缩,取代内置 compaction;每 run 读一次,对
  // 之后启动的 run 生效。
  noa_compaction?: boolean;
  // ---- 漏洞 IM 推送（渠道本身是独立资源，见 /api/notify/*，这里只有三项全局配置）----
  notify_enabled?: boolean; // 推送总开关，默认开；用于维护期一键止血
  notify_public_base_url?: string; // 漏洞详情回链的外部访问地址；空=消息不带回链
  notify_digest_interval_min?: number; // 汇总模式周期（分钟），默认 30
  // ---- 运行看护（Watchdog）----
  watchdog_enabled?: boolean; // 生产默认关；打开后启用 8/10/20 分钟规则与 Slow Path
  watchdog_pressure_after_sec?: number; // 当前周期内的压力提示
  watchdog_pressure_prompt?: string; // 压力提示注入 Worker 的提示词
  watchdog_slow_path_after_sec?: number; // 当前周期内的慢速判断
  watchdog_max_auto_cycles?: number; // 自主放行周期数 1..4，默认 2
  watchdog_agent_key?: string; // 慢速判断使用的 Agent key，默认 watchdog
  watchdog_agent_retry_sec?: number; // Agent 不可用后的自动重试间隔，默认 300
  worker_run_seconds?: number; // 只读回显：Worker Agent 的 run_seconds（唯一周期来源）
}

// ---- 代理池 ----
export type ProxyPoolHealth = "healthy" | "unhealthy-cooling" | "unknown";

export interface ProxyPoolEntry {
  id: number;
  name: string;
  url: string; // 掩码后的地址
  enabled: boolean;
  health: ProxyPoolHealth;
  last_checked_at: number;
  latency_ms: number;
  exit_ip: string;
  consecutive_failures: number;
  last_error: string;
  cooldown_until?: number;
  created_at: number;
  updated_at: number;
}

export interface ProxyPoolSettings {
  probe_url: string;
  rotate_timed_enabled: boolean;
  rotate_interval_seconds: number;
  rotate_on_failure: boolean;
  rotate_strategy: "sequential" | "random";
  health_fail_threshold: number;
  health_cooldown_seconds: number;
  health_check_interval_seconds: number;
}

export interface ProxyPoolSwitch {
  at: number;
  reason: string;
  from_id?: number;
  from_name?: string;
  to_id?: number;
  to_name?: string;
  to_url?: string;
  detail?: string;
}

export interface ProxyPoolPayload {
  entries: ProxyPoolEntry[];
  active_id: number;
  settings: ProxyPoolSettings;
  switches: ProxyPoolSwitch[];
  effective_proxy: string;
  fallback_proxy: string;
  global_proxy: string;
  status: string;
  available_count: number;
  paused_task_ids: string[];
}

export interface ProxyPoolImportResult {
  index: number;
  name?: string;
  ok: boolean;
  id?: number;
  error?: string;
}

export interface ProxyPoolTestResult {
  ok: boolean;
  latency_ms: number;
  exit_ip: string;
  error?: string;
  health?: ProxyPoolHealth;
  entry?: ProxyPoolEntry;
}

export interface ProxyPoolEntryInput {
  name?: string;
  url: string;
  enabled?: boolean;
}

// ---- 漏洞 IM 推送 ----

// NotificationFilter 是渠道的过滤条件，字段全部可选，缺省即不过滤。
// 后端对所有字段都不加校验：配置畸形时按「命中」处理（宁可多推不可漏推）。
export interface NotificationFilter {
  min_severity?: string; // "" | low | medium | high | critical
  task_ids?: number[]; // 空=不限；非空则要求与漏洞所属任务有交集
  asset_ids?: number[]; // 空=不限；非空则要求与漏洞锚定资产有交集
  vulnclass_include?: string[]; // 空=全收；非空则要求漏洞类型命中任一关键词（大小写不敏感子串）
  vulnclass_exclude?: string[]; // 命中任一关键词即排除（排除优先于包含）
  on_status_change?: boolean; // 是否也接收漏洞处置状态变更事件
}

// NotificationChannel 是一个渠道实例。config 的字段随 kind 而异，
// 且凭据字段在读取时被替换成 "__masked__" 开头的掩码值——原样回传即表示「不改」。
export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  mode: "realtime" | "digest";
  config: Record<string, unknown>;
  filter: NotificationFilter;
  rate_per_min: number;
  created_at: string;
  updated_at: string;
  // secret_keys 由后端按渠道类型给出，前端据此渲染密码框与「留空即不改」提示，
  // 不硬编码任何渠道知识。
  secret_keys: string[];
}

// NotificationKind 是 /api/notify/meta 返回的渠道类型元数据。
export interface NotificationKind {
  kind: string;
  default_rate_per_min: number;
  secret_keys: string[];
}

export interface NotificationMeta {
  kinds: NotificationKind[];
  enabled: boolean;
  public_base_url: string;
  digest_interval_min: string;
  defaults: { digest_interval_min: number };
  stats: {
    channels: number;
    channels_on: number;
    pending: number;
    failed: number;
    sent_today: number;
    backlog_age_ms: number;
  };
}

// NotificationDelivery 是一条投递记录，用于投递历史与失败重发。
export interface NotificationDelivery {
  id: number;
  finding_id: string;
  event_kind: string; // finding_created | finding_status_changed
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  state: "pending" | "sending" | "sent" | "failed" | "skipped";
  attempts: number;
  last_error: string;
  batch_id?: number;
  created_at: string;
  sent_at?: string;
  next_attempt_at: string;
  title: string;
  severity: string;
}

// ---- LLM config ----
export interface LLMProfile {
  id: string;
  name: string;
  format: "openai" | "anthropic" | "openai-responses";
  base_url?: string;
  proxy?: string;
  model: string;
  api_key_hint?: string;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k?: number;
  // 思考开关(thinking.type): ""=不发送(默认) | "disabled"=关闭 | "enabled"=开启
  thinking_type?: string;
  // 思考强度: ""=不发送(默认) | "low"/"medium"/"high"/"xhigh"/"max"
  reasoning_effort?: string;
  is_default: boolean;
  // 轮询顺位：越大越先被选中。激活配置恒为链首，与本值无关。
  priority?: number;
  // true = 不作为故障转移目标（仍可被 agent/任务显式绑定使用）。
  pool_exclude?: boolean;
  // true（默认）= 流式(SSE) | false = 真·非流式(stream:false，一次性返回)。
  streaming?: boolean;
  // 单次回复的输出上限(token)。0 = 不发送该字段，由服务端默认值决定。
  // 注意与 context_window_k 区分：后者是模型总容量，只在本地用于压缩阈值。
  max_tokens?: number;
  // 上限用哪个请求字段名，仅 format="openai" 有意义：
  // ""=max_tokens(默认) | "max_completion_tokens"(OpenAI 推理模型只认它)
  max_tokens_field?: string;
  // 自定义会话头名：非空时每次请求带该 HTTP 头，头值=当前会话/意图的 session id。
  // ""=不发送。用于按 session-id 头做提示缓存/粘性路由的网关。
  session_header_key?: string;
  // 本配置对重试的覆盖（建连/空响应/同 provider 安全窗口）。留空/全 0 = 跟随全局策略。
  retry?: LLMRetryOverride;
}

// ---- LLM 重试策略 ----
// 一层重试的两个旋钮。两者都是「0 = 未配置」：
//   attempts    0=用默认次数 | -1=关闭该层重试 | >0=重试次数
//   interval_ms 0=用默认的指数退避 | >0=改用这个固定毫秒间隔
export interface LLMRetryRule {
  attempts: number;
  interval_ms: number;
}

// 单个 LLM 配置能覆盖的三层（都是「跟着端点走」的重试）。
export interface LLMRetryOverride {
  connect: LLMRetryRule; // 建连重试：连接重置/超时/429/5xx，流开始前
  empty: LLMRetryRule; // 空响应重试：完成但没有任何内容（仅 openai 格式）
  stream: LLMRetryRule; // 同 provider 安全窗口重试：未交付输出前的断流重放
}

// 全局策略 = 上面三层的默认值 + 两层只有全局的：
//   breaker 轮询熔断（attempts=连续几次瞬时失败熔断，interval_ms=固定冷却时长）
//   intent  意图重跑（worker 以 model_error 收场后整条意图重跑）
export interface LLMRetryPolicy extends LLMRetryOverride {
  breaker: LLMRetryRule;
  intent: LLMRetryRule;
}

// ---- LLM 轮询（故障转移）----
// 一个配置在轮询链中的位置与健康状态。state:
//   ok       正常
//   degraded 有连续失败但未达熔断阈值
//   tripped  已熔断，冷却期内被跳过（cooldown_secs 为剩余秒数）
export interface LLMPoolMember {
  profile_id: string;
  name: string;
  model: string;
  format: string;
  priority: number;
  active: boolean; // 是否为当前激活配置（恒为链首）
  excluded: boolean; // pool_exclude：不参与轮询
  state: "ok" | "degraded" | "tripped";
  fails: number;
  trips: number;
  cooldown_secs: number;
  last_error?: string;
  last_at?: string;
}

export interface LLMPoolStatus {
  enabled: boolean;
  bind_fallback: boolean;
  chain: LLMPoolMember[];
}

// ---- Agents ----
export interface Agent {
  id: string;
  key: string; // 内置为 goals/planner/mainagent/worker；自定义为用户自定 key
  name: string;
  description?: string;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id?: number | null; // 绑定的 LLM 配置；null/absent = 跟随任务/会话/全局
  max_turns?: number; // 0 = 无限制
  run_seconds?: number; // worker 单次运行墙钟上限(秒)；0 = 无限制
  web_search?: boolean; // 是否启用网络搜索(受系统全局开关门控)
  interactive_shell?: boolean; // 是否启用交互式 shell(持久 PTY 会话工具族)
  // P3 触发后处理策略(仅自定义 agent 有意义)
  trigger_run_mode?: "serial" | "parallel"; // 串行排队 / 每次触发各自并发一个会话
  trigger_merge_mode?: "by_task" | "all" | "none"; // 仅 serial：同任务合并 / 全部合并 / 不合并
  trigger_max_parallel?: number; // 仅 parallel：每 agent 并发上限；0=不限
  // 绑定数量(仅列表接口返回)：可见 MCP / 可见 Skill / 绑定工具
  mcp_count?: number;
  skill_count?: number;
  tool_count?: number;
}

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface PromptVersion {
  version: number;
  ts: string;
  note: string;
  template_text: string;
}

export interface AgentDetail {
  agent: Agent;
  prompt: string;
  variables: PromptVar[];
  versions: PromptVersion[];
  visibility: { mcp: number[]; skill: string[] };
  // 可绑定的 LLM 配置候选(供「默认模型」下拉)；当前绑定见 agent.llm_profile_id
  llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[];
  wrapup_prompt?: string; // 已保存的收尾提示词(空=用内置默认)
  wrapup_default?: string; // 内置默认收尾提示词(占位/恢复默认)
  wrapup_max_turns?: number; // 已保存的收尾轮数(0=用内置默认)
  wrapup_max_turns_default?: number; // 内置默认收尾轮数(供 "0=默认N" 提示)
  // 任务级超时收尾词(仅 worker/planner，task_timeout_wrapup_supported=true 时才显示该分区)
  task_timeout_wrapup_supported?: boolean;
  task_timeout_wrapup_prompt?: string;
  task_timeout_wrapup_default?: string;
  task_timeout_wrapup_max_turns?: number;
  task_timeout_wrapup_max_turns_default?: number;
}

// ---- MCP ----
export interface MCPServer {
  id: number;
  name: string;
  transport: "stdio" | "http" | "sse";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  enabled: boolean;
  insecure?: boolean; // http: skip TLS cert verification (self-signed servers)
  tools?: string[]; // mcp_tools_cache (names only, for the count)
}

export interface MCPTool {
  name: string;
  description: string;
}

// ---- Skills ----
// Fields align with the agentskills.io open specification.
// description covers both "what the skill does" and "when to use it".
export interface SkillItem {
  name: string; // unique key = directory name
  description?: string; // required per spec; covers what + when to use
  license?: string; // optional: SPDX identifier or free text
  compatibility?: string; // optional: environment requirements
  mcps?: string[]; // MCP server names this skill unlocks on load
  files: string[]; // files in the skill directory
  // 调用统计（skill_usage 账本）。从未被调用过的 skill：calls=0、last_used 缺省。
  calls: number;
  tasks: number; // 加载过它的任务数（chat 会话不计入）
  usage_agents: string[]; // 加载过它的 agent key
  last_used?: string;
}

// SkillCall 是一次 Skill() 调用（单个 skill 的最近调用列表）。
export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number; // 0 = 非任务场景（对话会话）
  session_id: string;
  args_len: number;
}

// MissingSkill 是被点名但不存在的 skill —— "想用但没有"的缺口。
export interface MissingSkill {
  skill: string;
  calls: number;
  agents: string[];
  last_used?: string;
}

// ---- Tools (内置工具目录) ----
// key + handler live in Go; only these fields are page-editable. system tools lock
// the key and the parameter *structure* (name/type/required) — the per-param
// description/default and the agent binding are what move.
export interface Tool {
  key: string;
  system: boolean;
  description: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  schema: Record<string, any>; // full JSON-Schema (object with properties)
  agents: string[]; // bound agent keys
  enabled: boolean;
  kind?: "builtin" | "shell" | "command" | "script" | "http"; // 自定义工具类型
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  exec?: Record<string, any>; // 自定义工具执行规格(kind!=builtin)
  deferred?: boolean; // schema 延迟(SearchExtraTools/ExecuteExtraTool)
  calls?: number; // persistent runtime invocation count (older APIs may omit it)
}

// 宿主外部工具只读体检（GET /api/tools/health 的 external_tools 项）。
export interface ExternalToolHealth {
  name: string;
  category: string;
  phase: string;
  required: boolean;
  present: boolean;
  path?: string;
  version?: string;
  note?: string;
}

export interface ToolHealth {
  runtime_tools: number;
  catalog_tools: number;
  missing_runtime: string[];
  unseeded_runtime: string[];
  tool_error_kinds: Record<string, number>;
  tool_error_legacy_kinds: Record<string, number>;
  error_kind_note: string;
  external_tools: ExternalToolHealth[];
}

// ---- Stats ----
export interface Stats {
  assets: number;
  engine_mode: EngineMode;
  llm_configured: boolean;
  roe_enabled: boolean;
  findings_confirmed: number;
  active_task?: Partial<Task>;
}

// ---- Intercept Rules ----
export type InterceptAction = "allow" | "deny" | "ask";
export type InterceptMatchTarget = "tool_name" | "tool_input";
export type InterceptMatchType = "string" | "regex";

export interface InterceptRule {
  id: number;
  name: string;
  enabled: boolean;
  priority: number;
  match_target: InterceptMatchTarget;
  match_type: InterceptMatchType;
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
  tool_scope?: string[];
  created_at: string;
  updated_at: string;
}

// ---- Asset Intercept Rules（资产拦截：全局黑名单） ----
export type AssetInterceptKind =
  | "exact_domain"
  | "exact_ip"
  | "exact_url"
  | "fuzzy_domain"
  | "fuzzy_ip"
  | "fuzzy_url"
  | "cidr";

// action 仅用于任务级规则：block=拦截(禁止测试) allow=允许(白名单)。
export type AssetInterceptAction = "block" | "allow";

// 任务级资产拦截/允许规则的录入项（创建任务、任务详情编辑使用）。
export interface AssetInterceptRuleInput {
  action: AssetInterceptAction;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  enabled: boolean;
}

export interface AssetInterceptRule {
  id: number;
  enabled: boolean;
  action?: AssetInterceptAction; // 全局规则不带此字段（恒为拦截）；任务级规则区分 block/allow
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface InterceptPending {
  decision_source?: "rule" | "model" | "unknown" | "";
  id: number;
  rule_id?: number;
  conversation_id?: number;
  task_id?: string;
  agent_name: string;
  tool_name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool_input: Record<string, any>;
  status: "pending" | "allowed" | "denied" | "timeout";
  reason: string; // 规则 message 或模型判定理由(模型判定带 [模型] 前缀)
  decided_at?: string;
  created_at: string;
}

// JudgeConfig: 模型兜底审批(仅当没有任何拦截规则命中时由模型判断)的全局配置。
export interface JudgeConfig {
  enabled: boolean;
  profile_id: number; // 0 = 跟随激活/默认配置
  prompt: string; // 判定提示词;GET 未设置时后端回填内置模板全文
  timeout_seconds: number; // 模型调用超时
  fail_action: "allow" | "ask" | "deny"; // 模型出错/超时/不可解析时的回退
  ask_timeout_seconds: number; // 模型判 ask 转人工后的审批等待超时
  ask_timeout_action: "allow" | "deny"; // 审批超时后的默认动作
}

// JudgeUsage: 模型兜底审批(judge 通道)的累计 token 用量 + 近 N 天每日序列。
export interface JudgeDayUsage {
  date: string; // YYYY-MM-DD (UTC)
  calls: number;
  input_tokens: number;
  output_tokens: number;
}
export interface JudgeUsage {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  daily: JudgeDayUsage[];
}

export interface InterceptApprovalFilter {
  status?: InterceptPending["status"];
  decision_source?: "rule" | "model" | "unknown";
}

// InterceptApprovalRow enriches InterceptPending with conversation/task and rule context.
export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string; // "" if no linked conversation
  conv_agent_key: string; // "" if no linked conversation
  rule_name: string; // "" if rule was deleted
}

// ── 资产同步 (ScopeSentry 数据源) ──────────────────────────────────────────────
export interface SSProject {
  id: string; // MongoDB ObjectID — used as filter.project
  name: string;
  logo?: string;
  AssetCount?: number;
  tag?: string;
}

export interface SSTask {
  id: string;
  name: string; // used as filter.task
  status?: number;
  progress?: number;
  creatTime?: string;
  endTime?: string;
}

// ── 空间测绘候选 (CyberMap: FOFA / Shodan / Hunter / DayDayMap / Censys) ──────
export type CyberspaceSource = "fofa" | "shodan" | "hunter" | "daydaymap" | "censys";
export type CyberspaceCandidateKind = "subdomain" | "ip" | "service" | "related_ip";
export type CyberspaceCandidateStatus = "pending" | "auto_accepted" | "approved" | "rejected";

export interface CyberspaceCandidate {
  id: number;
  task_id: number;
  source: CyberspaceSource;
  target: string;
  kind: CyberspaceCandidateKind;
  root_domain: string;
  ip: string;
  port: number | null;
  service: string;
  ownership_evidence: Record<string, unknown>;
  dns_evidence: Record<string, unknown>;
  provider_updated_at?: string | null;
  observed_at: string;
  status: CyberspaceCandidateStatus;
  reason: string;
  created_at: string;
  updated_at: string;
  query_id?: number | null;
  provider_job_id?: string;
}

export interface CyberspaceCandidatePage {
  items: CyberspaceCandidate[];
  total: number;
  page: number;
  page_size: number;
}

export interface CyberspaceQueryUsage {
  queries: number;
  success: number;
  errors: number;
  timeouts: number;
  rate_limited: number;
  quota_exhausted: number;
  results: number;
  last_status?: string;
  last_error?: string;
  last_query_at?: string;
  last_duration_ms?: number;
  last_result_count?: number;
}

export interface CyberspaceQueryAttempt {
  id: number;
  task_id: number;
  provider: CyberspaceSource;
  query: string;
  page: number;
  page_size: number;
  status: "success" | "error" | "timeout" | "rate_limited" | "quota_exhausted";
  result_count: number;
  duration_ms: number;
  error: string;
  created_at: string;
  provider_job_id?: string;
  provider_request_id?: string;
}

export interface CyberspaceProvidersStatus {
  configured: boolean;
  base_url: string;
  providers: Record<CyberspaceSource, { configured: boolean; base_url: string }>;
  usage?: CyberspaceQueryUsage;
  recent_queries?: CyberspaceQueryAttempt[];
}

// ── 独立 CyberMap 空间测绘 agent ─────────────────────────────────────────────
export interface CyberMapEngineStatus {
  engine: CyberspaceSource;
  label: string;
  configured: boolean;
}

export interface CyberMapStandaloneStatus {
  configured: boolean;
  base_url: string;
  token_set?: boolean;
  timeout_seconds?: number;
  source?: "config" | "agent" | string;
  engines: CyberMapEngineStatus[];
}

export interface CyberMapExport {
  id: number;
  job_id: string;
  engine: CyberspaceSource;
  format: string;
  query: string;
  filename: string;
  status: string;
  record_count: number;
  error: string;
  created_at: string;
  updated_at: string;
}

// ConvTokenSummary — one conversation's token total (+ profile/date) for merging
// chat usage into the dashboard token stats. GET /api/tokens/conversations.
export interface ConvTokenSummary {
  llm_profile_id: number | null;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// ---- Command recording (Bash execution history) ----
export interface CommandRecord {
  id: number;
  exploration_id: number;
  worker: string;
  tool: string;
  command: string; // raw tool input (JSON)
  output: string;
  is_error: boolean;
  created_at: string;
}

// 单个工具的调用统计（/commands/stats）；errors 为其中失败的次数。
export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

// ---- LLM recording ----
export interface LLMRecordItem {
  id: number;
  ts: string;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error?: string;
}

export interface LLMRecordDetail extends LLMRecordItem {
  request_body: string;
  response_body: string;
  // provider 实际收发的 HTTP 原文：请求为 buildBody() 发出的完整 body（含工具
  // schema），响应为原始 SSE 帧。上面的 request_body/response_body 是归一化视图，
  // 丢弃了工具 schema 与 tool_use 块。旧记录为空。
  raw_request?: string;
  raw_response?: string;
}

// One distinct task with its LLM-record count (task picker on the records page).
export interface LLMTask {
  task_id: string;
  count: number;
}

// The exact JSON sent to the review model, retained for all model verdicts.
export interface InterceptReviewInput {
  version: number;
  background?: {
    // worker_summary is retained only for immutable v2/v3 snapshots.
    source: "user_message" | "worker_summary";
    text: string;
    truncated?: boolean;
  };
  // Version 1 snapshots are immutable and remain readable in historical audits.
  task?: {
    task_id: number;
    description: string;
    goal: string;
    constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[];
    truncated?: boolean;
  };
  working_directory?: string;
  worker_intent?: string;
  turn_input?: string;
  background_truncated?: boolean;
  // Legacy v1/v2 snapshots only; v3 never sends execution history.
  history?: {
    tool_use_id: string;
    tool: string;
    arguments_preview: string;
    result: string;
    status: "succeeded" | "failed";
    truncated?: boolean;
  }[];
  history_truncated?: boolean;
  correlation?: "exact" | "ambiguous" | "unavailable";
  tool_name: string;
  arguments: Record<string, unknown>;
}

// Immutable review snapshot plus separately recorded execution outcome.
export interface InterceptAudit {
  model_input?: InterceptReviewInput;
  model_input_digest?: string;
  run_id?: string;
  tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable";
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context:
    | { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[]
    | null;
  context_truncated?: boolean;
  captured_at: string;
  model_fallback?: boolean;
  initial_action: "allow" | "ask" | "deny";
  initial_reason: string;
  effective_action?: "allow" | "deny";
  decision_reason?: string;
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: string;
}
export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
}

export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef {
  traffic_id: string;
  role?: TrafficEvidenceRole;
  note?: string;
}
export interface TrafficEvidenceSnapshot {
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head?: string;
  resp_head?: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
}
export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: TrafficEvidenceRole;
  note: string;
  position: number;
  created_at: string;
  snapshot: TrafficEvidenceSnapshot;
}
export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}
export interface EvidenceBodyPreview {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}
export interface FindingTrafficDetail {
  binding: FindingTrafficBinding;
  request: EvidenceBodyPreview;
  response: EvidenceBodyPreview;
}

/** GET /api/update/check —— 当前版本与 GitHub 最新正式版的比较结果。 */
export interface UpdateCheck {
  /** 当前运行的版本；开发构建为 "dev" 或 git describe 的带后缀形式。 */
  current: string;
  /** 运行形态。docker 下换装只作用于容器可写层，重建容器会退回镜像版本。 */
  mode: "docker" | "binary";
  os: string;
  arch: string;
  repo: string;
  /** 是否存在可回滚的上一版本（artex.old）。 */
  has_backup: boolean;
  /** 本次启动时自更新自举的结论（换装失败 / 已回滚等），无事发生时为空。 */
  boot_notice?: string;
  rolled_back?: boolean;
  /** 查询 GitHub 失败时给出原因，此时下面的字段都不会有。 */
  error?: string;
  latest?: string;
  notes?: string;
  html_url?: string;
  published_at?: string;
  /** 当前平台对应的发布包名，以及该 Release 是否真的带了它。 */
  asset?: string;
  asset_available?: boolean;
  size?: number;
  has_update?: boolean;
  /** 双方版本号是否可比较；开发构建为 false，此时禁用一键更新。 */
  comparable?: boolean;
  /** comparable 为 false 时的说明。 */
  reason?: string;
}

/** /api/update/stream 推送的一条更新进度。 */
export interface UpdateProgress {
  phase: "idle" | "downloading" | "verifying" | "extracting" | "staged" | "failed";
  /** 仅下载阶段有意义（0-100）；其余阶段为 -1。 */
  percent: number;
  message: string;
  version?: string;
  error?: string;
}

// Original execution selected from an approval, never submitted to the reviewer.
export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}
