package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/pivot"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	pausedByProxyCode   = "paused_by_proxy"
	pausedByDefenseCode = "paused_by_defense"
)

var hostNameOnce = sync.OnceValues(os.Hostname)

func cachedHostName() string {
	h, _ := hostNameOnce()
	return h
}

func (m *Manager) httpExfilRecorder(taskID int64) func(feature, targetURL string) {
	if m == nil || taskID <= 0 {
		return nil
	}
	return func(feature, targetURL string) {
		if t, ok := m.Task(strconv.FormatInt(taskID, 10)); ok && t != nil && t.Guard != nil {
			t.Guard.RecordAudit("http_request", "warn", "出站请求包含本机特征 "+feature, targetURL)
		}
	}
}

var pgPortKVRe = regexp.MustCompile(`(?i)\bport\s*=\s*(\d{1,5})\b`)

func parsePGPort(dsn string) int {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return 5432
	}
	if u, err := url.Parse(dsn); err == nil && u.Port() != "" {
		if n, perr := strconv.Atoi(u.Port()); perr == nil && n > 0 && n <= 65535 {
			return n
		}
	}
	if m := pgPortKVRe.FindStringSubmatch(dsn); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 && n <= 65535 {
			return n
		}
	}
	return 5432
}

func parseListenPort(addr string) int {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return 0
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		if strings.HasPrefix(addr, ":") {
			portStr = strings.TrimPrefix(addr, ":")
		} else {
			return 0
		}
	}
	n, err := strconv.Atoi(portStr)
	if err != nil || n <= 0 || n > 65535 {
		return 0
	}
	return n
}

func parseProxyAuthTag(h http.Header) (taskID int64, pivotIndex int) {
	if h == nil {
		return 0, 0
	}
	raw := strings.TrimSpace(h.Get("Proxy-Authorization"))
	if raw == "" {
		return 0, 0
	}
	scheme, cred, ok := strings.Cut(raw, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return 0, 0
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred))
	if err != nil {
		return 0, 0
	}
	user, pass, ok := strings.Cut(string(dec), ":")
	if !ok || !strings.EqualFold(user, "artex") {
		return 0, 0
	}
	for _, part := range strings.Split(strings.TrimSpace(pass), "_") {
		if len(part) < 2 {
			continue
		}
		n, err := strconv.ParseInt(part[1:], 10, 64)
		if err != nil || n < 0 {
			return 0, 0
		}
		switch part[0] {
		case 't', 'T':
			taskID = n
		case 'p', 'P':
			pivotIndex = int(n)
		}
	}
	return taskID, pivotIndex
}

var descriptionSecretPatterns = []*regexp.Regexp{
	// Known credential field names plus explicit HTTP-style custom headers
	// (X-Auth-Token, X-CUSTOM_TOKEN, ...). The custom-header branch is
	// case-sensitive so ordinary lowercase metadata such as task_id is not
	// mistaken for a credential.
	regexp.MustCompile(`(?i)((?:authorization|bearer|cookie|api[_-]?key|access[_-]?token|secret|password|passwd|token)|(?-i:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|X-[A-Za-z0-9_-]+))\s*[:=：]\s*["']?([A-Za-z0-9][A-Za-z0-9._-]{7,})`),
	regexp.MustCompile(`凭据\s*[:：]?\s*([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})`),
}

// extractDescriptionSecrets 从任务描述中提取显式令牌，返回去重后的值。
func extractDescriptionSecrets(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			return
		}
		seen[value] = true
		out = append(out, value)
	}
	for _, match := range descriptionSecretPatterns[0].FindAllStringSubmatch(text, -1) {
		if len(match) > 2 {
			add(match[2])
		}
	}
	for _, match := range descriptionSecretPatterns[1].FindAllStringSubmatch(text, -1) {
		if len(match) > 1 {
			add(match[1])
		}
	}
	return out
}

func (m *Manager) rememberDescriptionSecrets(taskID int64, description string) {
	if m == nil || taskID <= 0 {
		return
	}
	found := extractDescriptionSecrets(description)
	if len(found) == 0 {
		return
	}
	m.secretMu.Lock()
	if m.descriptionSecrets == nil {
		m.descriptionSecrets = make(map[int64][]string)
	}
	existing := m.descriptionSecrets[taskID]
	seen := make(map[string]bool, len(existing)+len(found))
	for _, value := range existing {
		seen[value] = true
	}
	for _, value := range found {
		if !seen[value] {
			seen[value] = true
			existing = append(existing, value)
		}
	}
	m.descriptionSecrets[taskID] = existing
	m.invalidateSecretReplacerLocked()
	m.secretMu.Unlock()
	for _, value := range found {
		m.scheduleActivityRedaction(taskID, "desc:"+value, []pgdb.SecretReplacement{{
			Find: value, Replace: "[REDACTED]",
		}})
	}
}

func (m *Manager) rememberTaskSecret(taskID, credID int64, secret string) {
	if m == nil || taskID <= 0 || credID <= 0 {
		return
	}
	trimmed := strings.TrimSpace(secret)
	if len(trimmed) < 4 {
		return
	}
	m.secretMu.Lock()
	if m.knownSecrets == nil {
		m.knownSecrets = make(map[int64]map[int64]string)
	}
	if m.knownSecrets[taskID] == nil {
		m.knownSecrets[taskID] = make(map[int64]string)
	}
	m.knownSecrets[taskID][credID] = trimmed
	m.invalidateSecretReplacerLocked()
	m.secretMu.Unlock()
	m.scheduleActivityRedaction(taskID, fmt.Sprintf("cred:%d", credID), []pgdb.SecretReplacement{{
		Find: trimmed, Replace: fmt.Sprintf("credential:%d", credID),
	}})
}

type activityRedactionJob struct {
	taskID       int64
	key          string
	replacements []pgdb.SecretReplacement
	attempts     int
}

const (
	activityRedactionQueueSize = 128
	activityRedactionMaxRetry  = 5
)

func (m *Manager) ensureRedactionWorker() {
	m.redactionOnce.Do(func() {
		m.redactionQueue = make(chan activityRedactionJob, activityRedactionQueueSize)
		go m.redactionWorker()
	})
}

func (m *Manager) redactionWorker() {
	for job := range m.redactionQueue {
		if m.pg == nil {
			m.activityRedaction.Delete(job.key)
			continue
		}
		activityUpdated, activityErr := m.pg.RedactActivitySecrets(job.taskID, job.replacements)
		llmUpdated, llmErr := m.pg.RedactLLMRecordSecrets(job.taskID, job.replacements)
		if activityErr != nil || llmErr != nil {
			if activityErr != nil {
				log.Printf("[redaction] task %d 历史步骤清洗失败（第 %d 次）: %v", job.taskID, job.attempts+1, activityErr)
			}
			if llmErr != nil {
				log.Printf("[redaction] task %d LLM 记录清洗失败（第 %d 次）: %v", job.taskID, job.attempts+1, llmErr)
			}
			job.attempts++
			delay := time.Duration(1<<min(job.attempts, 5)) * time.Second
			if job.attempts > activityRedactionMaxRetry {
				delay = time.Minute
			}
			time.AfterFunc(delay, func() { m.enqueueRedactionJob(job) })
			continue
		}
		if activityUpdated > 0 || llmUpdated > 0 {
			log.Printf("[redaction] task %d 已清洗 %d 条历史步骤、%d 条 LLM 记录", job.taskID, activityUpdated, llmUpdated)
		}
	}
}

// enqueueRedactionJob keeps a job alive when the bounded queue is saturated.
// The dedupe key remains set until the job is accepted or retries are exhausted,
// so a queue spike can no longer silently drop a secret scrub.
func (m *Manager) enqueueRedactionJob(job activityRedactionJob) {
	m.ensureRedactionWorker()
	select {
	case m.redactionQueue <- job:
		return
	default:
	}
	if job.attempts >= activityRedactionMaxRetry {
		job.attempts++
		log.Printf("[redaction] task %d 历史步骤清洗队列持续拥塞，继续退避等待", job.taskID)
		time.AfterFunc(time.Minute, func() { m.enqueueRedactionJob(job) })
		return
	}
	log.Printf("[redaction] task %d 历史步骤清洗队列已满，第 %d 次重试入队", job.taskID, job.attempts+1)
	job.attempts++
	delay := time.Duration(job.attempts) * time.Second
	time.AfterFunc(delay, func() { m.enqueueRedactionJob(job) })
}

// scheduleActivityRedaction queues one bounded, idempotent scrub of a task's
// historical activity rows for a newly registered secret. The write path already
// redacts new rows; this catches rows written before the secret was known.
func (m *Manager) scheduleActivityRedaction(taskID int64, key string, replacements []pgdb.SecretReplacement) {
	if m == nil || m.pg == nil || taskID <= 0 || len(replacements) == 0 {
		return
	}
	dedupe := fmt.Sprintf("%d:%s", taskID, key)
	if _, loaded := m.activityRedaction.LoadOrStore(dedupe, true); loaded {
		return
	}
	m.enqueueRedactionJob(activityRedactionJob{taskID: taskID, key: dedupe, replacements: replacements})
}

func (m *Manager) forgetTaskSecret(taskID, credID int64) {
	if m == nil || taskID <= 0 || credID <= 0 {
		return
	}
	m.secretMu.Lock()
	if byCred := m.knownSecrets[taskID]; byCred != nil {
		delete(byCred, credID)
	}
	m.invalidateSecretReplacerLocked()
	m.secretMu.Unlock()
}

func (m *Manager) forgetTaskSecrets(taskID int64) {
	if m == nil || taskID <= 0 {
		return
	}
	m.secretMu.Lock()
	delete(m.knownSecrets, taskID)
	delete(m.secretsLoaded, taskID)
	delete(m.descriptionSecrets, taskID)
	m.invalidateSecretReplacerLocked()
	m.secretMu.Unlock()
}

func (m *Manager) ensureTaskSecretsLoaded(taskID int64) error {
	if m == nil || m.pg == nil || m.vault == nil || taskID <= 0 {
		return errors.New("脱敏所需的任务凭据存储不可用")
	}
	m.secretMu.RLock()
	loaded := m.secretsLoaded[taskID]
	m.secretMu.RUnlock()
	if loaded {
		return nil
	}
	return m.loadTaskSecrets(taskID)
}

// Archives always validate persisted credentials before publishing a copy.
func (m *Manager) loadTaskSecrets(taskID int64) error {
	if m == nil || m.pg == nil || m.vault == nil || taskID <= 0 {
		return errors.New("脱敏所需的任务凭据存储不可用")
	}
	items, err := m.pg.TaskCredentialCiphertexts(taskID)
	if err != nil {
		return errors.New("脱敏所需的任务凭据读取失败")
	}
	found := make(map[int64]string, len(items))
	for _, item := range items {
		plain, err := m.vault.Decrypt(taskID, item.Ciphertext)
		if err != nil {
			return fmt.Errorf("脱敏所需的任务凭据 #%d 无法解密", item.ID)
		}
		s := strings.TrimSpace(string(plain))
		if len(s) >= 4 {
			found[item.ID] = s
		}
	}
	m.secretMu.Lock()
	if m.knownSecrets == nil {
		m.knownSecrets = make(map[int64]map[int64]string)
	}
	if m.secretsLoaded == nil {
		m.secretsLoaded = make(map[int64]bool)
	}
	if m.knownSecrets[taskID] == nil {
		m.knownSecrets[taskID] = make(map[int64]string, len(found))
	}
	for id, val := range found {
		m.knownSecrets[taskID][id] = val
	}
	m.secretsLoaded[taskID] = true
	m.invalidateSecretReplacerLocked()
	m.secretMu.Unlock()
	for id, value := range found {
		m.scheduleActivityRedaction(taskID, fmt.Sprintf("cred:%d", id), []pgdb.SecretReplacement{{
			Find: value, Replace: fmt.Sprintf("credential:%d", id),
		}})
	}
	return nil
}

func (m *Manager) invalidateSecretReplacerLocked() {
	m.secretReplacer = nil
	m.secretReplacerReady = false
}

// buildSecretReplacerLocked merges credentials and description tokens into one
// longest-match replacer. Callers must hold secretMu for writing.
//
// Identical values prefer the description mask over a credential reference, and
// repeated credential values keep the smallest credential ID. Longer secrets
// come first so a credential that is a prefix of a description token cannot
// consume the token and leave its tail behind.
func (m *Manager) buildSecretReplacerLocked() *strings.Replacer {
	type entry struct {
		secret      string
		replacement string
	}
	descriptions := make(map[string]bool)
	for _, values := range m.descriptionSecrets {
		for _, value := range values {
			if value != "" {
				descriptions[value] = true
			}
		}
	}
	credentials := make(map[string]int64)
	for _, byCred := range m.knownSecrets {
		for credID, secret := range byCred {
			if secret == "" || descriptions[secret] {
				continue
			}
			if current, ok := credentials[secret]; !ok || credID < current {
				credentials[secret] = credID
			}
		}
	}
	entries := make([]entry, 0, len(descriptions)+len(credentials))
	for secret := range descriptions {
		entries = append(entries, entry{secret: secret, replacement: "[REDACTED]"})
	}
	for secret, credID := range credentials {
		entries = append(entries, entry{secret: secret, replacement: fmt.Sprintf("credential:%d", credID)})
	}
	if len(entries) == 0 {
		return nil
	}
	sort.Slice(entries, func(i, j int) bool {
		if len(entries[i].secret) != len(entries[j].secret) {
			return len(entries[i].secret) > len(entries[j].secret)
		}
		return entries[i].secret < entries[j].secret
	})
	pairs := make([]string, 0, len(entries)*2)
	for _, e := range entries {
		pairs = append(pairs, e.secret, e.replacement)
	}
	return strings.NewReplacer(pairs...)
}

func (m *Manager) redactKnownSecrets(text string) string {
	if m == nil || text == "" {
		return text
	}
	m.secretMu.RLock()
	ready, replacer := m.secretReplacerReady, m.secretReplacer
	m.secretMu.RUnlock()
	if !ready {
		m.secretMu.Lock()
		if !m.secretReplacerReady {
			m.secretReplacer = m.buildSecretReplacerLocked()
			m.secretReplacerReady = true
		}
		replacer = m.secretReplacer
		m.secretMu.Unlock()
	}
	if replacer == nil {
		return text
	}
	return replacer.Replace(text)
}

func (m *Manager) rawTrafficRecorder() agent.RawTrafficRecorder {
	if m == nil || m.traffic == nil {
		return nil
	}
	return m.traffic
}

func (m *Manager) trafficEvidenceReader() agent.TrafficEvidenceReader {
	if m == nil || m.traffic == nil {
		return nil
	}
	return m.traffic
}

func (m *Manager) httpResponseRecorder(_ int64) func(u *url.URL, status int, hdr http.Header, body []byte, pivot string) {
	return nil
}

func (m *Manager) buildPivotConfig(t *Task, taskID int64) pivot.Config {
	autoPivotScope := true
	pivotCloudMeta := false
	if t != nil {
		snap := t.lifecycleSnapshot()
		autoPivotScope = snap.AutoPivotScope
		pivotCloudMeta = snap.PivotCloudMetadata
	}
	if m != nil && m.pg != nil && taskID > 0 {
		// A newly-created manager has no live sessions. Active ledger rows are
		// therefore leftovers from a previous process or a closed task and must
		// not keep granting an observation scope.
		if _, err := m.pg.MarkTaskFootholdsLostExcept(taskID, nil, "跳板管理器未恢复对应会话"); err != nil {
			log.Printf("[egress] 清理僵尸立足点失败 task_id=%d: %v", taskID, err)
		}
	}
	creds := m.credService()
	idleTimeout := config.Load().PivotIdleTimeout()
	return pivot.Config{
		TaskID:             taskID,
		Guard:              m.egressGuard,
		AutoPivotScope:     autoPivotScope,
		PivotCloudMetadata: pivotCloudMeta,
		IdleTimeout:        idleTimeout,
		HostKeys:           m.pivotHostKeys,
		CredentialLoader: func(_ context.Context, credID int64) (pivot.Auth, error) {
			if creds == nil {
				return pivot.Auth{}, errors.New("凭据服务未初始化")
			}
			allowed, reason, err := creds.CheckBreaker(taskID, credID, time.Now())
			if err != nil {
				return pivot.Auth{}, err
			}
			if !allowed {
				return pivot.Auth{}, errors.New(reason)
			}
			secret, meta, err := creds.Decrypt(taskID, credID)
			if err != nil {
				return pivot.Auth{}, err
			}
			if meta != nil && meta.Kind == "ssh_key" {
				return pivot.Auth{PrivateKey: []byte(secret)}, nil
			}
			return pivot.Auth{Password: secret}, nil
		},
		OnDegraded: func(sess pivot.Session) {
			m.notifyPivotDegraded(taskID, sess)
		},
		OnClosed: func(name string, epoch int64, reason string) error {
			if m.pg == nil || taskID <= 0 {
				return nil
			}
			footholdState := "lost"
			channelState := "closed"
			if reason == pivot.CloseReasonIdleTimeout {
				footholdState = "expired"
				channelState = "expired"
			}
			note := "会话已关闭：" + reason
			var errs []error
			if _, err := m.pg.UpdateTaskFootholdState(taskID, name, epoch, footholdState, note); err != nil {
				errs = append(errs, errors.New("转发会话已关闭，但立足点状态写入失败"))
			}
			if _, err := m.pg.SetTaskChannelState(taskID, "pivot", name, channelState, note); err != nil {
				errs = append(errs, errors.New("转发会话已关闭，但通道状态写入失败"))
			}
			return errors.Join(errs...)
		},
	}
}

func (m *Manager) notifyPivotDegraded(taskID int64, sess pivot.Session) {
	if m == nil {
		return
	}
	if m.pg != nil && taskID > 0 && sess.Name != "" && !sess.StartedAt.IsZero() {
		if _, err := m.pg.UpdateTaskFootholdState(taskID, sess.Name, sess.StartedAt.UnixNano(), "degraded", "连续传输故障达到阈值"); err != nil {
			log.Printf("[pivot] task_id=%d session_id=%d: 立足点降级状态写入失败", taskID, sess.ID)
		}
	}
	m.degradedMu.RLock()
	fn := m.onPivotDegraded
	m.degradedMu.RUnlock()
	if fn != nil {
		fn(taskID, sess)
	}
}

func (m *Manager) refreshTaskPivotPolicy(taskID int64) {
	if m == nil || taskID <= 0 {
		return
	}
	t, ok := m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil {
		return
	}
	pm := t.PeekPivotManager()
	if pm == nil {
		return
	}
	snap := t.lifecycleSnapshot()
	pm.UpdateScope(snap.AutoPivotScope, snap.PivotCloudMetadata)
}

func (m *Manager) attachTaskRuntime(t *Task) {
	if m == nil || t == nil {
		return
	}
	t.dataDir = m.dir
	m.applyPersistedEmergencyStop(t)
	m.wireTaskAssetRules(t)
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	t.pivotCfgFn = func() pivot.Config {
		return m.buildPivotConfig(t, taskID)
	}
	if taskID > 0 && t.mutationLeaseRelease == nil {
		t.mutationLeaseRelease = func() { m.releaseTaskMutationLeases(taskID) }
	}
}

// mutationLeaseManagerFor returns the task-shared lease manager, creating it on
// first use. Different task ids always receive different managers.
func (m *Manager) mutationLeaseManagerFor(taskID int64) *agent.MutationLeaseManager {
	if m == nil || taskID <= 0 {
		return nil
	}
	m.leaseMu.Lock()
	defer m.leaseMu.Unlock()
	if m.mutationLeases == nil {
		m.mutationLeases = map[int64]*agent.MutationLeaseManager{}
	}
	mgr := m.mutationLeases[taskID]
	if mgr == nil {
		mgr = agent.NewMutationLeaseManager()
		m.mutationLeases[taskID] = mgr
	}
	return mgr
}

func (m *Manager) releaseTaskMutationLeases(taskID int64) {
	if m == nil || taskID <= 0 {
		return
	}
	m.leaseMu.Lock()
	mgr := m.mutationLeases[taskID]
	m.leaseMu.Unlock()
	if mgr != nil {
		mgr.ReleaseTask(taskID)
	}
}

func (m *Manager) forgetTaskMutationLeases(taskID int64) {
	if m == nil || taskID <= 0 {
		return
	}
	m.leaseMu.Lock()
	mgr := m.mutationLeases[taskID]
	delete(m.mutationLeases, taskID)
	m.leaseMu.Unlock()
	if mgr != nil {
		mgr.ReleaseTask(taskID)
	}
}

func (m *Manager) taskRuntimeFor(_ context.Context, taskID int64) agent.TaskRuntimeServices {
	if m == nil {
		return agent.TaskRuntimeServices{}
	}
	if taskID > 0 {
		if err := m.ensureTaskSecretsLoaded(taskID); err != nil {
			log.Printf("[redaction] task %d: %v", taskID, err)
		}
	}
	svc := agent.TaskRuntimeServices{
		Credentials:            m.credService(),
		Footholds:              m.footholdStore(),
		Ledgers:                m.pg,
		Channels:               m.pg,
		Progress:               m.pg,
		Models:                 m.pg,
		BusinessHealth:         m.pg,
		Egress:                 m.egressGuard,
		AuthLimiter:            m.authLimiter,
		RawTraffic:             m.rawTrafficRecorder(),
		TrafficEvidence:        m.trafficEvidenceReader(),
		Listeners:              m.listeners,
		OnHTTPExfil:            m.httpExfilRecorder(taskID),
		CredentialAttemptLimit: m.credentialPolicy.MaxAttemptsPerTarget,
		OpenIntentCap:          2 * m.Workers(),
		ServiceDefenses:        m.serviceDefenses,
		MutationLeases:         m.mutationLeaseManagerFor(taskID),
		EvidenceHealth:         m.pg.FindingEvidenceHealth,
		HostToolHealth:         hostToolHealthSummary,
		Sandbox:                sandboxOptionsForManager(m),
	}
	if t, ok := m.Task(strconv.FormatInt(taskID, 10)); ok && t != nil && t.Guard != nil {
		svc.GuardAttributions = t.Guard.Attributions
	}
	if taskID <= 0 {
		return svc
	}
	if t, ok := m.Task(strconv.FormatInt(taskID, 10)); ok && t != nil {
		snap := t.lifecycleSnapshot()
		svc.AutoPivotScope = snap.AutoPivotScope
		svc.PivotCloudMetadata = snap.PivotCloudMetadata
		svc.Engagement = agent.TaskEngagement{
			Type: t.EngagementType, ReadOnly: snap.ReadOnly,
			ReadOnlyReason: snap.ReadOnlyReason, Program: snap.ProgramProfile,
			// Every engagement, including benchmarks, must supply structured
			// reproduction for high/critical findings. A 2xx page or a flag alone
			// does not describe how the impact was reached.
			RequireReproduction: true,
		}
		svc.Pivots = t.PivotManager()
		if t.TimeoutSeconds > 0 {
			total := float64(t.TimeoutSeconds)
			svc.BudgetProgress = func(context.Context) (float64, float64) {
				snap := t.lifecycleSnapshot()
				if snap.FirstRunAt <= 0 {
					return 0, total
				}
				spent := float64(time.Now().Unix() - snap.FirstRunAt)
				if spent < 0 {
					spent = 0
				}
				return spent, total
			}
		}
	}
	return svc
}

func (m *Manager) resolvePivotUpstream(taskID, _ int64, pivotIndex int) (*url.URL, error) {
	if m == nil || taskID <= 0 || pivotIndex <= 0 {
		return nil, fmt.Errorf("无效跳板请求 task=%d pivot=%d", taskID, pivotIndex)
	}
	t, ok := m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil {
		return nil, fmt.Errorf("任务 %d 不存在", taskID)
	}
	pm := t.PeekPivotManager()
	if pm == nil {
		return nil, fmt.Errorf("任务 %d 未启用跳板管理器", taskID)
	}
	session := pm.GetByIndex(pivotIndex)
	if session == nil {
		return nil, fmt.Errorf("任务 %d 的跳板 #%d 不存在", taskID, pivotIndex)
	}
	if !session.IsHealthy() {
		return nil, fmt.Errorf("跳板 %s 当前不健康", session.Name)
	}
	return url.Parse(session.InternalProxyURL())
}

func (m *Manager) activePivotIndexForIntent(t *Task, intentID int64) int {
	if t == nil || intentID <= 0 || t.Store == nil {
		return 0
	}
	pm := t.PeekPivotManager()
	if pm == nil {
		return 0
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil || node == nil || len(node.Payload) == 0 {
		return 0
	}
	var p struct {
		Pivot     string `json:"pivot"`
		PivotName string `json:"pivot_name"`
	}
	if json.Unmarshal(node.Payload, &p) != nil {
		return 0
	}
	name := strings.TrimSpace(p.Pivot)
	if name == "" {
		name = strings.TrimSpace(p.PivotName)
	}
	if name == "" {
		return 0
	}
	for _, sess := range pm.List() {
		if sess.Name == name && sess.Healthy {
			return sess.Index
		}
	}
	return 0
}

type scopedTrafficTool struct {
	actool.CoreTool
	tr *traffic.Traffic
}

func (s *scopedTrafficTool) AcceptsRawInput() bool {
	if r, ok := s.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (s *scopedTrafficTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID > 0 {
		switch s.Name() {
		case "traffic_search":
			var a struct {
				TaskID int64 `json:"task_id"`
			}
			if json.Unmarshal(in, &a) == nil && a.TaskID != 0 && a.TaskID != ri.TaskID {
				return actool.Errorf("traffic_search 不能跨任务读取其他任务的流量"), nil
			}
		case "traffic_get":
			if s.tr != nil && s.tr.DB() != nil {
				var a struct {
					ID string `json:"id"`
				}
				if json.Unmarshal(in, &a) == nil && strings.TrimSpace(a.ID) != "" {
					var ownerTaskID int64
					err := s.tr.DB().QueryRow(`SELECT COALESCE(task_id, 0) FROM exchanges WHERE id=?`, strings.TrimSpace(a.ID)).Scan(&ownerTaskID)
					if err == nil && ownerTaskID > 0 && ownerTaskID != ri.TaskID {
						return actool.Errorf("流量记录属于其他任务，当前任务无权读取"), nil
					}
				}
			}
		}
	}
	return s.CoreTool.Call(ctx, in, tc)
}

func wrapHostTrafficTools(tr *traffic.Traffic, tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if t.Name() == "traffic_search" || t.Name() == "traffic_get" {
			out = append(out, &scopedTrafficTool{CoreTool: t, tr: tr})
		} else {
			out = append(out, t)
		}
	}
	return out
}

type untrustedToolWrapper struct {
	actool.CoreTool
}

func (u *untrustedToolWrapper) AcceptsRawInput() bool {
	if r, ok := u.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (u *untrustedToolWrapper) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	res, err := u.CoreTool.Call(ctx, in, tc)
	if err != nil || res.IsError {
		return res, err
	}
	name := u.Name()
	if name == "get_finding_traffic" {
		raw := strings.TrimSpace(res.Flatten())
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil {
			changed := false
			if head, ok := m["head"].(string); ok && head != "" && !strings.HasPrefix(head, "<UNTRUSTED_TOOL_OUTPUT") {
				m["head"] = agent.WrapUntrustedOutput("get_finding_traffic:head", head)
				changed = true
			}
			if bodyMap, ok := m["body"].(map[string]any); ok {
				binary, _ := bodyMap["binary"].(bool)
				if content, ok := bodyMap["content"].(string); ok && content != "" && !binary && !strings.HasPrefix(content, "<UNTRUSTED_TOOL_OUTPUT") {
					bodyMap["content"] = agent.WrapUntrustedOutput("get_finding_traffic:body", content)
					changed = true
				}
			}
			if changed {
				if enc, merr := json.Marshal(m); merr == nil {
					out := actool.Text(string(enc))
					out.Extra = res.Extra
					return out, nil
				}
			}
		}
		return res, nil
	}
	text := res.Flatten()
	if text == "" || strings.HasPrefix(text, "<UNTRUSTED_TOOL_OUTPUT") {
		return res, nil
	}
	framed := actool.Text(agent.WrapUntrustedOutput(name, text))
	framed.Extra = res.Extra
	return framed, nil
}

func isUntrustedOutputTool(name string) bool {
	switch name {
	case "traffic_get", "traffic_blob", "oast_poll", "WebFetch", "get_finding_traffic":
		return true
	}
	return strings.HasPrefix(name, "mcp__")
}

func wrapUntrustedHostTool(t actool.CoreTool) actool.CoreTool {
	if t == nil || !isUntrustedOutputTool(t.Name()) {
		return t
	}
	if _, already := t.(*untrustedToolWrapper); already {
		return t
	}
	return &untrustedToolWrapper{CoreTool: t}
}

func wrapUntrustedHostTools(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		out[i] = wrapUntrustedHostTool(t)
	}
	return out
}

func parseTriageEvidenceRef(raw string) (kind, id string, ok bool) {
	parsed, err := pgdb.ParseEvidenceRef(raw)
	if err != nil {
		return "", "", false
	}
	return parsed.Kind, parsed.ID, true
}

func (m *Manager) listenerReferenceResolvable(taskID, explorationID int64, id string) (bool, string) {
	if m == nil || strings.TrimSpace(id) == "" {
		return false, ""
	}
	name, seqStr, hasSep := strings.Cut(strings.TrimSpace(id), ":")
	seq, err := strconv.Atoi(strings.TrimSpace(seqStr))
	if !hasSep || strings.TrimSpace(name) == "" || err != nil || seq <= 0 {
		return false, ""
	}
	ref := fmt.Sprintf("listener:%s:%d", strings.TrimSpace(name), seq)
	if m.listeners != nil && taskID > 0 {
		if info, lerr := m.listeners.Sessions(taskID, strings.TrimSpace(name), 64); lerr == nil {
			for _, sess := range info.Sessions {
				if sess.Seq == seq || sess.Ref == ref {
					return true, sess.Preview
				}
			}
		}
	}
	if m.pg != nil && explorationID > 0 {
		rows, qerr := m.pg.Query(`SELECT COALESCE(summary,''), COALESCE(detail,'')
FROM activity
WHERE exploration_id=$1 AND kind='tool_result' AND is_error=false
  AND tool IN ('listener_sessions','listener_stop')
  AND (detail LIKE '%' || $2 || '%' OR summary LIKE '%' || $2 || '%')
ORDER BY id DESC LIMIT 5`, explorationID, ref)
		if qerr == nil {
			defer rows.Close()
			for rows.Next() {
				var sum, det string
				if rows.Scan(&sum, &det) == nil {
					if det != "" {
						return true, det
					}
					return true, sum
				}
			}
		}
	}
	return false, ""
}

func (m *Manager) dbReferenceOutputs(explorationID int64, dbID string) []string {
	if m == nil || m.pg == nil || explorationID <= 0 || strings.TrimSpace(dbID) == "" {
		return nil
	}
	ref := "db:" + strings.TrimSpace(dbID)
	rows, err := m.pg.Query(`SELECT COALESCE(summary,''), COALESCE(detail,'')
FROM activity
WHERE exploration_id=$1 AND kind='tool_result' AND is_error=false
  AND tool='db_inspect'
  AND (detail LIKE '%' || $2 || '%' OR summary LIKE '%' || $2 || '%')
ORDER BY id DESC LIMIT 20`, explorationID, ref)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var sum, det string
		if rows.Scan(&sum, &det) != nil {
			continue
		}
		if det != "" {
			out = append(out, det)
		} else if sum != "" {
			out = append(out, sum)
		}
	}
	return out
}

func defensePolicyFromConfig(p config.DefensePolicy) agent.ServiceDefensePolicy {
	return agent.ServiceDefensePolicy{RequestInterval: p.RequestInterval, PreflightTTL: p.PreflightTTL}
}

func newPausedByProxyCause(pivotName string) error {
	return agent.Causef(pausedByProxyCode, "跳板通道连续故障，暂停意图",
		"跳板 %s 连续传输故障达到阈值，暂停绑定该跳板的意图并保留检查点", pivotName)
}

func isPausedByProxyCause(err error) bool {
	var ac *agent.AbortCause
	return errors.As(err, &ac) && ac.Code == pausedByProxyCode
}

func isPausedByDefenseCause(err error) bool {
	var ac *agent.AbortCause
	return errors.As(err, &ac) && ac.Code == pausedByDefenseCode
}

// pauseIntentByDefense cancels only the current intent's run. The engine's
// settlement branch persists the paused state and the reason, so other intents
// on the same task keep running.
func (e *Engine) pauseIntentByDefense(taskID, intentID int64, reason string) error {
	if e == nil || intentID <= 0 {
		return nil
	}
	taskStr := strconv.FormatInt(taskID, 10)
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil || (taskID > 0 && run.taskID != taskStr) {
		return nil
	}
	run.cancel(agent.Causef(pausedByDefenseCode, "目标持续封禁，暂停意图", "%s", reason))
	return nil
}

func pauseIntentForDefense(store *pgdb.ExplorationStore, intentID int64, reason string) error {
	if store == nil {
		return errors.New("exploration store unavailable")
	}
	changed, err := store.PauseIntentByDefense(intentID, reason)
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: intent %d is no longer running", pgdb.ErrIntentStateConflict, intentID)
	}
	return nil
}

func pauseIntentByProxy(store *pgdb.ExplorationStore, intentID int64) error {
	if store == nil {
		return errors.New("exploration store unavailable")
	}
	changed, err := store.PauseIntentByProxy(intentID)
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: intent %d is no longer running", pgdb.ErrIntentStateConflict, intentID)
	}
	return nil
}

func (e *Engine) handlePivotDegraded(taskID int64, sess pivot.Session) {
	if e == nil || e.m == nil || taskID <= 0 || strings.TrimSpace(sess.Name) == "" {
		return
	}
	taskStr := strconv.FormatInt(taskID, 10)
	t, ok := e.m.Task(taskStr)
	if !ok || t == nil || t.Store == nil {
		return
	}
	type candidate struct {
		intentID int64
		cancel   context.CancelCauseFunc
	}
	e.workMu.Lock()
	var running []candidate
	for iid, run := range e.work {
		if run != nil && run.taskID == taskStr && run.action == "" && !run.settling {
			running = append(running, candidate{intentID: iid, cancel: run.cancel})
		}
	}
	e.workMu.Unlock()

	cause := newPausedByProxyCause(sess.Name)
	for _, item := range running {
		if e.intentUsesPivot(t, item.intentID, sess.Name) {
			item.cancel(cause)
		}
	}
}

func (e *Engine) intentUsesPivot(t *Task, intentID int64, pivotName string) bool {
	if t == nil || t.Store == nil || intentID <= 0 || pivotName == "" {
		return false
	}
	if node, err := t.Store.GetNode(intentID); err == nil && node != nil {
		if strings.Contains(string(node.Payload), pivotName) {
			return true
		}
	}
	if e.m != nil && e.m.pg != nil {
		var hit int
		err := e.m.pg.QueryRow(`SELECT 1 FROM activity
WHERE exploration_id=$1 AND node_id=$2 AND kind='tool_use'
  AND (summary LIKE '%' || $3 || '%' OR detail LIKE '%' || $3 || '%')
LIMIT 1`, t.ExpID, intentID, pivotName).Scan(&hit)
		if err == nil && hit == 1 {
			return true
		}
	}
	return false
}
