package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// 任务身份图（C1）：AD/ADCS 采集产物解析后的实体与关系。
// 所有查询与写入都以 task_id 限定；attributes 只保存安全元数据。
var (
	ErrIdentityCrossTask = errors.New("身份实体不属于当前任务")
	ErrIdentityInvalid   = errors.New("身份图字段不合法")
)

const (
	IdentityConfidenceObserved = "observed"
	IdentityConfidenceInferred = "inferred"

	identityNameLimit     = 512
	identityDomainLimit   = 255
	identityObjectIDLimit = 512
	identityKindLimit     = 64
	identitySourceLimit   = 128
	identityEvidenceLimit = 64
)

var identityKindSet = map[string]bool{
	"domain": true, "user": true, "group": true, "computer": true, "ou": true, "gpo": true,
	"certificate_authority": true, "certificate_template": true,
	"session": true, "ticket": true, "trust": true, "unknown": true,
}

var identityRelationPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// IdentityEntity 是任务身份图中的一个实体。
type IdentityEntity struct {
	ID           int64          `json:"id"`
	TaskID       int64          `json:"task_id"`
	Kind         string         `json:"kind"`
	Name         string         `json:"name"`
	Domain       string         `json:"domain"`
	ObjectID     string         `json:"object_id"`
	Attributes   map[string]any `json:"attributes"`
	Source       string         `json:"source"`
	Confidence   string         `json:"confidence"`
	EvidenceRefs []string       `json:"evidence_refs"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
}

// IdentityRelation 是身份实体间的一条有向关系。
type IdentityRelation struct {
	ID           int64          `json:"id"`
	TaskID       int64          `json:"task_id"`
	FromEntityID int64          `json:"from_entity_id"`
	ToEntityID   int64          `json:"to_entity_id"`
	Relation     string         `json:"relation"`
	Attributes   map[string]any `json:"attributes"`
	Source       string         `json:"source"`
	Confidence   string         `json:"confidence"`
	EvidenceRefs []string       `json:"evidence_refs"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
}

// IdentityEntityInput 是实体 upsert 输入。
type IdentityEntityInput struct {
	TaskID       int64
	Kind         string
	Name         string
	Domain       string
	ObjectID     string
	Attributes   map[string]any
	Source       string
	Confidence   string
	EvidenceRefs []string
}

// IdentityRelationInput 是关系 upsert 输入。
type IdentityRelationInput struct {
	TaskID       int64
	FromEntityID int64
	ToEntityID   int64
	Relation     string
	Attributes   map[string]any
	Source       string
	Confidence   string
	EvidenceRefs []string
}

// IdentityEntityFilter 是任务内实体列表过滤条件。
type IdentityEntityFilter struct {
	Kind     string
	Name     string
	Domain   string
	Relation string
	Limit    int
}

// IdentityRelationFilter 是任务内关系列表过滤条件。
type IdentityRelationFilter struct {
	Relation string
	EntityID int64
	Limit    int
}

// IdentityQueryFilter 是 identity_query 使用的统一查询条件。
type IdentityQueryFilter struct {
	Kind     string
	Name     string
	Domain   string
	Relation string
	EntityID int64
	Limit    int
}

// IdentityEntitySummary 只包含安全摘要字段，不返回 attributes 的值。
type IdentityEntitySummary struct {
	ID            int64    `json:"id"`
	Kind          string   `json:"kind"`
	Name          string   `json:"name"`
	Domain        string   `json:"domain"`
	ObjectID      string   `json:"object_id"`
	Confidence    string   `json:"confidence"`
	Source        string   `json:"source"`
	AttributeKeys []string `json:"attributes_keys"`
}

// IdentityEntityRef 是关系端点摘要。
type IdentityEntityRef struct {
	ID       int64  `json:"id"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Domain   string `json:"domain"`
	ObjectID string `json:"object_id"`
}

// IdentityRelationSummary 是关系摘要，不含 attributes 值。
type IdentityRelationSummary struct {
	ID            int64             `json:"id"`
	Relation      string            `json:"relation"`
	From          IdentityEntityRef `json:"from"`
	To            IdentityEntityRef `json:"to"`
	Confidence    string            `json:"confidence"`
	Source        string            `json:"source"`
	AttributeKeys []string          `json:"attributes_keys"`
}

// IdentityQueryResult 是任务身份图查询结果。
type IdentityQueryResult struct {
	Entity    *IdentityEntity
	Entities  []IdentityEntity
	Relations []IdentityRelationSummary
	Truncated bool
}

const identityEntityCols = `id, task_id, kind, name, domain, object_id, attributes, source, confidence, evidence_refs, created_at, updated_at`
const identityRelationCols = `id, task_id, from_entity_id, to_entity_id, relation, attributes, source, confidence, evidence_refs, created_at, updated_at`

// SummarizeIdentityEntity 抽取实体安全摘要。
func SummarizeIdentityEntity(e IdentityEntity) IdentityEntitySummary {
	return IdentityEntitySummary{
		ID:            e.ID,
		Kind:          e.Kind,
		Name:          e.Name,
		Domain:        e.Domain,
		ObjectID:      e.ObjectID,
		Confidence:    e.Confidence,
		Source:        e.Source,
		AttributeKeys: identityAttributeKeys(e.Attributes),
	}
}

func identityAttributeKeys(attrs map[string]any) []string {
	if len(attrs) == 0 {
		return []string{}
	}
	keys := make([]string, 0, len(attrs))
	for key := range attrs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func cleanIdentityText(raw, field string, limit int) (string, error) {
	s := strings.TrimSpace(raw)
	if utf8.RuneCountInString(s) > limit {
		return "", fmt.Errorf("%w：%s 最多 %d 个字符", ErrIdentityInvalid, field, limit)
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return "", fmt.Errorf("%w：%s 含控制字符", ErrIdentityInvalid, field)
		}
	}
	return s, nil
}

func normalizeIdentityKind(raw string) (string, error) {
	kind := strings.ToLower(strings.TrimSpace(raw))
	if kind == "" || !identityKindSet[kind] {
		return "", fmt.Errorf("%w：不支持的实体类型 %q", ErrIdentityInvalid, kind)
	}
	return kind, nil
}

func normalizeIdentityConfidence(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	switch value {
	case "":
		return IdentityConfidenceObserved, nil
	case IdentityConfidenceObserved, IdentityConfidenceInferred:
		return value, nil
	default:
		return "", fmt.Errorf("%w：confidence 必须是 observed 或 inferred", ErrIdentityInvalid)
	}
}

func normalizeIdentityRelation(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if !identityRelationPattern.MatchString(value) {
		return "", fmt.Errorf("%w：relation 必须是小写 token（a-z、0-9、下划线）", ErrIdentityInvalid)
	}
	return value, nil
}

// identitySensitiveKey 匹配凭据类字段名，attributes 中一律丢弃。
func identitySensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	repl := strings.NewReplacer("_", "", "-", "", " ", "")
	k = repl.Replace(k)
	for _, bad := range []string{
		"password", "passwd", "pwd", "hash", "secret", "credential",
		"ticket", "cipher", "privatekey", "keytab", "token", "cookie",
		"authorization", "sessionkey", "aeskey", "deskey", "ntlm", "apikey", "accesskey",
	} {
		if strings.Contains(k, bad) {
			return true
		}
	}
	return false
}

func cleanIdentityAttrString(raw string, limit int) string {
	s := strings.Map(func(r rune) rune {
		if r == 0 || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.TrimSpace(raw))
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > limit {
		s = string([]rune(s)[:limit])
	}
	return s
}

func sanitizeIdentityAttributesValue(value any, depth int) (any, bool) {
	switch v := value.(type) {
	case nil:
		return nil, false
	case bool:
		return v, true
	case string:
		return cleanIdentityAttrString(v, 1024), true
	case json.Number:
		return v, true
	case float64:
		return v, true
	case int:
		return v, true
	case int64:
		return v, true
	case []any:
		if depth >= 4 {
			return nil, false
		}
		out := make([]any, 0, min(len(v), 64))
		for _, item := range v {
			if len(out) >= 64 {
				break
			}
			cleaned, ok := sanitizeIdentityAttributesValue(item, depth+1)
			if ok {
				out = append(out, cleaned)
			}
		}
		return out, true
	case []string:
		if depth >= 4 {
			return nil, false
		}
		out := make([]any, 0, min(len(v), 64))
		for _, item := range v {
			if len(out) >= 64 {
				break
			}
			out = append(out, cleanIdentityAttrString(item, 1024))
		}
		return out, true
	case map[string]any:
		if depth >= 4 {
			return nil, false
		}
		out := map[string]any{}
		for key, item := range v {
			if len(out) >= 64 {
				break
			}
			cleanKey := cleanIdentityAttrString(key, 128)
			if cleanKey == "" || identitySensitiveKey(cleanKey) {
				continue
			}
			if cleaned, ok := sanitizeIdentityAttributesValue(item, depth+1); ok {
				out[cleanKey] = cleaned
			}
		}
		return out, true
	default:
		return nil, false
	}
}

func sanitizeIdentityAttributes(in map[string]any) (map[string]any, error) {
	out := map[string]any{}
	for key, value := range in {
		cleanKey := cleanIdentityAttrString(key, 128)
		if cleanKey == "" || identitySensitiveKey(cleanKey) {
			continue
		}
		if cleaned, ok := sanitizeIdentityAttributesValue(value, 0); ok {
			out[cleanKey] = cleaned
		}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("%w：attributes 无法序列化", ErrIdentityInvalid)
	}
	if len(raw) > 64*1024 {
		return nil, fmt.Errorf("%w：attributes 超过 64 KiB 上限", ErrIdentityInvalid)
	}
	return out, nil
}

func sanitizeIdentityEvidenceRefs(refs []string) ([]string, error) {
	if len(refs) == 0 {
		return []string{}, nil
	}
	if len(refs) > identityEvidenceLimit {
		return nil, fmt.Errorf("%w：evidence_refs 最多 %d 条", ErrIdentityInvalid, identityEvidenceLimit)
	}
	clean, err := NormalizeEvidenceRefs(refs)
	if err != nil {
		return nil, fmt.Errorf("%w：%v", ErrIdentityInvalid, err)
	}
	return clean, nil
}

func mergeIdentityAttrs(existing, incoming map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range existing {
		out[k] = v
	}
	for k, v := range incoming {
		out[k] = v
	}
	return out
}

func mergeIdentityRefs(existing, incoming []string) []string {
	out := make([]string, 0, len(existing)+len(incoming))
	seen := map[string]bool{}
	for _, list := range [][]string{existing, incoming} {
		for _, ref := range list {
			if ref == "" || seen[ref] {
				continue
			}
			seen[ref] = true
			out = append(out, ref)
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func mergeIdentityConfidence(existing, incoming string) string {
	if incoming == IdentityConfidenceObserved || existing == "" {
		return incoming
	}
	return existing
}

func scanIdentityEntity(sc interface{ Scan(...any) error }) (*IdentityEntity, error) {
	var item IdentityEntity
	var attrsRaw, refsRaw []byte
	if err := sc.Scan(
		&item.ID, &item.TaskID, &item.Kind, &item.Name, &item.Domain, &item.ObjectID,
		&attrsRaw, &item.Source, &item.Confidence, &refsRaw,
		&item.CreatedAt, &item.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(attrsRaw, &item.Attributes); err != nil {
		return nil, err
	}
	if item.Attributes == nil {
		item.Attributes = map[string]any{}
	}
	if err := json.Unmarshal(refsRaw, &item.EvidenceRefs); err != nil {
		return nil, err
	}
	if item.EvidenceRefs == nil {
		item.EvidenceRefs = []string{}
	}
	return &item, nil
}

func scanIdentityRelation(sc interface{ Scan(...any) error }) (*IdentityRelation, error) {
	var item IdentityRelation
	var attrsRaw, refsRaw []byte
	if err := sc.Scan(
		&item.ID, &item.TaskID, &item.FromEntityID, &item.ToEntityID, &item.Relation,
		&attrsRaw, &item.Source, &item.Confidence, &refsRaw,
		&item.CreatedAt, &item.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(attrsRaw, &item.Attributes); err != nil {
		return nil, err
	}
	if item.Attributes == nil {
		item.Attributes = map[string]any{}
	}
	if err := json.Unmarshal(refsRaw, &item.EvidenceRefs); err != nil {
		return nil, err
	}
	if item.EvidenceRefs == nil {
		item.EvidenceRefs = []string{}
	}
	return &item, nil
}

// UpsertIdentityEntity 按任务内身份键写入或更新实体，返回实体与是否新建。
func (d *DB) UpsertIdentityEntity(in IdentityEntityInput) (IdentityEntity, bool, error) {
	if in.TaskID <= 0 {
		return IdentityEntity{}, false, fmt.Errorf("%w：task_id 必须为正整数", ErrIdentityInvalid)
	}
	kind, err := normalizeIdentityKind(in.Kind)
	if err != nil {
		return IdentityEntity{}, false, err
	}
	name, err := cleanIdentityText(in.Name, "name", identityNameLimit)
	if err != nil {
		return IdentityEntity{}, false, err
	}
	if name == "" {
		return IdentityEntity{}, false, fmt.Errorf("%w：name 不能为空", ErrIdentityInvalid)
	}
	domain, err := cleanIdentityText(in.Domain, "domain", identityDomainLimit)
	if err != nil {
		return IdentityEntity{}, false, err
	}
	domain = strings.ToLower(domain)
	objectID, err := cleanIdentityText(in.ObjectID, "object_id", identityObjectIDLimit)
	if err != nil {
		return IdentityEntity{}, false, err
	}
	source, err := cleanIdentityText(in.Source, "source", identitySourceLimit)
	if err != nil {
		return IdentityEntity{}, false, err
	}
	confidence, err := normalizeIdentityConfidence(in.Confidence)
	if err != nil {
		return IdentityEntity{}, false, err
	}
	attrs, err := sanitizeIdentityAttributes(in.Attributes)
	if err != nil {
		return IdentityEntity{}, false, err
	}
	refs, err := sanitizeIdentityEvidenceRefs(in.EvidenceRefs)
	if err != nil {
		return IdentityEntity{}, false, err
	}
	attrsRaw, err := json.Marshal(attrs)
	if err != nil {
		return IdentityEntity{}, false, err
	}
	refsRaw, err := json.Marshal(refs)
	if err != nil {
		return IdentityEntity{}, false, err
	}

	tx, err := d.Begin()
	if err != nil {
		return IdentityEntity{}, false, err
	}
	defer tx.Rollback() //nolint:errcheck

	existing, err := scanIdentityEntity(tx.QueryRow(`
SELECT `+identityEntityCols+` FROM task_identity_entities
WHERE task_id=$1 AND kind=$2
  AND COALESCE(NULLIF(object_id,''), domain || E'\x1f' || lower(name))
    = COALESCE(NULLIF($3,''), $4 || E'\x1f' || lower($5))
FOR UPDATE`, in.TaskID, kind, objectID, domain, name))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return IdentityEntity{}, false, err
	}
	if existing == nil {
		inserted, err := scanIdentityEntity(tx.QueryRow(`
INSERT INTO task_identity_entities(task_id,kind,name,domain,object_id,attributes,source,confidence,evidence_refs)
VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9::jsonb)
ON CONFLICT DO NOTHING
RETURNING `+identityEntityCols,
			in.TaskID, kind, name, domain, objectID, string(attrsRaw), source, confidence, string(refsRaw)))
		if err == nil {
			if err := tx.Commit(); err != nil {
				return IdentityEntity{}, false, err
			}
			return *inserted, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return IdentityEntity{}, false, err
		}
		existing, err = scanIdentityEntity(tx.QueryRow(`
SELECT `+identityEntityCols+` FROM task_identity_entities
WHERE task_id=$1 AND kind=$2
  AND COALESCE(NULLIF(object_id,''), domain || E'\x1f' || lower(name))
    = COALESCE(NULLIF($3,''), $4 || E'\x1f' || lower($5))
FOR UPDATE`, in.TaskID, kind, objectID, domain, name))
		if err != nil {
			return IdentityEntity{}, false, err
		}
	}

	mergedAttrs := mergeIdentityAttrs(existing.Attributes, attrs)
	mergedRefs := mergeIdentityRefs(existing.EvidenceRefs, refs)
	mergedAttrsRaw, err := json.Marshal(mergedAttrs)
	if err != nil {
		return IdentityEntity{}, false, err
	}
	mergedRefsRaw, err := json.Marshal(mergedRefs)
	if err != nil {
		return IdentityEntity{}, false, err
	}
	nextName, nextDomain, nextObjectID := existing.Name, existing.Domain, existing.ObjectID
	if name != "" {
		nextName = name
	}
	if domain != "" {
		nextDomain = domain
	}
	if objectID != "" {
		nextObjectID = objectID
	}
	nextSource := existing.Source
	if source != "" {
		nextSource = source
	}
	nextConfidence := mergeIdentityConfidence(existing.Confidence, confidence)
	updated, err := scanIdentityEntity(tx.QueryRow(`
UPDATE task_identity_entities SET
  name=$3, domain=$4, object_id=$5, attributes=$6::jsonb,
  source=$7, confidence=$8, evidence_refs=$9::jsonb
WHERE task_id=$1 AND id=$2
RETURNING `+identityEntityCols,
		in.TaskID, existing.ID, nextName, nextDomain, nextObjectID,
		string(mergedAttrsRaw), nextSource, nextConfidence, string(mergedRefsRaw)))
	if err != nil {
		return IdentityEntity{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return IdentityEntity{}, false, err
	}
	return *updated, false, nil
}

// UpsertIdentityRelation 按任务内 (from,to,relation) 键写入或更新关系。
func (d *DB) UpsertIdentityRelation(in IdentityRelationInput) (IdentityRelation, bool, error) {
	if in.TaskID <= 0 {
		return IdentityRelation{}, false, fmt.Errorf("%w：task_id 必须为正整数", ErrIdentityInvalid)
	}
	if in.FromEntityID <= 0 || in.ToEntityID <= 0 {
		return IdentityRelation{}, false, fmt.Errorf("%w：实体 id 必须为正整数", ErrIdentityInvalid)
	}
	if in.FromEntityID == in.ToEntityID {
		return IdentityRelation{}, false, fmt.Errorf("%w：关系两端不能是同一实体", ErrIdentityInvalid)
	}
	relation, err := normalizeIdentityRelation(in.Relation)
	if err != nil {
		return IdentityRelation{}, false, err
	}
	source, err := cleanIdentityText(in.Source, "source", identitySourceLimit)
	if err != nil {
		return IdentityRelation{}, false, err
	}
	confidence, err := normalizeIdentityConfidence(in.Confidence)
	if err != nil {
		return IdentityRelation{}, false, err
	}
	attrs, err := sanitizeIdentityAttributes(in.Attributes)
	if err != nil {
		return IdentityRelation{}, false, err
	}
	refs, err := sanitizeIdentityEvidenceRefs(in.EvidenceRefs)
	if err != nil {
		return IdentityRelation{}, false, err
	}
	attrsRaw, err := json.Marshal(attrs)
	if err != nil {
		return IdentityRelation{}, false, err
	}
	refsRaw, err := json.Marshal(refs)
	if err != nil {
		return IdentityRelation{}, false, err
	}

	tx, err := d.Begin()
	if err != nil {
		return IdentityRelation{}, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	var entityCount int
	if err := tx.QueryRow(`SELECT count(*) FROM task_identity_entities
WHERE task_id=$1 AND id IN ($2,$3)`, in.TaskID, in.FromEntityID, in.ToEntityID).Scan(&entityCount); err != nil {
		return IdentityRelation{}, false, err
	}
	if entityCount != 2 {
		return IdentityRelation{}, false, ErrIdentityCrossTask
	}
	existing, err := scanIdentityRelation(tx.QueryRow(`
SELECT `+identityRelationCols+` FROM task_identity_relations
WHERE task_id=$1 AND from_entity_id=$2 AND to_entity_id=$3 AND relation=$4
FOR UPDATE`, in.TaskID, in.FromEntityID, in.ToEntityID, relation))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return IdentityRelation{}, false, err
	}
	if existing == nil {
		inserted, err := scanIdentityRelation(tx.QueryRow(`
INSERT INTO task_identity_relations(task_id,from_entity_id,to_entity_id,relation,attributes,source,confidence,evidence_refs)
VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8::jsonb)
ON CONFLICT (task_id, from_entity_id, to_entity_id, relation) DO NOTHING
RETURNING `+identityRelationCols,
			in.TaskID, in.FromEntityID, in.ToEntityID, relation,
			string(attrsRaw), source, confidence, string(refsRaw)))
		if err == nil {
			if err := tx.Commit(); err != nil {
				return IdentityRelation{}, false, err
			}
			return *inserted, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return IdentityRelation{}, false, err
		}
		existing, err = scanIdentityRelation(tx.QueryRow(`
SELECT `+identityRelationCols+` FROM task_identity_relations
WHERE task_id=$1 AND from_entity_id=$2 AND to_entity_id=$3 AND relation=$4
FOR UPDATE`, in.TaskID, in.FromEntityID, in.ToEntityID, relation))
		if err != nil {
			return IdentityRelation{}, false, err
		}
	}
	mergedAttrs := mergeIdentityAttrs(existing.Attributes, attrs)
	mergedRefs := mergeIdentityRefs(existing.EvidenceRefs, refs)
	mergedAttrsRaw, err := json.Marshal(mergedAttrs)
	if err != nil {
		return IdentityRelation{}, false, err
	}
	mergedRefsRaw, err := json.Marshal(mergedRefs)
	if err != nil {
		return IdentityRelation{}, false, err
	}
	nextSource := existing.Source
	if source != "" {
		nextSource = source
	}
	nextConfidence := mergeIdentityConfidence(existing.Confidence, confidence)
	updated, err := scanIdentityRelation(tx.QueryRow(`
UPDATE task_identity_relations SET
  attributes=$3::jsonb, source=$4, confidence=$5, evidence_refs=$6::jsonb
WHERE task_id=$1 AND id=$2
RETURNING `+identityRelationCols,
		in.TaskID, existing.ID, string(mergedAttrsRaw), nextSource, nextConfidence, string(mergedRefsRaw)))
	if err != nil {
		return IdentityRelation{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return IdentityRelation{}, false, err
	}
	return *updated, false, nil
}

// GetIdentityEntity 按任务读取实体；不存在或跨任务返回 nil。
func (d *DB) GetIdentityEntity(taskID, id int64) (*IdentityEntity, error) {
	if taskID <= 0 || id <= 0 {
		return nil, nil
	}
	item, err := scanIdentityEntity(d.QueryRow(`SELECT `+identityEntityCols+`
FROM task_identity_entities WHERE task_id=$1 AND id=$2`, taskID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return item, err
}

// ListIdentityEntities 任务内实体过滤列表，返回截断标记。
func (d *DB) ListIdentityEntities(taskID int64, filter IdentityEntityFilter) ([]IdentityEntity, bool, error) {
	if taskID <= 0 {
		return nil, false, fmt.Errorf("%w：task_id 必须为正整数", ErrIdentityInvalid)
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 1000 {
		limit = 1000
	}
	where := []string{"task_id=$1"}
	args := []any{taskID}
	add := func(cond string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if kind := strings.ToLower(strings.TrimSpace(filter.Kind)); kind != "" {
		if !identityKindSet[kind] {
			return nil, false, fmt.Errorf("%w：不支持的实体类型 %q", ErrIdentityInvalid, kind)
		}
		add("kind=$%d", kind)
	}
	if name := strings.TrimSpace(filter.Name); name != "" {
		if _, err := cleanIdentityText(name, "name", identityNameLimit); err != nil {
			return nil, false, err
		}
		args = append(args, name, name)
		where = append(where, fmt.Sprintf(
			"(position(lower($%d) in lower(name)) > 0 OR position(lower($%d) in lower(domain)) > 0)",
			len(args)-1, len(args)))
	}
	if domain := strings.TrimSpace(filter.Domain); domain != "" {
		if _, err := cleanIdentityText(domain, "domain", identityDomainLimit); err != nil {
			return nil, false, err
		}
		add("position(lower($%d) in lower(domain)) > 0", strings.ToLower(domain))
	}
	if relation := strings.ToLower(strings.TrimSpace(filter.Relation)); relation != "" {
		rel, err := normalizeIdentityRelation(relation)
		if err != nil {
			return nil, false, err
		}
		add(`EXISTS (SELECT 1 FROM task_identity_relations r
WHERE r.task_id=task_identity_entities.task_id AND r.relation=$%d
  AND (r.from_entity_id=task_identity_entities.id OR r.to_entity_id=task_identity_entities.id))`, rel)
	}
	args = append(args, limit+1)
	query := `SELECT ` + identityEntityCols + ` FROM task_identity_entities WHERE ` +
		strings.Join(where, " AND ") + ` ORDER BY kind, lower(name), id LIMIT $` + fmt.Sprint(len(args))
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := make([]IdentityEntity, 0, limit)
	truncated := false
	for rows.Next() {
		item, err := scanIdentityEntity(rows)
		if err != nil {
			return nil, false, err
		}
		if len(out) >= limit {
			truncated = true
			break
		}
		out = append(out, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return out, truncated, nil
}

// ListIdentityRelations 任务内关系过滤列表（含端点摘要），返回截断标记。
func (d *DB) ListIdentityRelations(taskID int64, filter IdentityRelationFilter) ([]IdentityRelationSummary, bool, error) {
	if taskID <= 0 {
		return nil, false, fmt.Errorf("%w：task_id 必须为正整数", ErrIdentityInvalid)
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 1000 {
		limit = 1000
	}
	where := []string{"r.task_id=$1"}
	args := []any{taskID}
	if relation := strings.ToLower(strings.TrimSpace(filter.Relation)); relation != "" {
		rel, err := normalizeIdentityRelation(relation)
		if err != nil {
			return nil, false, err
		}
		args = append(args, rel)
		where = append(where, fmt.Sprintf("r.relation=$%d", len(args)))
	}
	if filter.EntityID > 0 {
		args = append(args, filter.EntityID)
		where = append(where, fmt.Sprintf("(r.from_entity_id=$%d OR r.to_entity_id=$%d)", len(args), len(args)))
	}
	args = append(args, limit+1)
	query := `SELECT r.id, r.relation, r.attributes, r.source, r.confidence,
  f.id, f.kind, f.name, f.domain, f.object_id,
  t.id, t.kind, t.name, t.domain, t.object_id
FROM task_identity_relations r
JOIN task_identity_entities f ON f.id=r.from_entity_id AND f.task_id=r.task_id
JOIN task_identity_entities t ON t.id=r.to_entity_id AND t.task_id=r.task_id
WHERE ` + strings.Join(where, " AND ") + `
ORDER BY r.relation, f.kind, lower(f.name), t.kind, lower(t.name), r.id
LIMIT $` + fmt.Sprint(len(args))
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := make([]IdentityRelationSummary, 0, limit)
	truncated := false
	for rows.Next() {
		var item IdentityRelationSummary
		var attrsRaw []byte
		if err := rows.Scan(
			&item.ID, &item.Relation, &attrsRaw, &item.Source, &item.Confidence,
			&item.From.ID, &item.From.Kind, &item.From.Name, &item.From.Domain, &item.From.ObjectID,
			&item.To.ID, &item.To.Kind, &item.To.Name, &item.To.Domain, &item.To.ObjectID,
		); err != nil {
			return nil, false, err
		}
		attrs := map[string]any{}
		if err := json.Unmarshal(attrsRaw, &attrs); err != nil {
			return nil, false, err
		}
		item.AttributeKeys = identityAttributeKeys(attrs)
		if len(out) >= limit {
			truncated = true
			break
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return out, truncated, nil
}

// QueryIdentity 按 kind/name/domain/relation/entity_id 查询任务身份图。
func (d *DB) QueryIdentity(taskID int64, filter IdentityQueryFilter) (*IdentityQueryResult, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("%w：task_id 必须为正整数", ErrIdentityInvalid)
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	result := &IdentityQueryResult{Entities: []IdentityEntity{}, Relations: []IdentityRelationSummary{}}
	if filter.EntityID > 0 {
		entity, err := d.GetIdentityEntity(taskID, filter.EntityID)
		if err != nil {
			return nil, err
		}
		if entity == nil {
			return result, nil
		}
		result.Entity = entity
		relations, truncated, err := d.ListIdentityRelations(taskID, IdentityRelationFilter{
			Relation: filter.Relation,
			EntityID: filter.EntityID,
			Limit:    limit,
		})
		if err != nil {
			return nil, err
		}
		result.Relations = relations
		result.Truncated = truncated
		return result, nil
	}
	entities, truncated, err := d.ListIdentityEntities(taskID, IdentityEntityFilter{
		Kind:     filter.Kind,
		Name:     filter.Name,
		Domain:   filter.Domain,
		Relation: filter.Relation,
		Limit:    limit,
	})
	if err != nil {
		return nil, err
	}
	result.Entities = entities
	result.Truncated = truncated
	if relation := strings.ToLower(strings.TrimSpace(filter.Relation)); relation != "" {
		relations, relTruncated, err := d.ListIdentityRelations(taskID, IdentityRelationFilter{
			Relation: relation,
			Limit:    limit,
		})
		if err != nil {
			return nil, err
		}
		result.Relations = relations
		result.Truncated = result.Truncated || relTruncated
	}
	return result, nil
}
