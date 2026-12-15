package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	identityIngestToolName = "identity_ingest"
	identityQueryToolName  = "identity_query"

	identityMaxArtifactBytes = 32 << 20
	identityMaxZipTotalBytes = 128 << 20
	identityMaxZipEntries    = 5000
	identityMaxParsedRecords = 20000
	identityMaxDraftRels     = 50000

	identityIngestDefaultLimit = 1000
	identityIngestMaxLimit     = 5000
	identityQueryDefaultLimit  = 20
	identityQueryMaxLimit      = 100

	identityErrorSampleLimit = 20
)

func (s *Server) identityTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolIdentityIngest(), s.toolIdentityQuery()}
}

func (s *Server) toolIdentityIngest() actool.CoreTool {
	return wrTool(identityIngestToolName,
		"确定性摄取任务目录内的 AD/ADCS 采集产物到当前任务身份图：支持 BloodHound 官方采集器 zip/JSON（用户、组、计算机、域、OU、GPO 与会话/成员/本地管理员/远程桌面/PSRemote/信任关系）和 Certipy `find -json`（CA、证书模板、启用模板、enroll/manage 权限与 ESC 候选元数据）。"+
			"只读取本任务目录内相对路径（支持 artifact: 前缀），限制 32MiB 与 zip 解压大小，拒绝路径穿越、zip slip 与符号链接；只写入本任务身份实体/关系，不执行外部命令、不联系目标、不保存明文凭据、不写资产/范围/发现。",
		objSchema(map[string]any{
			"file": strParam("任务目录内相对路径（支持 artifact: 前缀），必填；可以是单个 JSON/zip 文件或包含 JSON 的目录"),
			"format": map[string]any{
				"type":        "string",
				"enum":        []string{"auto", "bloodhound", "certipy"},
				"description": "产物格式，默认 auto 按扩展/内容判断",
				"default":     "auto",
			},
			"source": strParam("可选：来源标签，写入实体/关系 source 字段，默认按格式记为 bloodhound 或 certipy"),
			"evidence_refs": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "可选：来源审计证据引用（traffic:/artifact:/activity: 等），与自动生成的 artifact:<file> 合并",
			},
			"limit": map[string]any{
				"type":        "integer",
				"description": "实体与关系各自的最大写入数量，默认 1000，最大 5000",
				"default":     identityIngestDefaultLimit,
			},
		}, "file"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("数据库不可用，无法摄取身份图"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("identity_ingest 需要当前任务上下文"), nil
			}
			var args struct {
				File         string   `json:"file"`
				Format       string   `json:"format"`
				Source       string   `json:"source"`
				EvidenceRefs []string `json:"evidence_refs"`
				Limit        int      `json:"limit"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("identity_ingest 参数不是合法 JSON：" + err.Error()), nil
			}
			if strings.TrimSpace(args.File) == "" {
				return actool.Errorf("file 为必填：任务目录内相对路径"), nil
			}
			format := strings.ToLower(strings.TrimSpace(args.Format))
			if format == "" {
				format = "auto"
			}
			switch format {
			case "auto", "bloodhound", "certipy":
			default:
				return actool.Errorf("format 必须是 auto、bloodhound 或 certipy"), nil
			}
			limit := args.Limit
			if limit <= 0 {
				limit = identityIngestDefaultLimit
			}
			if limit > identityIngestMaxLimit {
				limit = identityIngestMaxLimit
			}
			task, err := s.m.pg.GetTask(ri.TaskID)
			if err != nil {
				return actool.Errorf("读取任务失败：" + identitySafeError(err)), nil
			}
			if task == nil {
				return actool.Errorf("任务不存在或已归档，无法摄取身份图"), nil
			}
			root := s.taskSessionDir(ri.TaskID)
			out, err := ingestIdentityArtifact(s.m.pg, ri.TaskID, root, identityIngestRequest{
				File: args.File, Format: format, Source: args.Source,
				EvidenceRefs: args.EvidenceRefs, Limit: limit,
			})
			if err != nil {
				return actool.Errorf("身份图摄取失败：" + err.Error()), nil
			}
			return jsonResult(out)
		})
}

type identityIngestRequest struct {
	File         string
	Format       string
	Source       string
	EvidenceRefs []string
	Limit        int
}

func (s *Server) toolIdentityQuery() actool.CoreTool {
	return roTool(identityQueryToolName,
		"只读查询当前任务身份图：按 kind、name/domain 子串、relation 或实体 id 过滤，返回有限安全摘要（默认 20 条、最大 100 条，带截断标记）；entity_id 返回该实体及其直接关系列表。不返回 attributes 原值、不跨任务、不修改数据。",
		objSchema(map[string]any{
			"kind":      strParam("可选：实体类型（domain/user/group/computer/ou/gpo/certificate_authority/certificate_template/session/ticket/trust/unknown）"),
			"name":      strParam("可选：名称或域子串（大小写不敏感）"),
			"domain":    strParam("可选：域子串（大小写不敏感）"),
			"relation":  strParam("可选：关系类型过滤（如 member_of/admin_to/has_session/can_rdp/can_psremote/trusts/contains/enroll/manage_ca）"),
			"entity_id": intParam("可选：实体 id；提供时返回该实体及其直接关系列表"),
			"limit": map[string]any{
				"type":        "integer",
				"description": "返回条目上限，默认 20，最大 100",
				"default":     identityQueryDefaultLimit,
			},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("数据库不可用，无法查询身份图"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("identity_query 需要当前任务上下文"), nil
			}
			var args struct {
				Kind     string          `json:"kind"`
				Name     string          `json:"name"`
				Domain   string          `json:"domain"`
				Relation string          `json:"relation"`
				EntityID json.RawMessage `json:"entity_id"`
				Limit    int             `json:"limit"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("identity_query 参数不是合法 JSON：" + err.Error()), nil
			}
			entityID := parseProfileID(args.EntityID)
			if raw := strings.TrimSpace(string(args.EntityID)); raw != "" && raw != "null" && entityID <= 0 {
				return actool.Errorf("entity_id 必须为正整数"), nil
			}
			limit := args.Limit
			if limit <= 0 {
				limit = identityQueryDefaultLimit
			}
			if limit > identityQueryMaxLimit {
				limit = identityQueryMaxLimit
			}
			result, err := s.m.pg.QueryIdentity(ri.TaskID, db.IdentityQueryFilter{
				Kind: args.Kind, Name: args.Name, Domain: args.Domain,
				Relation: args.Relation, EntityID: entityID, Limit: limit,
			})
			if err != nil {
				return actool.Errorf("查询身份图失败：" + identitySafeError(err)), nil
			}
			if entityID > 0 && result.Entity == nil {
				return actool.Errorf("身份实体不存在或不属于当前任务"), nil
			}
			entities := make([]db.IdentityEntitySummary, 0, len(result.Entities))
			for _, entity := range result.Entities {
				entities = append(entities, db.SummarizeIdentityEntity(entity))
			}
			relations := result.Relations
			if relations == nil {
				relations = []db.IdentityRelationSummary{}
			}
			out := map[string]any{
				"task_id":   ri.TaskID,
				"limit":     limit,
				"truncated": result.Truncated,
				"counts": map[string]int{
					"entities":  len(entities),
					"relations": len(relations),
				},
				"entities":  entities,
				"relations": relations,
				"note":      "只读查询当前任务身份图安全摘要，不返回 attributes 原值，不跨任务。",
			}
			if result.Entity != nil {
				out["entity"] = db.SummarizeIdentityEntity(*result.Entity)
			}
			return jsonResult(out)
		})
}

// --- 安全读取任务目录产物 ---

type identityArtifactFile struct {
	name string
	data []byte
}

type identityArtifact struct {
	rel   string
	isDir bool
	isZip bool
	files []identityArtifactFile
}

func identityRootStat(root *os.Root, rel string) (os.FileInfo, error) {
	parts := strings.Split(rel, "/")
	var current string
	var info os.FileInfo
	for idx, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if current == "" {
			current = part
		} else {
			current += "/" + part
		}
		fi, err := root.Lstat(filepath.FromSlash(current))
		if err != nil {
			return nil, fmt.Errorf("读取路径 %s 失败", current)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("不允许符号链接：%s", current)
		}
		if idx < len(parts)-1 && !fi.IsDir() {
			return nil, fmt.Errorf("路径中间项不是目录：%s", current)
		}
		info = fi
	}
	if info == nil {
		return nil, fmt.Errorf("产物路径无效")
	}
	return info, nil
}

func readIdentityRootFile(root *os.Root, rel string, maxBytes int64) ([]byte, error) {
	info, err := identityRootStat(root, rel)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("产物必须是普通文件")
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("产物文件超过 %d MiB 上限", maxBytes/(1<<20))
	}
	f, err := root.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil, fmt.Errorf("打开产物文件失败")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取产物文件失败")
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("产物文件超过 %d MiB 上限", maxBytes/(1<<20))
	}
	return data, nil
}

func loadIdentityArtifact(root, rawFile string) (*identityArtifact, error) {
	trimmed := strings.TrimSpace(rawFile)
	if strings.Contains(trimmed, "://") {
		return nil, fmt.Errorf("file 必须是任务目录内的相对路径，不接受 URL")
	}
	clean := strings.TrimPrefix(trimmed, "artifact:")
	rel, err := db.ValidateArtifactPath(clean)
	if err != nil {
		return nil, err
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("打开任务目录失败")
	}
	defer dir.Close()
	info, err := identityRootStat(dir, rel)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		handle, err := dir.Open(filepath.FromSlash(rel))
		if err != nil {
			return nil, fmt.Errorf("打开产物目录失败")
		}
		entries, err := handle.ReadDir(-1)
		_ = handle.Close()
		if err != nil {
			return nil, fmt.Errorf("读取产物目录失败")
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		var total int64
		files := make([]identityArtifactFile, 0, len(entries))
		for _, entry := range entries {
			if entry.Type()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("产物目录包含符号链接：%s", entry.Name())
			}
			childRel := rel + "/" + entry.Name()
			childInfo, err := identityRootStat(dir, childRel)
			if err != nil {
				return nil, err
			}
			if childInfo.IsDir() {
				continue
			}
			if !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
				continue
			}
			data, err := readIdentityRootFile(dir, childRel, identityMaxArtifactBytes)
			if err != nil {
				return nil, err
			}
			total += int64(len(data))
			if total > 2*identityMaxArtifactBytes {
				return nil, fmt.Errorf("产物目录内 JSON 总大小超过 %d MiB 上限", (2*identityMaxArtifactBytes)/(1<<20))
			}
			files = append(files, identityArtifactFile{name: childRel, data: data})
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("产物目录内没有 JSON 文件")
		}
		return &identityArtifact{rel: rel, isDir: true, files: files}, nil
	}
	data, err := readIdentityRootFile(dir, rel, identityMaxArtifactBytes)
	if err != nil {
		return nil, err
	}
	isZip := len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 3 && data[3] == 4
	return &identityArtifact{
		rel: rel, isZip: isZip,
		files: []identityArtifactFile{{name: rel, data: data}},
	}, nil
}

// --- 解析草稿与公共收集器 ---

type identityEntityDraft struct {
	Key        string
	Kind       string
	Name       string
	Domain     string
	ObjectID   string
	DN         string
	Attributes map[string]any
}

type identityDraftRelation struct {
	FromKey    string
	ToKey      string
	Relation   string
	Attributes map[string]any
}

type identityRef struct {
	Kind     string
	Name     string
	Domain   string
	ObjectID string
}

type identityPendingRelation struct {
	From       identityRef
	To         identityRef
	FromKey    string
	ToKey      string
	Relation   string
	Attributes map[string]any
}

type identityCollector struct {
	entities    []identityEntityDraft
	entityIdx   map[string]int
	byObjKind   map[string]int
	byObj       map[string]int
	byNamed     map[string]int
	byNameAny   map[string]int
	pending     []identityPendingRelation
	relations   []identityDraftRelation
	relationIdx map[string]int
	skipped     int
	truncated   bool
}

func newIdentityCollector() *identityCollector {
	return &identityCollector{
		entityIdx:   map[string]int{},
		byObjKind:   map[string]int{},
		byObj:       map[string]int{},
		byNamed:     map[string]int{},
		byNameAny:   map[string]int{},
		relationIdx: map[string]int{},
	}
}

func identityCleanParseText(raw string, max int) string {
	s := strings.TrimSpace(raw)
	if s == "" || utf8.RuneCountInString(s) > max {
		return ""
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return ""
		}
	}
	return s
}

func identityKindValid(kind string) bool {
	switch kind {
	case "domain", "user", "group", "computer", "ou", "gpo",
		"certificate_authority", "certificate_template",
		"session", "ticket", "trust", "unknown":
		return true
	}
	return false
}

func bloodHoundKind(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "user", "users":
		return "user"
	case "group", "groups":
		return "group"
	case "computer", "computers":
		return "computer"
	case "domain", "domains":
		return "domain"
	case "ou", "ous", "organizationalunit", "organizationalunits":
		return "ou"
	case "gpo", "gpos", "group policy object":
		return "gpo"
	}
	return ""
}

func identityDraftKey(kind, name, domain, objectID string) string {
	if objectID != "" {
		return kind + "\x1f" + objectID
	}
	return kind + "\x1f" + domain + "\x1f" + strings.ToLower(name)
}

func (c *identityCollector) addEntity(kindRaw, nameRaw, domainRaw, objectIDRaw, dn string, attrs map[string]any) (string, bool) {
	kind := strings.ToLower(strings.TrimSpace(kindRaw))
	if !identityKindValid(kind) {
		return "", false
	}
	name := identityCleanParseText(nameRaw, 512)
	domain := strings.ToLower(identityCleanParseText(domainRaw, 255))
	objectID := identityCleanParseText(objectIDRaw, 512)
	dn = identityCleanParseText(dn, 1024)
	if name == "" {
		if objectID == "" {
			return "", false
		}
		name = objectID
	}
	if kind == "domain" && domain == "" {
		domain = strings.ToLower(name)
	}
	key := identityDraftKey(kind, name, domain, objectID)
	if idx, ok := c.entityIdx[key]; ok {
		draft := &c.entities[idx]
		if draft.Name == draft.ObjectID && name != objectID && name != "" {
			draft.Name = name
		}
		if draft.Domain == "" && domain != "" {
			draft.Domain = domain
		}
		if draft.DN == "" && dn != "" {
			draft.DN = dn
		}
		if len(attrs) > 0 {
			if draft.Attributes == nil {
				draft.Attributes = map[string]any{}
			}
			for k, v := range attrs {
				draft.Attributes[k] = v
			}
		}
		return key, true
	}
	// 先按名称找到无 object_id 的同实体，补上 object_id 后复用同一行。
	if objectID != "" {
		if idx, ok := c.byNamed[kind+"\x1f"+domain+"\x1f"+strings.ToLower(name)]; ok {
			draft := &c.entities[idx]
			if draft.ObjectID == "" {
				draft.ObjectID = objectID
				c.byObjKind[kind+"\x1f"+objectID] = idx
				if _, exists := c.byObj[objectID]; !exists {
					c.byObj[objectID] = idx
				}
				if len(attrs) > 0 {
					if draft.Attributes == nil {
						draft.Attributes = map[string]any{}
					}
					for k, v := range attrs {
						draft.Attributes[k] = v
					}
				}
				if draft.DN == "" && dn != "" {
					draft.DN = dn
				}
				return draft.Key, true
			}
		}
	}
	idx := len(c.entities)
	copied := map[string]any{}
	for k, v := range attrs {
		copied[k] = v
	}
	if len(copied) == 0 {
		copied = nil
	}
	c.entities = append(c.entities, identityEntityDraft{
		Key: key, Kind: kind, Name: name, Domain: domain, ObjectID: objectID, DN: dn, Attributes: copied,
	})
	c.entityIdx[key] = idx
	if objectID != "" {
		c.byObjKind[kind+"\x1f"+objectID] = idx
		if _, exists := c.byObj[objectID]; !exists {
			c.byObj[objectID] = idx
		}
	}
	c.byNamed[kind+"\x1f"+domain+"\x1f"+strings.ToLower(name)] = idx
	nameKey := domain + "\x1f" + strings.ToLower(name)
	if _, exists := c.byNameAny[nameKey]; !exists {
		c.byNameAny[nameKey] = idx
	}
	return key, true
}

func (c *identityCollector) resolveRef(ref identityRef, defaultKind string) (string, bool) {
	kind := strings.ToLower(strings.TrimSpace(ref.Kind))
	if !identityKindValid(kind) {
		kind = bloodHoundKind(kind)
	}
	if kind == "" {
		kind = strings.ToLower(strings.TrimSpace(defaultKind))
		if !identityKindValid(kind) {
			kind = bloodHoundKind(kind)
		}
	}
	name := identityCleanParseText(ref.Name, 512)
	domain := strings.ToLower(identityCleanParseText(ref.Domain, 255))
	objectID := identityCleanParseText(ref.ObjectID, 512)
	if kind == "domain" && domain == "" && name != "" {
		domain = strings.ToLower(name)
	}
	if objectID != "" {
		if kind != "" {
			if idx, ok := c.byObjKind[kind+"\x1f"+objectID]; ok {
				return c.entities[idx].Key, true
			}
		}
		if idx, ok := c.byObj[objectID]; ok {
			return c.entities[idx].Key, true
		}
	}
	if name != "" {
		if kind != "" {
			if idx, ok := c.byNamed[kind+"\x1f"+domain+"\x1f"+strings.ToLower(name)]; ok {
				return c.entities[idx].Key, true
			}
		}
		if idx, ok := c.byNameAny[domain+"\x1f"+strings.ToLower(name)]; ok {
			return c.entities[idx].Key, true
		}
	}
	if objectID == "" && name == "" {
		return "", false
	}
	if kind == "" {
		kind = "unknown"
	}
	if name == "" {
		name = objectID
	}
	return c.addEntity(kind, name, domain, objectID, "", nil)
}

func (c *identityCollector) addRelationKeys(fromKey, toKey, relation string, attrs map[string]any) {
	relation = strings.ToLower(strings.TrimSpace(relation))
	if fromKey == "" || toKey == "" || fromKey == toKey {
		return
	}
	if relation == "" || len(relation) > 64 {
		return
	}
	for i, r := range relation {
		if i == 0 {
			if r < 'a' || r > 'z' {
				return
			}
			continue
		}
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return
		}
	}
	key := fromKey + "\x1f" + toKey + "\x1f" + relation
	if idx, ok := c.relationIdx[key]; ok {
		if len(attrs) > 0 {
			draft := &c.relations[idx]
			if draft.Attributes == nil {
				draft.Attributes = map[string]any{}
			}
			for k, v := range attrs {
				draft.Attributes[k] = v
			}
		}
		return
	}
	if len(c.relations) >= identityMaxDraftRels {
		c.truncated = true
		return
	}
	var copied map[string]any
	if len(attrs) > 0 {
		copied = map[string]any{}
		for k, v := range attrs {
			copied[k] = v
		}
	}
	c.relations = append(c.relations, identityDraftRelation{
		FromKey: fromKey, ToKey: toKey, Relation: relation, Attributes: copied,
	})
	c.relationIdx[key] = len(c.relations) - 1
}

func (c *identityCollector) addPending(from, to identityRef, fromKey, toKey, relation string, attrs map[string]any) {
	if len(c.pending) >= identityMaxDraftRels {
		c.truncated = true
		return
	}
	c.pending = append(c.pending, identityPendingRelation{
		From: from, To: to, FromKey: fromKey, ToKey: toKey, Relation: relation, Attributes: attrs,
	})
}

func (c *identityCollector) finalize() {
	for _, pending := range c.pending {
		fromKey := pending.FromKey
		if fromKey == "" {
			key, ok := c.resolveRef(pending.From, "")
			if !ok {
				c.skipped++
				continue
			}
			fromKey = key
		}
		toKey := pending.ToKey
		if toKey == "" {
			key, ok := c.resolveRef(pending.To, "")
			if !ok {
				c.skipped++
				continue
			}
			toKey = key
		}
		c.addRelationKeys(fromKey, toKey, pending.Relation, pending.Attributes)
	}
	c.pending = nil
	// DN 层级关系：按父 DN 精确匹配已有实体，生成 OU/域 contains 关系。
	dnMap := map[string]string{}
	for _, entity := range c.entities {
		if entity.DN != "" {
			if _, exists := dnMap[strings.ToLower(entity.DN)]; !exists {
				dnMap[strings.ToLower(entity.DN)] = entity.Key
			}
		}
	}
	for _, entity := range c.entities {
		if entity.DN == "" {
			continue
		}
		if parent := identityParentDN(entity.DN); parent != "" {
			if parentKey, ok := dnMap[strings.ToLower(parent)]; ok && parentKey != entity.Key {
				c.addRelationKeys(parentKey, entity.Key, "contains", nil)
			}
		}
	}
}

func identityParentDN(dn string) string {
	dn = strings.TrimSpace(dn)
	if idx := strings.Index(dn, ","); idx >= 0 {
		return strings.TrimSpace(dn[idx+1:])
	}
	return ""
}

func identityLookup(m map[string]any, keys ...string) (any, bool) {
	if m == nil {
		return nil, false
	}
	for _, key := range keys {
		if value, ok := m[key]; ok {
			return value, true
		}
	}
	for _, key := range keys {
		want := strings.ToLower(strings.TrimSpace(key))
		for k, value := range m {
			if strings.ToLower(strings.TrimSpace(k)) == want {
				return value, true
			}
		}
	}
	return nil, false
}

func identityLookupMap(m map[string]any, keys ...string) map[string]any {
	value, ok := identityLookup(m, keys...)
	if !ok {
		return nil
	}
	result, _ := value.(map[string]any)
	return result
}

func identityLookupString(m map[string]any, keys ...string) string {
	value, ok := identityLookup(m, keys...)
	if !ok || value == nil {
		return ""
	}
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return v.String()
	case float64:
		return fmt.Sprintf("%v", v)
	}
	return ""
}

func identityLookupList(m map[string]any, keys ...string) []any {
	value, ok := identityLookup(m, keys...)
	if !ok || value == nil {
		return nil
	}
	switch v := value.(type) {
	case []any:
		return v
	case []string:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = item
		}
		return out
	default:
		return []any{v}
	}
}

func identityCopyAttrs(props map[string]any, pairs ...string) map[string]any {
	out := map[string]any{}
	for _, pair := range pairs {
		parts := strings.SplitN(pair, "|", 2)
		if len(parts) != 2 {
			continue
		}
		key, alias := parts[0], parts[1]
		value, ok := identityLookup(props, key)
		if !ok || value == nil {
			continue
		}
		switch v := value.(type) {
		case bool:
			out[alias] = v
		case json.Number:
			out[alias] = v
		case float64:
			out[alias] = v
		case string:
			if s := identityCleanParseText(v, 256); s != "" {
				out[alias] = s
			}
		}
	}
	return out
}

func identitySplitName(rawName, rawDomain string) (string, string) {
	name := strings.TrimSpace(rawName)
	domain := strings.ToLower(strings.TrimSpace(rawDomain))
	if idx := strings.Index(name, "\\"); idx > 0 {
		if domain == "" {
			domain = strings.ToLower(strings.TrimSpace(name[:idx]))
		}
		name = strings.TrimSpace(name[idx+1:])
	}
	if idx := strings.Index(name, "@"); idx > 0 {
		if domain == "" {
			domain = strings.ToLower(strings.TrimSpace(name[idx+1:]))
		}
		name = strings.TrimSpace(name[:idx])
	}
	return name, domain
}

func identityLooksLikeSID(raw string) bool {
	s := strings.ToUpper(strings.TrimSpace(raw))
	return strings.HasPrefix(s, "S-1-")
}

func identityParseRefString(raw, defaultKind string) (identityRef, bool) {
	s := identityCleanParseText(raw, 512)
	if s == "" {
		return identityRef{}, false
	}
	kind := strings.ToLower(strings.TrimSpace(defaultKind))
	if !identityKindValid(kind) {
		kind = "unknown"
	}
	if identityLooksLikeSID(s) {
		return identityRef{Kind: kind, Name: s, ObjectID: s}, true
	}
	name, domain := identitySplitName(s, "")
	if name == "" {
		name = s
	}
	if kind == "domain" && domain == "" {
		domain = strings.ToLower(name)
	}
	return identityRef{Kind: kind, Name: name, Domain: domain}, true
}

func identityParseRefValue(value any, defaultKind string) (identityRef, bool) {
	switch v := value.(type) {
	case string:
		return identityParseRefString(v, defaultKind)
	case map[string]any:
		props := identityLookupMap(v, "Properties", "properties")
		hasProps := props != nil
		if props == nil {
			props = v
		}
		objectID := identityLookupString(v, "ObjectIdentifier", "objectid", "objectId", "ObjectID", "SID", "sid", "id")
		if objectID == "" && hasProps {
			objectID = identityLookupString(props, "ObjectIdentifier", "objectid", "objectId", "ObjectID", "SID", "sid", "id")
		}
		rawName := identityLookupString(props, "name", "Name", "displayName", "samaccountname", "samAccountName", "cn")
		if rawName == "" && hasProps {
			rawName = identityLookupString(v, "name", "Name", "displayName", "samaccountname", "samAccountName", "cn")
		}
		domain := identityLookupString(props, "domain", "Domain", "domainname", "DomainName")
		if domain == "" && hasProps {
			domain = identityLookupString(v, "domain", "Domain", "domainname", "DomainName")
		}
		kindRaw := identityLookupString(v, "ObjectType", "objecttype", "kind", "type")
		kind := bloodHoundKind(kindRaw)
		if kind == "" {
			kind = identityLookupString(props, "ObjectType", "objecttype", "kind", "type")
			kind = bloodHoundKind(kind)
		}
		if kind == "" {
			kind = strings.ToLower(strings.TrimSpace(defaultKind))
			if !identityKindValid(kind) {
				kind = "unknown"
			}
		}
		name, parsedDomain := identitySplitName(rawName, domain)
		if parsedDomain != "" {
			domain = parsedDomain
		}
		if kind == "domain" && domain == "" && name != "" {
			domain = strings.ToLower(name)
		}
		if objectID == "" && name == "" {
			return identityRef{}, false
		}
		if name == "" {
			name = objectID
		}
		return identityRef{Kind: kind, Name: name, Domain: domain, ObjectID: objectID}, true
	default:
		return identityRef{}, false
	}
}

// --- 解析进度统计 ---

type identityParseStats struct {
	files         int
	zipEntries    int
	jsonFiles     int
	recordsParsed int
	skipped       int
	errorCount    int
	errors        []string
	truncated     bool
}

func (s *identityParseStats) addError(message string) {
	s.errorCount++
	if len(s.errors) >= identityErrorSampleLimit {
		return
	}
	message = strings.TrimSpace(message)
	if utf8.RuneCountInString(message) > 160 {
		message = string([]rune(message)[:160])
	}
	if message != "" {
		s.errors = append(s.errors, message)
	}
}

// --- BloodHound 解析 ---

func decodeIdentityJSON(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("JSON 包含多余内容")
	}
	return value, nil
}

func identityLooksLikeBloodHoundRecord(m map[string]any) bool {
	if len(m) == 0 {
		return false
	}
	if _, ok := identityLookup(m, "Properties", "properties"); ok {
		return true
	}
	if _, ok := identityLookup(m, "ObjectIdentifier", "objectid", "objectId", "ObjectID"); ok {
		return true
	}
	if _, ok := identityLookup(m, "ObjectType", "objecttype", "kind", "Kinds"); ok {
		if _, ok := identityLookup(m, "name", "Name", "samaccountname", "samAccountName", "objectid"); ok {
			return true
		}
	}
	return false
}

func identityTypeHintFromName(name string) string {
	lower := strings.ToLower(filepath.Base(name))
	for _, hint := range []string{"users", "groups", "computers", "domains", "ous", "gpos"} {
		if strings.Contains(lower, hint) {
			return hint
		}
	}
	return ""
}

func parseBloodHoundJSON(data []byte, typeHint string, c *identityCollector, stats *identityParseStats) {
	doc, err := decodeIdentityJSON(data)
	if err != nil {
		stats.skipped++
		stats.addError("JSON 解析失败，已跳过")
		return
	}
	records := 0
	var walk func(value any, hint string, depth int)
	walk = func(value any, hint string, depth int) {
		if depth > 8 || c.truncated {
			return
		}
		switch item := value.(type) {
		case []any:
			for _, raw := range item {
				if c.truncated {
					return
				}
				record, ok := raw.(map[string]any)
				if !ok {
					stats.skipped++
					stats.addError("数组项不是对象，已跳过")
					continue
				}
				if identityLooksLikeBloodHoundRecord(record) {
					records++
					if records > identityMaxParsedRecords {
						c.truncated = true
						stats.truncated = true
						stats.addError("记录数超过解析上限，后续已截断")
						return
					}
					if parseBloodHoundRecord(record, hint, c) {
						stats.recordsParsed++
					} else {
						stats.skipped++
						stats.addError("记录字段不完整或类型不支持，已跳过")
					}
				} else {
					walk(record, hint, depth+1)
				}
			}
		case map[string]any:
			if identityLooksLikeBloodHoundRecord(item) {
				records++
				if records > identityMaxParsedRecords {
					c.truncated = true
					stats.truncated = true
					stats.addError("记录数超过解析上限，后续已截断")
					return
				}
				if parseBloodHoundRecord(item, hint, c) {
					stats.recordsParsed++
				} else {
					stats.skipped++
					stats.addError("记录字段不完整或类型不支持，已跳过")
				}
				return
			}
			if dataValue, ok := identityLookup(item, "data"); ok {
				nextHint := hint
				if typed := identityLookupString(item, "type", "kind", "ObjectType"); typed != "" {
					nextHint = typed
				}
				walk(dataValue, nextHint, depth+1)
				return
			}
			keys := make([]string, 0, len(item))
			for key := range item {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				lower := strings.ToLower(strings.TrimSpace(key))
				if lower == "meta" || lower == "metadata" {
					continue
				}
				child := item[key]
				switch child.(type) {
				case []any, map[string]any:
					nextHint := hint
					if bloodHoundKind(key) != "" {
						nextHint = key
					}
					walk(child, nextHint, depth+1)
				}
			}
		default:
			// 顶层标量不构成记录。
		}
	}
	walk(doc, typeHint, 0)
}

func parseBloodHoundRecord(rec map[string]any, typeHint string, c *identityCollector) bool {
	props := identityLookupMap(rec, "Properties", "properties")
	if props == nil {
		props = rec
	}
	kindRaw := identityLookupString(rec, "ObjectType", "objecttype", "kind", "type")
	if kindRaw == "" {
		if kinds, ok := identityLookup(rec, "Kinds"); ok {
			if list, ok := kinds.([]any); ok && len(list) > 0 {
				kindRaw = identityLookupValueString(list[0])
			}
		}
	}
	if kindRaw == "" {
		kindRaw = identityLookupString(props, "ObjectType", "objecttype", "kind", "type")
	}
	kind := bloodHoundKind(kindRaw)
	if kind == "" {
		kind = bloodHoundKind(typeHint)
	}
	if kind == "" {
		return false
	}
	objectID := identityLookupString(rec,
		"ObjectIdentifier", "objectid", "objectId", "ObjectID", "SID", "sid", "id", "GUID", "guid")
	if objectID == "" {
		objectID = identityLookupString(props,
			"ObjectIdentifier", "objectid", "objectId", "ObjectID", "objectSid", "objectsid", "SID", "sid", "id", "GUID", "guid")
	}
	rawName := identityLookupString(props, "name", "Name", "samaccountname", "samAccountName", "sAMAccountName", "cn", "displayname", "displayName")
	if rawName == "" {
		rawName = identityLookupString(rec, "name", "Name", "samaccountname", "samAccountName", "cn")
	}
	domainRaw := identityLookupString(props, "domain", "Domain", "domainname", "DomainName", "distinguishedname")
	if domainRaw == "" {
		domainRaw = identityLookupString(rec, "domain", "Domain", "domainname", "DomainName")
	}
	if strings.Contains(strings.ToUpper(domainRaw), "DC=") && strings.Contains(domainRaw, ",") {
		domainRaw = ""
	}
	name, domain := identitySplitName(rawName, domainRaw)
	if kind == "domain" {
		if name == "" {
			name = identityLookupString(props, "name", "Name", "domain", "Domain")
		}
		if domain == "" && name != "" {
			domain = strings.ToLower(name)
		}
	}
	if name == "" {
		name = objectID
	}
	if name == "" {
		return false
	}
	dn := identityLookupString(props, "distinguishedname", "distinguishedName", "DistinguishedName")
	if dn == "" {
		dn = identityLookupString(rec, "distinguishedname", "distinguishedName", "DistinguishedName")
	}
	attrs := identityCopyAttrs(props,
		"enabled|enabled",
		"highvalue|highvalue",
		"admincount|admincount",
		"operatingsystem|operatingsystem",
		"operatingsystemversion|operatingsystemversion",
		"functionallevel|functionallevel",
		"gpcpath|gpcpath",
		"gplink|gplink",
		"unconstraineddelegation|unconstraineddelegation",
		"trustedfordelegation|trustedfordelegation",
		"sensitive|sensitive",
		"dontreqpreauth|dontreqpreauth",
		"serviceprincipalnames|serviceprincipalnames",
	)
	if kind == "gpo" && attrs == nil {
		attrs = map[string]any{}
	}
	key, ok := c.addEntity(kind, name, domain, objectID, dn, attrs)
	if !ok {
		return false
	}

	// MemberOf / PrimaryGroup / Members
	memberOf := append(identityLookupList(rec, "MemberOf", "memberof", "memberOf"), identityLookupList(props, "MemberOf", "memberof", "memberOf")...)
	for _, item := range memberOf {
		if ref, ok := identityParseRefValue(item, "group"); ok {
			c.addPending(identityRef{}, ref, key, "", "member_of", nil)
		}
	}
	if primary, ok := identityLookup(rec, "PrimaryGroup", "primarygroup"); ok {
		if ref, ok := identityParseRefValue(primary, "group"); ok {
			c.addPending(identityRef{}, ref, key, "", "member_of", nil)
		}
	} else if primary, ok := identityLookup(props, "PrimaryGroup", "primarygroup"); ok {
		if ref, ok := identityParseRefValue(primary, "group"); ok {
			c.addPending(identityRef{}, ref, key, "", "member_of", nil)
		}
	}
	if kind == "group" {
		members := append(identityLookupList(rec, "Members", "members"), identityLookupList(props, "Members", "members")...)
		for _, item := range members {
			if ref, ok := identityParseRefValue(item, "unknown"); ok {
				c.addPending(ref, identityRef{}, "", key, "member_of", nil)
			}
		}
	}
	if kind == "computer" {
		for _, spec := range []struct {
			keys     []string
			relation string
		}{
			{[]string{"LocalAdmins", "localadmins"}, "admin_to"},
			{[]string{"RemoteDesktopUsers", "remoteDesktopUsers", "remotedesktopusers"}, "can_rdp"},
			{[]string{"PSRemoteUsers", "psremoteUsers", "psremotedusers", "psremoteusers"}, "can_psremote"},
		} {
			items := append(identityLookupList(rec, spec.keys...), identityLookupList(props, spec.keys...)...)
			for _, item := range items {
				if ref, ok := identityParseRefValue(item, "unknown"); ok {
					c.addPending(ref, identityRef{}, "", key, spec.relation, nil)
				}
			}
		}
		for _, spec := range []struct {
			keys        []string
			sessionKind string
		}{
			{[]string{"Sessions", "sessions"}, "regular"},
			{[]string{"PrivilegedSessions", "privilegedSessions", "privilegedsessions"}, "privileged"},
			{[]string{"RegistrySessions", "registrySessions", "registrysessions"}, "registry"},
		} {
			items := append(identityLookupList(rec, spec.keys...), identityLookupList(props, spec.keys...)...)
			for _, item := range items {
				c.addSessionRelation(item, kind, key, spec.sessionKind)
			}
		}
	}
	if kind == "user" {
		for _, spec := range []struct {
			keys        []string
			sessionKind string
		}{
			{[]string{"Sessions", "sessions"}, "regular"},
			{[]string{"PrivilegedSessions", "privilegedSessions", "privilegedsessions"}, "privileged"},
			{[]string{"RegistrySessions", "registrySessions", "registrysessions"}, "registry"},
		} {
			items := append(identityLookupList(rec, spec.keys...), identityLookupList(props, spec.keys...)...)
			for _, item := range items {
				c.addSessionRelation(item, kind, key, spec.sessionKind)
			}
		}
	}
	if kind == "domain" {
		trusts := append(identityLookupList(rec, "Trusts", "trusts"), identityLookupList(props, "Trusts", "trusts")...)
		for _, item := range trusts {
			trustMap, _ := item.(map[string]any)
			if trustMap == nil {
				if ref, ok := identityParseRefValue(item, "domain"); ok {
					c.addPending(identityRef{}, ref, key, "", "trusts", nil)
				}
				continue
			}
			targetName := identityLookupString(trustMap,
				"TargetDomainName", "targetdomainname", "TargetDomain", "targetdomain", "Name", "name")
			targetSID := identityLookupString(trustMap,
				"TargetDomainSid", "targetdomainsid", "TargetDomainSID", "TargetDomainObjectIdentifier", "SID", "sid")
			var ref identityRef
			if targetSID != "" || targetName != "" {
				name, domain := identitySplitName(targetName, "")
				if name == "" {
					name = targetSID
				}
				if domain == "" && name != "" {
					domain = strings.ToLower(name)
				}
				ref = identityRef{Kind: "domain", Name: name, Domain: domain, ObjectID: targetSID}
			} else {
				continue
			}
			trustAttrs := identityCopyAttrs(trustMap,
				"TrustDirection|trust_direction",
				"IsTransitive|is_transitive",
				"SidFilteringEnabled|sid_filtering_enabled",
				"TGTDelegationEnabled|tgt_delegation_enabled",
				"SecurityIdentifier|security_identifier",
			)
			c.addPending(identityRef{}, ref, key, "", "trusts", trustAttrs)
		}
	}
	contains := append(identityLookupList(rec, "Contains", "contains", "ChildObjects", "childobjects"),
		identityLookupList(props, "Contains", "contains", "ChildObjects", "childobjects")...)
	for _, item := range contains {
		if ref, ok := identityParseRefValue(item, "unknown"); ok {
			c.addPending(identityRef{}, ref, key, "", "contains", nil)
		}
	}
	return true
}

func identityLookupValueString(value any) string {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return v.String()
	}
	return ""
}

func (c *identityCollector) addSessionRelation(item any, currentKind, currentKey, sessionKind string) {
	attrs := map[string]any{"session_kind": sessionKind}
	if entry, ok := item.(map[string]any); ok {
		userRaw, hasUser := identityLookup(entry, "User", "user", "UserSID", "usersid", "UserName", "username", "UserObjectIdentifier")
		computerRaw, hasComputer := identityLookup(entry, "Computer", "computer", "ComputerSID", "computersid", "ComputerName", "computername", "ComputerObjectIdentifier")
		if currentKind == "computer" {
			if !hasUser {
				return
			}
			if ref, ok := identityParseRefValue(userRaw, "user"); ok {
				c.addPending(ref, identityRef{}, "", currentKey, "has_session", attrs)
			}
			return
		}
		if currentKind == "user" {
			if hasComputer {
				if ref, ok := identityParseRefValue(computerRaw, "computer"); ok {
					c.addPending(identityRef{}, ref, currentKey, "", "has_session", attrs)
				}
				return
			}
			if hasUser {
				if ref, ok := identityParseRefValue(userRaw, "user"); ok && ref.Name != "" {
					if refKey, ok := c.resolveRef(ref, "user"); ok {
						if computerRef, ok := identityParseRefValue(computerRaw, "computer"); ok {
							c.addPending(identityRef{}, computerRef, refKey, "", "has_session", attrs)
						}
					}
				}
			}
		}
		return
	}
	if currentKind == "computer" {
		if ref, ok := identityParseRefValue(item, "user"); ok {
			c.addPending(ref, identityRef{}, "", currentKey, "has_session", attrs)
		}
		return
	}
	if currentKind == "user" {
		if ref, ok := identityParseRefValue(item, "computer"); ok {
			c.addPending(identityRef{}, ref, currentKey, "", "has_session", attrs)
		}
	}
}

// --- zip 解析 ---

func validateZipEntryName(name string) error {
	if name == "" || strings.Contains(name, "\x00") || strings.Contains(name, "\\") {
		return fmt.Errorf("zip 条目路径非法")
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "../") || strings.Contains(name, "/../") || strings.HasSuffix(name, "/..") || name == ".." {
		return fmt.Errorf("zip 条目包含路径穿越")
	}
	if len(name) >= 2 && name[1] == ':' {
		return fmt.Errorf("zip 条目路径非法")
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == ".." {
			return fmt.Errorf("zip 条目包含路径穿越")
		}
	}
	clean := path.Clean(name)
	if strings.HasPrefix(clean, "../") || clean == ".." || strings.HasPrefix(clean, "/") {
		return fmt.Errorf("zip 条目路径非法")
	}
	return nil
}

func readZipEntryLimited(file *zip.File, maxBytes int64) ([]byte, error) {
	rc, err := file.Open()
	if err != nil {
		return nil, fmt.Errorf("zip 条目打开失败")
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("zip 条目读取失败")
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("zip 解压大小超过上限")
	}
	return data, nil
}

func parseIdentityZip(data []byte, c *identityCollector, stats *identityParseStats) error {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("zip 文件无法解析")
	}
	entries := append([]*zip.File(nil), reader.File...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	if len(entries) > identityMaxZipEntries {
		return fmt.Errorf("zip 条目数量超过 %d 上限", identityMaxZipEntries)
	}
	var total int64
	for _, entry := range entries {
		if entry.Name == "" {
			continue
		}
		if err := validateZipEntryName(entry.Name); err != nil {
			return err
		}
		if entry.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("zip 包含符号链接条目")
		}
		if entry.FileInfo().IsDir() || strings.HasSuffix(entry.Name, "/") {
			continue
		}
		stats.zipEntries++
		if !strings.HasSuffix(strings.ToLower(entry.Name), ".json") {
			continue
		}
		remaining := int64(identityMaxZipTotalBytes) - total
		if remaining <= 0 || entry.UncompressedSize64 > uint64(remaining) {
			return fmt.Errorf("zip 解压大小超过 %d MiB 上限", identityMaxZipTotalBytes/(1<<20))
		}
		entryData, err := readZipEntryLimited(entry, remaining)
		if err != nil {
			return err
		}
		total += int64(len(entryData))
		stats.files++
		stats.jsonFiles++
		parseBloodHoundJSON(entryData, identityTypeHintFromName(entry.Name), c, stats)
	}
	return nil
}

// --- Certipy 解析 ---

func detectIdentityFormat(data []byte, rel string) string {
	if len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 3 && data[3] == 4 {
		return "bloodhound"
	}
	if doc, err := decodeIdentityJSON(data); err == nil {
		switch value := doc.(type) {
		case map[string]any:
			for key := range value {
				lower := strings.ToLower(strings.TrimSpace(key))
				if strings.Contains(lower, "certificate author") || strings.Contains(lower, "certificate template") ||
					strings.Contains(lower, "authorities") || lower == "cas" || lower == "templates" ||
					strings.Contains(lower, "enabled certificate") {
					return "certipy"
				}
			}
			if _, ok := identityLookup(value, "data", "ObjectIdentifier", "objectid", "Properties", "properties"); ok {
				return "bloodhound"
			}
		case []any:
			if len(value) > 0 {
				if first, ok := value[0].(map[string]any); ok {
					if _, ok := identityLookup(first, "CA Name", "ca_name", "Template Name", "template_name"); ok {
						return "certipy"
					}
				}
			}
			return "bloodhound"
		}
	}
	if strings.Contains(strings.ToLower(rel), "certipy") {
		return "certipy"
	}
	return "bloodhound"
}

func certipyEntries(value any) []map[string]any {
	switch v := value.(type) {
	case []any:
		out := make([]map[string]any, 0, len(v))
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	case map[string]any:
		if _, ok := identityLookup(v, "CA Name", "ca_name", "Caname", "Template Name", "template_name", "Name", "name"); ok {
			return []map[string]any{v}
		}
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out := make([]map[string]any, 0, len(keys))
		for _, key := range keys {
			switch child := v[key].(type) {
			case map[string]any:
				out = append(out, child)
			case []any:
				for _, item := range child {
					if m, ok := item.(map[string]any); ok {
						out = append(out, m)
					}
				}
			}
		}
		return out
	default:
		return nil
	}
}

func certipyTruthy(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		return s != "" && s != "false" && s != "none" && s != "0" && s != "no"
	case json.Number:
		f, err := v.Float64()
		return err == nil && f != 0
	case float64:
		return v != 0
	case map[string]any:
		if enabled, ok := identityLookup(v, "Enabled", "enabled"); ok {
			return certipyTruthy(enabled)
		}
		return len(v) > 0
	case []any:
		return len(v) > 0
	default:
		return true
	}
}

func certipyESCName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	upper := strings.ToUpper(s)
	if strings.HasPrefix(upper, "ESC") {
		return upper
	}
	return upper
}

func certipyCandidateVulns(entry map[string]any) []string {
	found := map[string]bool{}
	if value, ok := identityLookup(entry, "Vulnerabilities", "vulnerabilities"); ok {
		switch v := value.(type) {
		case map[string]any:
			for key, item := range v {
				if certipyTruthy(item) {
					if name := certipyESCName(key); name != "" {
						found[name] = true
					}
				}
			}
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok && certipyTruthy(s) {
					if name := certipyESCName(s); name != "" {
						found[name] = true
					}
				}
			}
		}
	}
	for key, item := range entry {
		upper := strings.ToUpper(strings.TrimSpace(key))
		if strings.HasPrefix(upper, "ESC") && len(upper) > 3 && upper[3] >= '0' && upper[3] <= '9' && certipyTruthy(item) {
			found[upper] = true
		}
	}
	if len(found) == 0 {
		return nil
	}
	out := make([]string, 0, len(found))
	for key := range found {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func certipyPermissionValues(entry map[string]any, keys ...string) []any {
	out := []any{}
	for _, key := range keys {
		if value, ok := identityLookup(entry, key); ok && value != nil {
			out = append(out, identityLookupList(map[string]any{key: value}, key)...)
		}
	}
	return out
}

func certipyPermissionList(entry map[string]any, permMap map[string]any, keys ...string) []any {
	out := certipyPermissionValues(entry, keys...)
	if permMap != nil {
		for _, key := range keys {
			if value, ok := identityLookup(permMap, key); ok && value != nil {
				out = append(out, identityLookupList(map[string]any{key: value}, key)...)
			}
		}
	}
	return out
}

func certipyNameList(value any) []string {
	found := map[string]bool{}
	var collect func(any)
	collect = func(v any) {
		switch t := v.(type) {
		case string:
			if s := identityCleanParseText(t, 256); s != "" {
				found[s] = true
			}
		case []any:
			for _, item := range t {
				collect(item)
			}
		case map[string]any:
			if name, ok := identityLookup(t, "CA Name", "ca_name", "Template Name", "template_name", "name", "Name"); ok {
				collect(name)
				return
			}
			for key := range t {
				if s := identityCleanParseText(key, 256); s != "" {
					found[s] = true
				}
			}
		}
	}
	collect(value)
	if len(found) == 0 {
		return nil
	}
	out := make([]string, 0, len(found))
	for item := range found {
		out = append(out, item)
	}
	sort.Strings(out)
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

func certipyKnownGroup(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "domain users", "domain admins", "enterprise admins", "schema admins",
		"administrators", "account operators", "server operators", "backup operators",
		"authenticated users", "everyone", "domain computers", "domain controllers",
		"builtin administrators", "users":
		return true
	}
	return false
}

func certipyPrincipalKeys(value any, c *identityCollector) []string {
	keys := []string{}
	seen := map[string]bool{}
	add := func(key string) {
		if key == "" || seen[key] {
			return
		}
		seen[key] = true
		keys = append(keys, key)
	}
	var visit func(any)
	visit = func(item any) {
		switch v := item.(type) {
		case string:
			raw := identityCleanParseText(v, 512)
			if raw == "" {
				return
			}
			objectID := ""
			if identityLooksLikeSID(raw) {
				objectID = raw
			}
			name, domain := identitySplitName(raw, "")
			if name == "" {
				name = raw
			}
			kind := "unknown"
			if certipyKnownGroup(name) {
				kind = "group"
			}
			if key, ok := c.addEntity(kind, name, domain, objectID, "", nil); ok {
				add(key)
			}
		case []any:
			for _, child := range v {
				visit(child)
			}
		case map[string]any:
			name := identityLookupString(v, "name", "Name", "principal", "Principal", "displayName")
			sid := identityLookupString(v, "SID", "sid", "object_id", "objectId", "ObjectIdentifier", "objectid")
			domain := identityLookupString(v, "domain", "Domain")
			name, parsedDomain := identitySplitName(name, domain)
			if parsedDomain != "" {
				domain = parsedDomain
			}
			if name == "" {
				name = sid
			}
			if name == "" {
				keysOfMap := make([]string, 0, len(v))
				for key := range v {
					keysOfMap = append(keysOfMap, key)
				}
				sort.Strings(keysOfMap)
				for _, key := range keysOfMap {
					visit(v[key])
				}
				return
			}
			kindRaw := identityLookupString(v, "ObjectType", "objecttype", "kind", "type")
			kind := bloodHoundKind(kindRaw)
			if kind == "" {
				kind = "unknown"
				if certipyKnownGroup(name) {
					kind = "group"
				}
			}
			if key, ok := c.addEntity(kind, name, domain, sid, "", nil); ok {
				add(key)
			}
		}
	}
	visit(value)
	return keys
}

func parseCertipyCA(entry map[string]any, c *identityCollector, stats *identityParseStats) {
	name := identityLookupString(entry, "CA Name", "ca_name", "CAName", "name", "Name")
	if name == "" {
		stats.skipped++
		stats.addError("CA 条目缺少名称，已跳过")
		return
	}
	dnsName := identityLookupString(entry, "DNS Name", "dns_name", "dnsName")
	domain := identityLookupString(entry, "Domain", "domain")
	if domain == "" && dnsName != "" {
		if idx := strings.Index(dnsName, "."); idx > 0 {
			domain = dnsName[idx+1:]
		}
	}
	objectID := identityLookupString(entry, "Object Identifier", "object_id", "objectId", "GUID", "guid", "ID", "id", "Distinguished Name", "distinguished_name")
	attrs := map[string]any{}
	if dns, ok := identityLookup(entry, "DNS Name", "dns_name", "dnsName"); ok {
		if s := identityLookupValueString(dns); s != "" {
			if cleaned := identityCleanParseText(s, 256); cleaned != "" {
				attrs["dns_name"] = cleaned
			}
		}
	}
	if web, ok := identityLookup(entry, "Web Enrollment", "web_enrollment", "webEnrollment"); ok {
		if s, ok := web.(string); ok {
			if cleaned := identityCleanParseText(s, 256); cleaned != "" {
				attrs["web_enrollment"] = cleaned
			}
		} else {
			attrs["web_enrollment"] = certipyTruthy(web)
		}
	}
	if vulns := certipyCandidateVulns(entry); len(vulns) > 0 {
		attrs["candidate_vulnerabilities"] = vulns
		attrs["candidate_source"] = "certipy"
	}
	key, ok := c.addEntity("certificate_authority", name, domain, objectID, "", attrs)
	if !ok {
		stats.skipped++
		stats.addError("CA 条目字段不合法，已跳过")
		return
	}
	stats.recordsParsed++
	permMap := identityLookupMap(entry, "Permissions", "permissions", "Permission", "permission")
	enrollValues := certipyPermissionList(entry, permMap,
		"Enrollment Rights", "enrollment_rights", "Enroll", "enrollment", "enroll", "Can Enroll", "can_enroll")
	for _, principal := range enrollValues {
		for _, principalKey := range certipyPrincipalKeys(principal, c) {
			c.addRelationKeys(principalKey, key, "enroll", nil)
		}
	}
	manageValues := certipyPermissionList(entry, permMap,
		"Manage", "Manage CA", "ManageCA", "manage_ca", "Manage Rights", "manage_rights", "Owner", "owner")
	for _, principal := range manageValues {
		for _, principalKey := range certipyPrincipalKeys(principal, c) {
			c.addRelationKeys(principalKey, key, "manage_ca", nil)
		}
	}
	if nested, ok := identityLookup(entry, "Certificate Templates", "certificate_templates", "Templates", "templates"); ok {
		for _, templateEntry := range certipyEntries(nested) {
			parseCertipyTemplate(templateEntry, false, c, stats)
		}
	}
}

func parseCertipyTemplate(entry map[string]any, enabledOverride bool, c *identityCollector, stats *identityParseStats) {
	name := identityLookupString(entry, "Template Name", "template_name", "Name", "name")
	displayName := identityLookupString(entry, "Display Name", "display_name", "displayName")
	if name == "" {
		name = displayName
	}
	if name == "" {
		stats.skipped++
		stats.addError("证书模板条目缺少名称，已跳过")
		return
	}
	domain := strings.ToLower(identityLookupString(entry, "Domain", "domain"))
	objectID := identityLookupString(entry, "Object Identifier", "object_id", "objectId", "GUID", "guid", "ID", "id")
	attrs := map[string]any{}
	if enabledValue, ok := identityLookup(entry, "Enabled", "enabled"); ok {
		attrs["enabled"] = certipyTruthy(enabledValue)
	} else if enabledOverride {
		attrs["enabled"] = true
	}
	if displayName != "" && displayName != name {
		if cleaned := identityCleanParseText(displayName, 256); cleaned != "" {
			attrs["display_name"] = cleaned
		}
	}
	if list := certipyNameList(func() any {
		value, _ := identityLookup(entry, "Certificate Authorities", "certificate_authorities", "cas", "CAs")
		return value
	}()); len(list) > 0 {
		attrs["certificate_authorities"] = list
	}
	if vulns := certipyCandidateVulns(entry); len(vulns) > 0 {
		attrs["candidate_vulnerabilities"] = vulns
		attrs["candidate_source"] = "certipy"
	}
	key, ok := c.addEntity("certificate_template", name, domain, objectID, "", attrs)
	if !ok {
		stats.skipped++
		stats.addError("证书模板条目字段不合法，已跳过")
		return
	}
	stats.recordsParsed++
	permMap := identityLookupMap(entry, "Permissions", "permissions", "Permission", "permission")
	enrollValues := certipyPermissionList(entry, permMap,
		"Enrollment Rights", "enrollment_rights", "Enroll", "enrollment", "enroll", "Can Enroll", "can_enroll")
	for _, principal := range enrollValues {
		for _, principalKey := range certipyPrincipalKeys(principal, c) {
			c.addRelationKeys(principalKey, key, "enroll", nil)
		}
	}
	manageValues := certipyPermissionList(entry, permMap,
		"Manage", "Manage Rights", "manage_rights", "Owner", "owner", "Write", "write")
	for _, principal := range manageValues {
		for _, principalKey := range certipyPrincipalKeys(principal, c) {
			c.addRelationKeys(principalKey, key, "manage", nil)
		}
	}
}

func parseCertipyJSON(data []byte, c *identityCollector, stats *identityParseStats) {
	doc, err := decodeIdentityJSON(data)
	if err != nil {
		stats.skipped++
		stats.addError("JSON 解析失败，已跳过")
		return
	}
	switch value := doc.(type) {
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			lower := strings.ToLower(strings.TrimSpace(key))
			section := value[key]
			isCA := strings.Contains(lower, "certificate author") || strings.Contains(lower, "authorit") || lower == "cas"
			isTemplate := strings.Contains(lower, "template")
			if !isCA && !isTemplate {
				continue
			}
			enabledOverride := strings.Contains(lower, "enabled")
			for _, entry := range certipyEntries(section) {
				if isCA && !isTemplate {
					parseCertipyCA(entry, c, stats)
				} else {
					parseCertipyTemplate(entry, enabledOverride, c, stats)
				}
			}
		}
	case []any:
		for _, item := range value {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if _, hasCA := identityLookup(entry, "CA Name", "ca_name", "CAName"); hasCA {
				parseCertipyCA(entry, c, stats)
				continue
			}
			if _, hasTemplate := identityLookup(entry, "Template Name", "template_name"); hasTemplate {
				parseCertipyTemplate(entry, false, c, stats)
				continue
			}
			stats.skipped++
			stats.addError("未知 Certipy 条目，已跳过")
		}
	default:
		stats.skipped++
		stats.addError("Certipy JSON 顶层结构无法识别，已跳过")
	}
}

// --- 摄取写入 ---

func identitySafeError(err error) string {
	switch {
	case errors.Is(err, db.ErrIdentityInvalid):
		return "字段校验失败"
	case errors.Is(err, db.ErrIdentityCrossTask):
		return "实体不属于当前任务"
	default:
		return "数据库操作失败"
	}
}

func identityValidateSource(raw, fallback string) (string, error) {
	source := strings.TrimSpace(raw)
	if source == "" {
		source = fallback
	}
	if utf8.RuneCountInString(source) > 128 {
		return "", fmt.Errorf("source 最多 128 个字符")
	}
	for _, r := range source {
		if r == 0 || unicode.IsControl(r) {
			return "", fmt.Errorf("source 含控制字符")
		}
	}
	return source, nil
}

func ingestIdentityArtifact(pg *db.DB, taskID int64, root string, req identityIngestRequest) (map[string]any, error) {
	artifact, err := loadIdentityArtifact(root, req.File)
	if err != nil {
		return nil, err
	}
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = "auto"
	}
	if format == "auto" {
		if artifact.isZip || artifact.isDir {
			if artifact.isDir && detectIdentityFormat(artifact.files[0].data, artifact.files[0].name) == "certipy" {
				format = "certipy"
			} else {
				format = "bloodhound"
			}
		} else {
			format = detectIdentityFormat(artifact.files[0].data, artifact.files[0].name)
		}
	}
	if format == "certipy" && artifact.isZip {
		return nil, fmt.Errorf("certipy 格式不支持 zip 输入")
	}
	sourceLabel, err := identityValidateSource(req.Source, format)
	if err != nil {
		return nil, err
	}
	evidenceRefs := []string{}
	if len(req.EvidenceRefs) > 0 {
		normalized, err := db.NormalizeEvidenceRefs(req.EvidenceRefs)
		if err != nil {
			return nil, fmt.Errorf("evidence_refs 不合法：%v", err)
		}
		evidenceRefs = normalized
	}
	combinedRefs, err := db.NormalizeEvidenceRefs(append(append([]string{}, evidenceRefs...), "artifact:"+artifact.rel))
	if err != nil {
		return nil, fmt.Errorf("artifact 证据引用不合法：%v", err)
	}
	evidenceRefs = combinedRefs

	limit := req.Limit
	if limit <= 0 {
		limit = identityIngestDefaultLimit
	}
	if limit > identityIngestMaxLimit {
		limit = identityIngestMaxLimit
	}

	collector := newIdentityCollector()
	stats := &identityParseStats{errors: []string{}}
	if artifact.isZip {
		if err := parseIdentityZip(artifact.files[0].data, collector, stats); err != nil {
			return nil, err
		}
	} else {
		for _, file := range artifact.files {
			stats.files++
			stats.jsonFiles++
			if format == "certipy" {
				parseCertipyJSON(file.data, collector, stats)
			} else {
				parseBloodHoundJSON(file.data, identityTypeHintFromName(file.name), collector, stats)
			}
		}
	}
	collector.finalize()
	stats.skipped += collector.skipped
	truncated := stats.truncated || collector.truncated
	if len(collector.entities) > limit {
		truncated = true
	}
	if len(collector.relations) > limit {
		truncated = true
	}
	keptEntities := collector.entities
	if len(keptEntities) > limit {
		keptEntities = keptEntities[:limit]
	}
	keptKeys := make(map[string]bool, len(keptEntities))
	for _, entity := range keptEntities {
		keptKeys[entity.Key] = true
	}
	keptRelations := make([]identityDraftRelation, 0, min(len(collector.relations), limit))
	for _, relation := range collector.relations {
		if len(keptRelations) >= limit {
			truncated = true
			break
		}
		if !keptKeys[relation.FromKey] || !keptKeys[relation.ToKey] {
			stats.skipped++
			continue
		}
		keptRelations = append(keptRelations, relation)
	}

	entitiesCreated, entitiesUpdated := 0, 0
	relationsCreated, relationsUpdated := 0, 0
	entityIDs := map[string]int64{}
	for _, draft := range keptEntities {
		entity, created, err := pg.UpsertIdentityEntity(db.IdentityEntityInput{
			TaskID: taskID, Kind: draft.Kind, Name: draft.Name, Domain: draft.Domain,
			ObjectID: draft.ObjectID, Attributes: draft.Attributes, Source: sourceLabel,
			Confidence: db.IdentityConfidenceObserved, EvidenceRefs: evidenceRefs,
		})
		if err != nil {
			stats.skipped++
			stats.addError("写入实体失败：" + identitySafeError(err))
			continue
		}
		entityIDs[draft.Key] = entity.ID
		if created {
			entitiesCreated++
		} else {
			entitiesUpdated++
		}
	}
	for _, draft := range keptRelations {
		fromID, okFrom := entityIDs[draft.FromKey]
		toID, okTo := entityIDs[draft.ToKey]
		if !okFrom || !okTo {
			stats.skipped++
			continue
		}
		relation, created, err := pg.UpsertIdentityRelation(db.IdentityRelationInput{
			TaskID: taskID, FromEntityID: fromID, ToEntityID: toID, Relation: draft.Relation,
			Attributes: draft.Attributes, Source: sourceLabel,
			Confidence: db.IdentityConfidenceObserved, EvidenceRefs: evidenceRefs,
		})
		if err != nil {
			stats.skipped++
			stats.addError("写入关系失败：" + identitySafeError(err))
			continue
		}
		_ = relation
		if created {
			relationsCreated++
		} else {
			relationsUpdated++
		}
	}
	if stats.truncated || truncated {
		truncated = true
	}
	return map[string]any{
		"task_id":           taskID,
		"source":            format,
		"source_label":      sourceLabel,
		"format":            format,
		"file":              artifact.rel,
		"files_processed":   stats.files,
		"json_files":        stats.jsonFiles,
		"zip_entries":       stats.zipEntries,
		"records_parsed":    stats.recordsParsed,
		"skipped":           stats.skipped,
		"errors":            stats.errors,
		"error_count":       stats.errorCount,
		"entities_created":  entitiesCreated,
		"entities_updated":  entitiesUpdated,
		"relations_created": relationsCreated,
		"relations_updated": relationsUpdated,
		"truncated":         truncated,
		"limits": map[string]any{
			"entity_limit":    limit,
			"relation_limit":  limit,
			"file_bytes":      identityMaxArtifactBytes,
			"zip_total_bytes": identityMaxZipTotalBytes,
		},
		"note": "仅导入本任务身份图实体与关系，不重新发包、不执行外部命令、不保存明文凭据，不修改资产、授权范围或发现。",
	}, nil
}
