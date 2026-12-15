package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func newIdentityTestServer(t *testing.T) (*Server, context.Context) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() {
		cancel()
		stopAllServerTasks(s, m)
	})
	return s, context.Background()
}

func newIdentityTask(t *testing.T, s *Server) (int64, string) {
	t.Helper()
	task, err := s.m.CreateTask("identity graph", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 {
		t.Fatalf("invalid task id %q: %v", task.ID, err)
	}
	root := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10))
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	return taskID, root
}

func writeIdentityFixture(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func buildIdentityZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(files[name])); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func callIdentityTool(t *testing.T, s *Server, base context.Context, taskID int64, name string, payload map[string]any) (map[string]any, string, bool) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	ctx := agent.WithRunInfo(base, agent.RunInfo{TaskID: taskID})
	var res interface {
		Flatten() string
	}
	var isError bool
	if name == identityIngestToolName {
		call, err := s.toolIdentityIngest().Call(ctx, raw, nil)
		if err != nil {
			t.Fatalf("%s call error: %v", name, err)
		}
		res, isError = call, call.IsError
	} else {
		call, err := s.toolIdentityQuery().Call(ctx, raw, nil)
		if err != nil {
			t.Fatalf("%s call error: %v", name, err)
		}
		res, isError = call, call.IsError
	}
	text := res.Flatten()
	if isError {
		return nil, text, true
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("decode %s result: %v\n%s", name, err, text)
	}
	return out, text, false
}

func identityBloodHoundFixtureFiles() map[string]string {
	users := `{
  "data": [
    {
      "ObjectIdentifier": "S-1-5-21-1-1104",
      "ObjectType": "User",
      "Properties": {
        "name": "ALICE@CORP.LOCAL", "domain": "CORP.LOCAL", "samaccountname": "alice",
        "enabled": true, "admincount": 1,
        "password": "Secret123!", "nthash": "deadbeef", "ticket": "krb-cipher"
      },
      "MemberOf": [{"ObjectIdentifier": "S-1-5-21-1-512", "ObjectType": "Group"}],
      "PrimaryGroup": {"ObjectIdentifier": "S-1-5-21-1-513", "ObjectType": "Group"}
    },
    {
      "ObjectIdentifier": "S-1-5-21-1-1105",
      "ObjectType": "User",
      "Properties": {"name": "CAROL@CORP.LOCAL", "domain": "CORP.LOCAL", "samaccountname": "carol", "enabled": true}
    }
  ],
  "meta": {"type": "users", "version": 4},
  "type": "users"
}`
	groups := `{
  "data": [
    {
      "ObjectIdentifier": "S-1-5-21-1-512",
      "ObjectType": "Group",
      "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL", "domain": "CORP.LOCAL", "samaccountname": "Domain Admins"},
      "Members": [{"ObjectIdentifier": "S-1-5-21-1-1104", "ObjectType": "User"}]
    },
    {
      "ObjectIdentifier": "S-1-5-21-1-513",
      "ObjectType": "Group",
      "Properties": {"name": "DOMAIN USERS@CORP.LOCAL", "domain": "CORP.LOCAL", "samaccountname": "Domain Users"}
    }
  ],
  "meta": {"type": "groups"},
  "type": "groups"
}`
	computers := `{
  "data": [
    {
      "ObjectIdentifier": "S-1-5-21-1-1000",
      "ObjectType": "Computer",
      "Properties": {
        "name": "DC01.CORP.LOCAL", "domain": "CORP.LOCAL", "samaccountname": "DC01$",
        "operatingsystem": "Windows Server 2022"
      },
      "LocalAdmins": [{"ObjectIdentifier": "S-1-5-21-1-512", "ObjectType": "Group"}],
      "RemoteDesktopUsers": [{"ObjectIdentifier": "S-1-5-21-1-1104", "ObjectType": "User"}],
      "PSRemoteUsers": [{"ObjectIdentifier": "S-1-5-21-1-1104", "ObjectType": "User"}],
      "Sessions": [{"User": "S-1-5-21-1-1105"}],
      "PrivilegedSessions": [{"User": "S-1-5-21-1-1104"}],
      "RegistrySessions": [{"User": "S-1-5-21-1-1104"}]
    }
  ],
  "meta": {"type": "computers"},
  "type": "computers"
}`
	domains := `{
  "data": [
    {
      "ObjectIdentifier": "S-1-5-21-1",
      "ObjectType": "Domain",
      "Properties": {"name": "CORP.LOCAL", "domain": "CORP.LOCAL", "distinguishedname": "DC=corp,DC=local"},
      "Trusts": [{"TargetDomainName": "OTHER.LOCAL", "TargetDomainSid": "S-1-5-21-2", "TrustDirection": 3, "IsTransitive": true}]
    }
  ],
  "meta": {"type": "domains"},
  "type": "domains"
}`
	ous := `{
  "data": [
    {
      "ObjectIdentifier": "11111111-2222-3333-4444-555555555555",
      "ObjectType": "OU",
      "Properties": {"name": "USERS@CORP.LOCAL", "domain": "CORP.LOCAL", "distinguishedname": "OU=Users,DC=corp,DC=local"},
      "Contains": [{"ObjectIdentifier": "S-1-5-21-1-1104", "ObjectType": "User"}]
    }
  ],
  "meta": {"type": "ous"},
  "type": "ous"
}`
	gpos := `{
  "data": [
    {
      "ObjectIdentifier": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      "ObjectType": "GPO",
      "Properties": {"name": "Default Policy", "domain": "CORP.LOCAL", "gpcpath": "\\\\corp.local\\SYSVOL\\corp.local\\Policies\\{GUID}"}
    }
  ],
  "meta": {"type": "gpos"},
  "type": "gpos"
}`
	return map[string]string{
		"20261215_users.json":     users,
		"20261215_groups.json":    groups,
		"20261215_computers.json": computers,
		"20261215_domains.json":   domains,
		"20261215_ous.json":       ous,
		"20261215_gpos.json":      gpos,
	}
}

func identityCertipyFixture() string {
	return `{
  "Certificate Authorities": {
    "0": {
      "CA Name": "CORP-CA",
      "DNS Name": "dc01.corp.local",
      "Web Enrollment": "http://dc01.corp.local/certsrv",
      "Vulnerabilities": {"ESC8": {"Enabled": true}},
      "Permissions": {
        "Manage": ["CORP\\Domain Admins"],
        "Enrollment": ["CORP\\Domain Users"]
      },
      "password": "CaSecret!"
    }
  },
  "Certificate Templates": {
    "0": {
      "Template Name": "User",
      "Display Name": "User",
      "Enabled": true,
      "Certificate Authorities": ["CORP-CA"],
      "Enrollment Rights": ["CORP\\Domain Users"],
      "Manage Rights": ["CORP\\Domain Admins"],
      "Vulnerabilities": {"ESC1": {"Enabled": true}, "ESC2": {"Enabled": false}},
      "ticket": "template-ticket"
    },
    "1": {
      "Template Name": "DisabledTemplate",
      "Enabled": false,
      "Permissions": {"Enrollment": ["CORP\\Domain Admins"]}
    }
  },
  "Enabled Certificate Templates": {
    "User": {"Template Name": "User"}
  }
}`
}

func TestIdentityIngestBloodHoundZipAndQuery(t *testing.T) {
	s, base := newIdentityTestServer(t)
	taskID, root := newIdentityTask(t, s)
	zipData := buildIdentityZip(t, identityBloodHoundFixtureFiles())
	writeIdentityFixture(t, root, "bh.zip", zipData)

	out, text, isErr := callIdentityTool(t, s, base, taskID, identityIngestToolName, map[string]any{
		"file": "artifact:bh.zip", "format": "auto",
	})
	if isErr {
		t.Fatalf("identity_ingest failed: %s", text)
	}
	if out["source"] != "bloodhound" || out["format"] != "bloodhound" {
		t.Fatalf("ingest format/source = %#v", out)
	}
	if out["zip_entries"].(float64) != 6 || out["files_processed"].(float64) != 6 {
		t.Fatalf("zip stats = %#v", out)
	}
	if out["entities_created"].(float64) != 9 || out["relations_created"].(float64) != 10 {
		t.Fatalf("ingest counts = %#v", out)
	}
	if out["truncated"] != false {
		t.Fatalf("unexpected truncation = %#v", out)
	}
	if strings.Contains(text, "Secret123") || strings.Contains(text, "deadbeef") || strings.Contains(text, "krb-cipher") {
		t.Fatalf("ingest response leaked sensitive values: %s", text)
	}

	// 敏感字段不得写入 attributes。
	var leaked int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_identity_entities
WHERE task_id=$1 AND (attributes::text ILIKE '%Secret123%' OR attributes::text ILIKE '%deadbeef%'
  OR attributes::text ILIKE '%krb-cipher%' OR attributes ? 'password' OR attributes ? 'nthash' OR attributes ? 'ticket')`, taskID).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatalf("sensitive attributes persisted: %d rows", leaked)
	}
	var findingCount, assetCount, scopeCount int
	if err := s.m.pg.QueryRow(`SELECT
 (SELECT count(*) FROM findings WHERE task_id=$1),
 (SELECT count(*) FROM assets WHERE $1=ANY(task_ids)),
 (SELECT count(*) FROM task_scope WHERE task_id=$1)`, taskID).Scan(&findingCount, &assetCount, &scopeCount); err != nil {
		t.Fatal(err)
	}
	if findingCount != 0 || assetCount != 0 || scopeCount != 0 {
		t.Fatalf("ingest modified findings/assets/scope: %d/%d/%d", findingCount, assetCount, scopeCount)
	}

	// 查询用户摘要，只返回安全字段与 attributes_keys。
	users, text, isErr := callIdentityTool(t, s, base, taskID, identityQueryToolName, map[string]any{
		"kind": "user", "name": "alice",
	})
	if isErr {
		t.Fatalf("identity_query failed: %s", text)
	}
	entities := users["entities"].([]any)
	if len(entities) != 1 {
		t.Fatalf("alice query = %#v", users)
	}
	alice := entities[0].(map[string]any)
	if alice["domain"] != "corp.local" || alice["object_id"] != "S-1-5-21-1-1104" {
		t.Fatalf("alice summary = %#v", alice)
	}
	if _, hasAttrs := alice["attributes"]; hasAttrs {
		t.Fatalf("query leaked attributes values: %#v", alice)
	}
	keys, _ := alice["attributes_keys"].([]any)
	joinedKeys := fmt.Sprint(keys)
	if !strings.Contains(joinedKeys, "admincount") || !strings.Contains(joinedKeys, "enabled") {
		t.Fatalf("alice attribute keys = %#v", keys)
	}
	aliceID := int64(alice["id"].(float64))

	relations, text, isErr := callIdentityTool(t, s, base, taskID, identityQueryToolName, map[string]any{
		"entity_id": aliceID,
	})
	if isErr {
		t.Fatalf("entity query failed: %s", text)
	}
	if relations["entity"] == nil || len(relations["relations"].([]any)) < 5 {
		t.Fatalf("alice relations = %#v", relations)
	}
	relText := fmt.Sprint(relations["relations"])
	for _, want := range []string{"member_of", "can_rdp", "can_psremote", "has_session"} {
		if !strings.Contains(relText, want) {
			t.Fatalf("alice relations missing %s: %s", want, relText)
		}
	}

	// 关系筛选与实体筛选。
	byRel, text, isErr := callIdentityTool(t, s, base, taskID, identityQueryToolName, map[string]any{
		"relation": "admin_to",
	})
	if isErr {
		t.Fatalf("relation query failed: %s", text)
	}
	foundAdmin := false
	for _, raw := range byRel["relations"].([]any) {
		relation := raw.(map[string]any)
		if relation["relation"] == "admin_to" {
			foundAdmin = true
			from := relation["from"].(map[string]any)
			to := relation["to"].(map[string]any)
			if from["kind"] != "group" || to["kind"] != "computer" {
				t.Fatalf("admin_to endpoints = %#v", relation)
			}
		}
	}
	if !foundAdmin {
		t.Fatalf("admin_to relation missing: %#v", byRel)
	}
	trusts, text, isErr := callIdentityTool(t, s, base, taskID, identityQueryToolName, map[string]any{
		"relation": "trusts",
	})
	if isErr || len(trusts["relations"].([]any)) != 1 {
		t.Fatalf("trusts query = %#v text=%s", trusts, text)
	}
	contains, text, isErr := callIdentityTool(t, s, base, taskID, identityQueryToolName, map[string]any{
		"relation": "contains",
	})
	if isErr || len(contains["entities"].([]any)) < 2 || len(contains["relations"].([]any)) < 2 {
		t.Fatalf("contains query = %#v text=%s", contains, text)
	}

	// 重复摄取去重：不新增实体/关系，只更新。
	again, text, isErr := callIdentityTool(t, s, base, taskID, identityIngestToolName, map[string]any{
		"file": "bh.zip", "format": "bloodhound",
	})
	if isErr {
		t.Fatalf("second ingest failed: %s", text)
	}
	if again["entities_created"].(float64) != 0 || again["relations_created"].(float64) != 0 {
		t.Fatalf("second ingest created duplicates: %#v", again)
	}
	if again["entities_updated"].(float64) == 0 || again["relations_updated"].(float64) == 0 {
		t.Fatalf("second ingest did not update: %#v", again)
	}
	var entityCount int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_identity_entities WHERE task_id=$1`, taskID).Scan(&entityCount); err != nil {
		t.Fatal(err)
	}
	if entityCount != int(out["entities_created"].(float64)) {
		t.Fatalf("entity count=%d after reingest, want %v", entityCount, out["entities_created"])
	}
}

func TestIdentityIngestCertipyJSON(t *testing.T) {
	s, base := newIdentityTestServer(t)
	taskID, root := newIdentityTask(t, s)
	writeIdentityFixture(t, root, "certipy.json", []byte(identityCertipyFixture()))
	out, text, isErr := callIdentityTool(t, s, base, taskID, identityIngestToolName, map[string]any{
		"file": "certipy.json", "format": "auto", "source": "fixture-certipy",
		"evidence_refs": []any{"activity:3"},
	})
	if isErr {
		t.Fatalf("certipy ingest failed: %s", text)
	}
	if out["source"] != "certipy" || out["source_label"] != "fixture-certipy" {
		t.Fatalf("certipy source = %#v", out)
	}
	if strings.Contains(text, "CaSecret") || strings.Contains(text, "template-ticket") {
		t.Fatalf("certipy response leaked sensitive values: %s", text)
	}
	caResult, text, isErr := callIdentityTool(t, s, base, taskID, identityQueryToolName, map[string]any{
		"kind": "certificate_authority", "name": "CORP-CA",
	})
	if isErr || len(caResult["entities"].([]any)) != 1 {
		t.Fatalf("CA query = %#v text=%s", caResult, text)
	}
	ca := caResult["entities"].([]any)[0].(map[string]any)
	if ca["domain"] != "corp.local" || !strings.Contains(fmt.Sprint(ca["attributes_keys"]), "candidate_vulnerabilities") {
		t.Fatalf("CA summary = %#v", ca)
	}
	templates, text, isErr := callIdentityTool(t, s, base, taskID, identityQueryToolName, map[string]any{
		"kind": "certificate_template",
	})
	if isErr || len(templates["entities"].([]any)) != 2 {
		t.Fatalf("template query = %#v text=%s", templates, text)
	}
	var esc1, disabled bool
	for _, raw := range templates["entities"].([]any) {
		entity := raw.(map[string]any)
		switch entity["name"] {
		case "User":
			esc1 = true
			if !strings.Contains(fmt.Sprint(entity["attributes_keys"]), "candidate_vulnerabilities") || !strings.Contains(fmt.Sprint(entity["attributes_keys"]), "enabled") {
				t.Fatalf("User template attrs = %#v", entity)
			}
		case "DisabledTemplate":
			disabled = true
		}
	}
	if !esc1 || !disabled {
		t.Fatalf("templates missing: %#v", templates)
	}
	var disabledEnabled bool
	if err := s.m.pg.QueryRow(`SELECT COALESCE((attributes->>'enabled')::boolean, true) FROM task_identity_entities
WHERE task_id=$1 AND kind='certificate_template' AND name='DisabledTemplate'`, taskID).Scan(&disabledEnabled); err != nil {
		t.Fatal(err)
	}
	if disabledEnabled {
		t.Fatal("DisabledTemplate stored enabled=true")
	}
	var escCandidate string
	if err := s.m.pg.QueryRow(`SELECT attributes->'candidate_vulnerabilities'::text FROM task_identity_entities
WHERE task_id=$1 AND kind='certificate_template' AND name='User'`, taskID).Scan(&escCandidate); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(escCandidate, "ESC1") || strings.Contains(escCandidate, "ESC2") {
		t.Fatalf("ESC candidates = %s", escCandidate)
	}
	relations, text, isErr := callIdentityTool(t, s, base, taskID, identityQueryToolName, map[string]any{
		"relation": "enroll",
	})
	if isErr || len(relations["relations"].([]any)) < 3 {
		t.Fatalf("enroll relations = %#v text=%s", relations, text)
	}
	manageCA, text, isErr := callIdentityTool(t, s, base, taskID, identityQueryToolName, map[string]any{
		"relation": "manage_ca",
	})
	if isErr || len(manageCA["relations"].([]any)) != 1 {
		t.Fatalf("manage_ca relations = %#v text=%s", manageCA, text)
	}
	var findingCount int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, taskID).Scan(&findingCount); err != nil {
		t.Fatal(err)
	}
	if findingCount != 0 {
		t.Fatalf("certipy ingest created %d findings", findingCount)
	}
	// 来源与 evidence_refs 写入实体/关系。
	var source, refs string
	if err := s.m.pg.QueryRow(`SELECT source, evidence_refs::text FROM task_identity_entities
WHERE task_id=$1 AND kind='certificate_authority' AND name='CORP-CA'`, taskID).Scan(&source, &refs); err != nil {
		t.Fatal(err)
	}
	if source != "fixture-certipy" || !strings.Contains(refs, "activity:3") || !strings.Contains(refs, "artifact:certipy.json") {
		t.Fatalf("certipy provenance source=%q refs=%s", source, refs)
	}
}

func TestIdentityIngestSkipsBadRecordsAndIsolatesTasks(t *testing.T) {
	s, base := newIdentityTestServer(t)
	taskA, rootA := newIdentityTask(t, s)
	taskB, rootB := newIdentityTask(t, s)
	files := map[string]string{
		"users.json":   `{"data":[{"ObjectIdentifier":"S-1-5-21-77-1001","ObjectType":"User","Properties":{"name":"good@corp.local","domain":"corp.local"},"unknown_field":1}],"type":"users"}`,
		"bad.json":     `{not-json`,
		"unknown.json": `{"data":[{"kind":"WeirdObject","name":"x","extra":true}],"type":"whatever"}`,
	}
	zipData := buildIdentityZip(t, files)
	writeIdentityFixture(t, rootA, "mixed.zip", zipData)
	writeIdentityFixture(t, rootB, "mixed.zip", zipData)
	out, text, isErr := callIdentityTool(t, s, base, taskA, identityIngestToolName, map[string]any{"file": "mixed.zip"})
	if isErr {
		t.Fatalf("mixed ingest failed: %s", text)
	}
	if out["skipped"].(float64) < 2 || out["error_count"].(float64) < 2 {
		t.Fatalf("bad record counts = %#v", out)
	}
	if out["entities_created"].(float64) != 1 {
		t.Fatalf("good record not imported: %#v", out)
	}
	// 未知字段忽略，不进入 attributes。
	var attrs string
	if err := s.m.pg.QueryRow(`SELECT attributes::text FROM task_identity_entities WHERE task_id=$1`, taskA).Scan(&attrs); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(attrs, "unknown_field") || strings.Contains(attrs, "extra") {
		t.Fatalf("unknown fields stored: %s", attrs)
	}

	bOut, text, isErr := callIdentityTool(t, s, base, taskB, identityIngestToolName, map[string]any{"file": "mixed.zip"})
	if isErr || bOut["entities_created"].(float64) != 1 {
		t.Fatalf("task B ingest = %#v text=%s", bOut, text)
	}
	var bID int64
	if err := s.m.pg.QueryRow(`SELECT id FROM task_identity_entities WHERE task_id=$1`, taskB).Scan(&bID); err != nil {
		t.Fatal(err)
	}
	// taskA 查询看不到 taskB 的实体；按 taskB 的 entity_id 查询应报不存在。
	queryA, text, isErr := callIdentityTool(t, s, base, taskA, identityQueryToolName, map[string]any{"name": "good"})
	if isErr || len(queryA["entities"].([]any)) != 1 {
		t.Fatalf("task A query = %#v text=%s", queryA, text)
	}
	if _, text, isErr := callIdentityTool(t, s, base, taskA, identityQueryToolName, map[string]any{"entity_id": bID}); !isErr || !strings.Contains(text, "不属于当前任务") {
		t.Fatalf("cross-task entity query accepted: %s", text)
	}
}

func TestIdentityIngestRejectsUnsafePathsZipSlipAndSize(t *testing.T) {
	s, base := newIdentityTestServer(t)
	taskID, root := newIdentityTask(t, s)
	writeIdentityFixture(t, root, "ok.json", []byte(`{"data":[],"type":"users"}`))

	for _, payload := range []map[string]any{
		{"file": "../outside.json"},
		{"file": "/etc/passwd"},
		{"file": "https://example.test/bh.zip"},
		{"file": "ok.json", "format": "bad-format"},
		{"file": ""},
	} {
		if _, text, isErr := callIdentityTool(t, s, base, taskID, identityIngestToolName, payload); !isErr {
			t.Fatalf("unsafe payload accepted: %#v -> %s", payload, text)
		}
	}

	// zip slip 条目拒绝。
	slip := buildIdentityZip(t, map[string]string{
		"../evil.json": `{"data":[{"ObjectIdentifier":"S-1-5-21-9-1","ObjectType":"User","Properties":{"name":"evil"}}],"type":"users"}`,
	})
	writeIdentityFixture(t, root, "slip.zip", slip)
	if _, text, isErr := callIdentityTool(t, s, base, taskID, identityIngestToolName, map[string]any{"file": "slip.zip"}); !isErr || !strings.Contains(text, "穿越") {
		t.Fatalf("zip slip accepted: %s", text)
	}

	// 符号链接拒绝（无创建权限的环境跳过这一子项）。
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.json")
	if err := os.Symlink(outside, link); err == nil {
		if _, text, isErr := callIdentityTool(t, s, base, taskID, identityIngestToolName, map[string]any{"file": "link.json"}); !isErr || !strings.Contains(text, "符号链接") {
			t.Fatalf("symlink accepted: %s", text)
		}
	}

	// 超过 32MiB 的文件在读取前拒绝。
	big := filepath.Join(root, "big.json")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(identityMaxArtifactBytes + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	if _, text, isErr := callIdentityTool(t, s, base, taskID, identityIngestToolName, map[string]any{"file": "big.json"}); !isErr || !strings.Contains(text, "MiB") {
		t.Fatalf("oversized file accepted: %s", text)
	}

	// 缺少任务上下文。
	if _, text, isErr := callIdentityTool(t, s, base, 0, identityIngestToolName, map[string]any{"file": "ok.json"}); !isErr || !strings.Contains(text, "任务上下文") {
		t.Fatalf("missing task context accepted: %s", text)
	}
}

func TestIdentityIngestDirectoryLimitAndQueryTruncation(t *testing.T) {
	s, base := newIdentityTestServer(t)
	taskID, root := newIdentityTask(t, s)
	writeIdentityFixture(t, root, "bhd/users.json", []byte(`{"data":[
 {"ObjectIdentifier":"S-1-5-21-88-1","ObjectType":"User","Properties":{"name":"u1@corp.local","domain":"corp.local"}},
 {"ObjectIdentifier":"S-1-5-21-88-2","ObjectType":"User","Properties":{"name":"u2@corp.local","domain":"corp.local"}},
 {"ObjectIdentifier":"S-1-5-21-88-3","ObjectType":"Group","Properties":{"name":"g1@corp.local","domain":"corp.local"}}
],"type":"users"}`))
	writeIdentityFixture(t, root, "bhd/groups.json", []byte(`{"data":[
 {"ObjectIdentifier":"S-1-5-21-88-3","ObjectType":"Group","Properties":{"name":"g1@corp.local","domain":"corp.local"},
  "Members":[{"ObjectIdentifier":"S-1-5-21-88-1","ObjectType":"User"},{"ObjectIdentifier":"S-1-5-21-88-2","ObjectType":"User"}]}
],"type":"groups"}`))
	out, text, isErr := callIdentityTool(t, s, base, taskID, identityIngestToolName, map[string]any{
		"file": "bhd", "format": "bloodhound", "limit": 2,
	})
	if isErr {
		t.Fatalf("directory ingest failed: %s", text)
	}
	if out["truncated"] != true || out["entities_created"].(float64) != 2 {
		t.Fatalf("limit truncation = %#v", out)
	}
	// 目录内共 3 个实体、2 条关系；实体限制为 2 后，关系端点被截断跳过。
	if out["files_processed"].(float64) != 2 {
		t.Fatalf("directory files = %#v", out)
	}
	query, text, isErr := callIdentityTool(t, s, base, taskID, identityQueryToolName, map[string]any{"limit": 1})
	if isErr {
		t.Fatalf("query failed: %s", text)
	}
	if query["limit"].(float64) != 1 || query["truncated"] != true || len(query["entities"].([]any)) != 1 {
		t.Fatalf("query limit/truncation = %#v", query)
	}
	clamped, text, isErr := callIdentityTool(t, s, base, taskID, identityQueryToolName, map[string]any{"limit": 999})
	if isErr || clamped["limit"].(float64) != identityQueryMaxLimit {
		t.Fatalf("query limit max clamp = %#v text=%s", clamped, text)
	}
	_, text, isErr = callIdentityTool(t, s, base, taskID, identityQueryToolName, map[string]any{"kind": "bogus"})
	if !isErr || !strings.Contains(text, "字段校验失败") {
		t.Fatalf("bad kind query accepted: %s", text)
	}
}

func TestIdentityToolsSeedBindingsAndHealth(t *testing.T) {
	s, _ := newIdentityTestServer(t)
	pg := s.m.pg
	toolNames := []string{identityIngestToolName, identityQueryToolName}
	oldRows := map[string]*db.Tool{}
	for _, name := range toolNames {
		old, err := pg.GetTool(name)
		if err != nil {
			t.Fatal(err)
		}
		oldRows[name] = old
	}
	const custom = "custom-identity-agent"
	t.Cleanup(func() {
		for _, name := range toolNames {
			_ = pg.RemoveAgentFromTool(custom, name)
			if old := oldRows[name]; old != nil {
				bindings, _ := json.Marshal(old.Agents)
				_ = pg.UpdateTool(old.Key, old.Description, old.Schema, bindings, old.Enabled)
			} else {
				_, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, name)
			}
		}
	})
	if _, err := pg.Exec(`DELETE FROM tools WHERE key = ANY($1)`, toolNames); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting("identity_tools_v1", "false"); err != nil {
		t.Fatal(err)
	}
	s.seedIdentityTools()
	for _, name := range toolNames {
		row, err := pg.GetTool(name)
		if err != nil || row == nil {
			t.Fatalf("tool %s after seed=%+v err=%v", name, row, err)
		}
		for _, want := range []string{"worker", "planner"} {
			if !contains(row.Agents, want) {
				t.Fatalf("%s default agents=%v missing %s", name, row.Agents, want)
			}
		}
		for _, unwanted := range []string{"auto", "watchdog", "reporter"} {
			if contains(row.Agents, unwanted) {
				t.Fatalf("%s default agents=%v must not include %s", name, row.Agents, unwanted)
			}
		}
	}
	if err := pg.AddAgentToToolBinding(custom, toolNames); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting("identity_tools_v1", "false"); err != nil {
		t.Fatal(err)
	}
	s.seedIdentityTools()
	for _, name := range toolNames {
		row, err := pg.GetTool(name)
		if err != nil || row == nil {
			t.Fatalf("tool %s after second seed=%+v err=%v", name, row, err)
		}
		for _, want := range []string{"worker", "planner", custom} {
			if !contains(row.Agents, want) {
				t.Fatalf("%s custom binding not preserved: %v missing %s", name, row.Agents, want)
			}
		}
	}
	if value, _, _ := pg.GetSetting("identity_tools_v1"); value != "true" {
		t.Fatalf("seed flag=%q", value)
	}
	// 一次性标记：之后移除 worker 绑定不会被再次补回。
	if err := pg.RemoveAgentFromTool("worker", identityIngestToolName); err != nil {
		t.Fatal(err)
	}
	s.seedIdentityTools()
	row, err := pg.GetTool(identityIngestToolName)
	if err != nil || row == nil || contains(row.Agents, "worker") {
		t.Fatalf("seeded flag was not respected: %+v err=%v", row, err)
	}
	// 恢复 worker 供健康检查（runtime 工具应无未播种漂移）。
	if err := pg.AddAgentToToolBinding("worker", []string{identityIngestToolName}); err != nil {
		t.Fatal(err)
	}

	hostTools, _ := s.hostTools()
	for _, name := range toolNames {
		found := false
		for _, tool := range hostTools {
			if tool.Name() == name {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%s missing from runtime host tools", name)
		}
	}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/tools/health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("tool health status=%d body=%s", rec.Code, rec.Body.String())
	}
	var health struct {
		MissingRuntime  []string `json:"missing_runtime"`
		UnseededRuntime []string `json:"unseeded_runtime"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(append(append([]string{}, health.MissingRuntime...), health.UnseededRuntime...), ",")
	for _, name := range toolNames {
		if strings.Contains(joined, name) {
			t.Fatalf("tool health reported %s as drift: %s", name, joined)
		}
	}
}
