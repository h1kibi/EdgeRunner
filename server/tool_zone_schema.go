package server

import (
	"encoding/json"
	"log"
)

// seedNetworkZoneToolSchema adds or refreshes the optional network_zone property
// on the credential-facing tools. The v2 flag re-seeds databases that already
// have the v1 property so its description matches the enforcement semantics:
// network_zone records provenance, while the authentication budget is merged
// across zones. It preserves every other property and binding, and runs once per
// flag version so a later manual removal survives.
func (s *Server) seedNetworkZoneToolSchema() {
	const flag = "credential_network_zone_schema_v2"
	const legacyFlag = "credential_network_zone_schema_v1"
	v2, _, _ := s.m.pg.GetSetting(flag)
	// An explicit v1=false asks for the seed to run again. Deployments that ran
	// the older seed keep both markers true and skip this pass.
	if v2 == "true" {
		if v1, _, _ := s.m.pg.GetSetting(legacyFlag); v1 != "false" {
			return
		}
	}
	property, err := json.Marshal(map[string]any{
		"type": "string",
		"description": "可选：仅记录本次执行所在的信任区用于溯源；认证预算按凭据×身份×目标×协议跨区合并，" +
			"不因换区重置（取 graph_overview/credential_matrix 的 network_zone）",
	})
	if err != nil {
		log.Printf("[credential] network_zone schema: %v", err)
		return
	}
	for _, key := range []string{"credential_verify", "session_login", "ssh_exec", "db_inspect"} {
		if _, err := s.m.pg.Exec(`UPDATE tools
SET schema=jsonb_set(schema,ARRAY['properties','network_zone'],$1::jsonb,true), updated_at=now()
WHERE key=$2 AND system`,
			string(property), key); err != nil {
			log.Printf("[credential] %s network_zone schema: %v", key, err)
			return
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
	// Keep the v1 marker truthful for deployments that ran the older seed; the
	// property is present after this pass either way.
	_ = s.m.pg.SetSetting("credential_network_zone_schema_v1", "true")
}
