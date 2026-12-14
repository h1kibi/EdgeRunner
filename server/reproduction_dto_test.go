package server

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestFindingFromDBIncludesReproduction(t *testing.T) {
	f := &db.DBFinding{
		ID:       42,
		Severity: db.SeverityHigh,
		Status:   db.FindingPending,
		Reproduction: db.Reproduction{
			EntryPoint:    "GET /api/orders?user_id=2",
			Prerequisites: []string{"已登录普通用户身份 A"},
			Steps: []db.ReproductionStep{{
				Request:        "GET /api/orders?user_id=2 HTTP/1.1",
				Response:       "HTTP/1.1 200 OK",
				Expected:       "返回另一用户的订单",
				Proves:         "L3 越权读取",
				EvidenceRefs:   []string{"traffic:abc123", "activity:456"},
				TrafficID:      "abc123",
				EvidenceStatus: db.ReproductionEvidenceUnverified,
			}},
		},
	}
	dto := findingFromDB(f, nil)
	if dto.Reproduction == nil || len(dto.Reproduction.Steps) != 1 {
		t.Fatalf("reproduction = %+v", dto.Reproduction)
	}
	if dto.ReproductionStatus != db.ReproductionComplete {
		t.Fatalf("status = %q", dto.ReproductionStatus)
	}
	step := dto.Reproduction.Steps[0]
	if step.TrafficID != "abc123" || step.EvidenceStatus != db.ReproductionEvidenceUnverified {
		t.Fatalf("step = %+v", step)
	}
	if len(step.EvidenceRefs) != 2 || step.EvidenceRefs[0] != "traffic:abc123" {
		t.Fatalf("evidence refs = %v", step.EvidenceRefs)
	}

	legacy := findingFromDB(&db.DBFinding{ID: 43, Severity: db.SeverityCritical}, nil)
	if legacy.Reproduction != nil || legacy.ReproductionStatus != db.ReproductionIncomplete {
		t.Fatalf("legacy reproduction = %+v status=%q", legacy.Reproduction, legacy.ReproductionStatus)
	}
}

func TestFindingDTOReadsReproductionFromNodePayload(t *testing.T) {
	payload, err := json.Marshal(map[string]any{
		"vulnclass":           "RCE",
		"severity":            "critical",
		"summary":             "命令执行",
		"reproduction_status": "incomplete",
	})
	if err != nil {
		t.Fatal(err)
	}
	dto := findingDTO(&db.Node{ID: 9, Kind: db.KindFinding, Payload: payload})
	if dto.Reproduction != nil || dto.ReproductionStatus != db.ReproductionIncomplete {
		t.Fatalf("dto reproduction = %+v status=%q", dto.Reproduction, dto.ReproductionStatus)
	}

	withSteps, err := json.Marshal(map[string]any{
		"vulnclass": "RCE", "severity": "critical",
		"reproduction": map[string]any{
			"entry_point": "POST /admin/exec",
			"steps": []map[string]any{{
				"request":         "POST /admin/exec HTTP/1.1",
				"response":        "HTTP/1.1 200 OK",
				"expected":        "命令执行回显",
				"proves":          "RCE 成立",
				"traffic_id":      "abc123",
				"evidence_status": "verified",
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	dto = findingDTO(&db.Node{ID: 10, Kind: db.KindFinding, Payload: withSteps})
	if dto.Reproduction == nil || dto.ReproductionStatus != db.ReproductionComplete {
		t.Fatalf("dto reproduction = %+v status=%q", dto.Reproduction, dto.ReproductionStatus)
	}
	if dto.Reproduction.Steps[0].TrafficID != "abc123" || dto.Reproduction.Steps[0].EvidenceStatus != db.ReproductionEvidenceVerified {
		t.Fatalf("step = %+v", dto.Reproduction.Steps[0])
	}
}
