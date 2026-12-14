package agent

import (
	"sort"

	"github.com/Autumn-27/artex/db"
)

// dimensionCoverageMaxBytes bounds the read-only matrix, independent of the
// planner overview's overall budget.
const dimensionCoverageMaxBytes = 4096

// dimensionCoverage is the WP7 read-only applicability matrix. It reads the
// task's assets and current exploration graph, credits only intents/findings
// that declared a classified dimension, and never writes or triggers work.
func (t *ToolSet) dimensionCoverage() map[string]any {
	out := map[string]any{
		"assets":          0,
		"dimensions":      []map[string]any{},
		"untested":        []string{},
		"zero_yield":      []string{},
		"unknown_intents": 0,
		"note":            "只读矩阵；不产生执行权限",
	}
	if t == nil || t.ts == nil || t.taskID <= 0 {
		return out
	}
	var assets []*db.Asset
	if t.as != nil {
		// Same denominator as graph_overview.coverage: the task scope plus direct
		// sources, not task_ids membership. A read failure yields the empty
		// matrix: never invent a gap.
		assets, _ = t.as.ListScopeAssetsWithSources(t.taskID)
	}
	out["assets"] = len(assets)

	applicable := make(map[string]int, len(DimensionNames))
	var overrides map[int64]map[string]bool
	if t.as != nil {
		overrides, _ = t.as.ListTaskAssetDimensions(t.taskID)
	}
	for _, a := range assets {
		web, host, domain := assetClasses(a)
		explicit := overrides[a.ID]
		for _, d := range DimensionNames {
			if len(explicit) > 0 {
				if explicit[d] {
					applicable[d]++
				}
				continue
			}
			if dimensionAppliesToAsset(d, web, host, domain) {
				applicable[d]++
			}
		}
	}

	intentsByDim := map[string]int{}
	running := map[string]bool{}
	open := map[string]bool{}
	doneProductive := map[string]bool{}
	doneDry := map[string]bool{}
	blocked := map[string]bool{}
	unknown := 0
	productive, _ := t.ts.ProductiveIntents()
	for _, n := range allNodesOfKind(t.ts, db.KindIntent) {
		dim, known := intentDimension(n)
		if !known {
			unknown++
			continue
		}
		intentsByDim[dim]++
		switch n.State {
		case "running":
			running[dim] = true
		case "open", "paused":
			open[dim] = true
		case "blocked":
			// 尝试过但被外部故障/模型失败阻断：既不是 untested，也不是跑干。
			blocked[dim] = true
		case "exhausted", "stopped":
			// 中途结束、只写回部分信息：按零产出计，避免被当成已覆盖。
			doneDry[dim] = true
		case "done":
			if productive[n.ID] {
				doneProductive[dim] = true
			} else {
				doneDry[dim] = true
			}
		}
	}
	out["unknown_intents"] = unknown

	findingsByDim := map[string]int{}
	for _, n := range allNodesOfKind(t.ts, db.KindFinding) {
		if dim, known := intentDimension(n); known {
			findingsByDim[dim]++
		}
	}

	rows := make([]map[string]any, 0, len(DimensionNames))
	for _, d := range DimensionNames {
		if applicable[d] == 0 {
			continue // 不适用维度不计入缺口，也不出现在矩阵里
		}
		status := "untested"
		switch {
		case findingsByDim[d] > 0:
			status = "finding"
		case running[d]:
			status = "running"
		case open[d]:
			status = "open"
		case doneProductive[d]:
			status = "done"
		case blocked[d]:
			status = "blocked"
		case doneDry[d]:
			status = "zero_yield"
		}
		rows = append(rows, map[string]any{
			"dimension":         d,
			"applicable_assets": applicable[d],
			"status":            status,
			"intents":           intentsByDim[d],
			"findings":          findingsByDim[d],
		})
	}
	out["dimensions"] = rows
	out["dimensions_total"] = len(rows)
	out["dimensions_returned"] = len(rows)
	out["dimensions_truncated"] = false
	out["query"] = map[string]any{"task_id": t.taskID, "source": "task_assets"}

	untested := []string{}
	zeroYield := []string{}
	blockedDims := []string{}
	for _, row := range rows {
		d, _ := row["dimension"].(string)
		switch row["status"] {
		case "untested":
			untested = append(untested, d)
		case "zero_yield":
			zeroYield = append(zeroYield, d)
		case "blocked":
			blockedDims = append(blockedDims, d)
		}
	}
	sort.SliceStable(untested, func(i, j int) bool {
		if applicable[untested[i]] != applicable[untested[j]] {
			return applicable[untested[i]] > applicable[untested[j]]
		}
		return dimensionWeight(untested[i]) > dimensionWeight(untested[j])
	})
	out["untested"] = untested
	out["zero_yield"] = zeroYield
	out["blocked"] = blockedDims
	return capDimensionCoverage(out)
}

// dimensionWeight orders equal-asset untested dimensions. The first version
// treats every dimension as equally important.
func dimensionWeight(string) int { return 1 }

// assetClasses classifies one asset into the three applicability groups:
// web-facing, host/network, and domain/subdomain.
func assetClasses(a *db.Asset) (web, host, domain bool) {
	if a == nil {
		return false, false, false
	}
	web = a.Type == "app" || a.Type == "service" || a.Type == "endpoint" ||
		a.URL != "" || a.Domain != ""
	// An HTTP service is already web-facing; a service record without a URL is a
	// network service identified by address/port.
	host = a.Type == "ip" ||
		(a.Type == "service" && a.URL == "" && (a.IP != "" || a.Port != nil))
	domain = a.Type == "root_domain" || a.Type == "subdomain" || a.Type == "domain" ||
		a.RootDomain != ""
	return web, host, domain
}

func dimensionAppliesToAsset(dimension string, web, host, domain bool) bool {
	switch dimension {
	case DimensionRecon, DimensionDataExport:
		return web || host || domain
	case DimensionAuthz, DimensionInjection, DimensionUpload, DimensionSSRF,
		DimensionRCE, DimensionPayment:
		return web
	case DimensionCredentialReuse, DimensionPrivesc, DimensionLateral:
		return host
	default:
		return false
	}
}

// allNodesOfKind returns every local node of a kind, newest first, paging past
// ListByKind's fixed per-call limit so old intents/findings still count.
func allNodesOfKind(store *db.ExplorationStore, kind string) []*db.Node {
	if store == nil {
		return nil
	}
	const batch = 300
	cursor := int64(0)
	out := []*db.Node{}
	for {
		page, more, err := store.ListByKindPage(kind, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		out = append(out, page...)
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// capDimensionCoverage deterministically trims list entries when the matrix
// exceeds its own budget. Scalar counts and the note stay intact.
func capDimensionCoverage(out map[string]any) map[string]any {
	fits := func() bool { return overviewJSONSize(out) <= dimensionCoverageMaxBytes }
	if fits() {
		return out
	}
	for _, key := range []string{"untested", "zero_yield", "blocked"} {
		if list, ok := out[key].([]string); ok && len(list) > 8 {
			out[key] = list[:8]
		}
		if fits() {
			return out
		}
	}
	if rows, ok := out["dimensions"].([]map[string]any); ok {
		total := len(rows)
		for len(rows) > 0 && !fits() {
			rows = rows[:len(rows)-1]
			out["dimensions"] = rows
		}
		out["dimensions_total"] = total
		out["dimensions_returned"] = len(rows)
		out["dimensions_truncated"] = len(rows) < total
	}
	return out
}
