package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	scanMaxBytes     = 16 << 20
	scanDefaultLimit = 1000
	scanMaxLimit     = 10000
)

type scanFactSpec struct {
	Asset      map[string]any
	Target     string
	Summary    string
	Detail     string
	FactType   string
	Confidence string
	State      string
	Key        string
}

func (t *ToolSet) ingestScan() actool.CoreTool {
	return writeTool("ingest_scan",
		"把任务目录内的扫描产物确定性登记为资产与探索事实/假设（nmap XML、nuclei JSONL、httpx JSONL、ffuf JSON、BBOT JSONL、katana JSONL）。不会写 finding；nuclei/ffuf 命中只作为 inferred 候选，katana 端点只登记为资产与 observation 事实。同一文件重复摄取按 dedupe key 去重。存在任务或项目范围时只导入范围内目标，第三方与越界结果只计数供人工审查。",
		obj(map[string]any{
			"format":     map[string]any{"type": "string", "enum": []string{"nmap_xml", "nuclei_jsonl", "httpx_jsonl", "ffuf_json", "bbot_jsonl", "katana_jsonl"}, "description": "扫描产物格式"},
			"file":       str("任务目录内相对路径，可带 artifact: 前缀"),
			"source":     str("来源标签，默认 scan:<format>"),
			"scope":      str("必填：扫描命令、范围与覆盖情况，写入事实 payload 供复核"),
			"scanned_at": str("可选：扫描开始或产物生成时间（RFC3339）；省略时按摄取时间记录并标注来源"),
			"limit":      intp("最多处理的记录数，默认 1000，最大 10000"),
			"dry_run":    map[string]any{"type": "boolean", "description": "只解析/计数，不写资产与事实"},
		}, "format", "file"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil || t.taskID <= 0 {
				return actool.Errorf("ingest_scan 需要任务上下文"), nil
			}
			if t.as == nil {
				return actool.Errorf("ingest_scan 需要任务资产账本；当前运行未配置"), nil
			}
			var a struct {
				Format    string `json:"format"`
				File      string `json:"file"`
				Source    string `json:"source"`
				Scope     string `json:"scope"`
				ScannedAt string `json:"scanned_at"`
				Limit     int    `json:"limit"`
				DryRun    bool   `json:"dry_run"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("ingest_scan 参数不是合法 JSON：" + err.Error()), nil
			}
			format := strings.ToLower(strings.TrimSpace(a.Format))
			switch format {
			case "nmap_xml", "nuclei_jsonl", "httpx_jsonl", "ffuf_json", "bbot_jsonl", "katana_jsonl":
			default:
				return actool.Errorf("format 必须是 nmap_xml、nuclei_jsonl、httpx_jsonl、ffuf_json、bbot_jsonl 或 katana_jsonl"), nil
			}
			source := strings.TrimSpace(a.Source)
			if source == "" {
				source = "scan:" + format
			}
			scope := strings.TrimSpace(a.Scope)
			if scope == "" {
				return actool.Errorf("ingest_scan 必须提供 scope，说明扫描命令、范围与覆盖情况"), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = scanDefaultLimit
			}
			if limit > scanMaxLimit {
				limit = scanMaxLimit
			}
			root := t.taskRoot()
			if root == "" {
				return actool.Errorf("ingest_scan 需要任务工作目录"), nil
			}
			data, err := readScanArtifact(root, a.File)
			if err != nil {
				return actool.Errorf("读取扫描文件失败：" + err.Error()), nil
			}
			specs, parsed, parseErrors, err := parseScanFile(format, source, data, limit)
			if err != nil {
				return actool.Errorf("解析扫描文件失败：" + err.Error()), nil
			}
			if len(data) > 0 && parsed == 0 && len(parseErrors) > 0 {
				return actool.Errorf("解析扫描文件失败：" + parseErrors[0]), nil
			}
			parseErrors = scanTrimErrors(parseErrors)
			out := map[string]any{
				"format": format, "source": source, "scope": scope,
				"parsed": parsed, "imported_assets": 0, "imported_facts": 0, "deduped": 0,
				"errors": parseErrors, "error_count": len(parseErrors),
				"coverage": map[string]any{"parsed": parsed, "limit": limit, "truncated": parsed >= limit},
			}
			scannedAt := time.Now().UTC()
			scannedAtSource := "ingest"
			if raw := strings.TrimSpace(a.ScannedAt); raw != "" {
				parsedAt, err := time.Parse(time.RFC3339, raw)
				if err != nil {
					return actool.Errorf("scanned_at 必须是 RFC3339 时间：" + raw), nil
				}
				scannedAt, scannedAtSource = parsedAt.UTC(), "artifact"
			}
			out["scanned_at"] = scannedAt.Format(time.RFC3339)
			out["scanned_at_source"] = scannedAtSource
			plan, err := t.classifyScanSpecs(specs)
			if err != nil {
				return actool.Errorf("读取任务范围失败：" + err.Error()), nil
			}
			out["scope_summary"] = plan.counts.asMap()
			out["skipped_samples"] = plan.skipped
			out["scope_note"] = scanScopeNote
			if coverage, ok := out["coverage"].(map[string]any); ok {
				coverage["scope"] = plan.counts.asMap()
			}
			if a.DryRun {
				out["dry_run"] = true
				out["sample"] = scanSample(specs, plan.decisions, 5)
				return jsonResult(out)
			}
			if len(plan.keptSpecs) == 0 {
				out["sample"] = scanSample(specs, plan.decisions, 5)
				return jsonResult(out)
			}
			existing, err := t.ts.FactDedupeKeys(source, scanMaxLimit*10)
			if err != nil {
				return actool.Errorf("读取已摄取扫描事实失败：" + err.Error()), nil
			}
			assetIDs, assetErrors, importedAssets, err := t.ingestScanAssets(ctx, plan.keptSpecs)
			if err != nil {
				return actool.Errorf("写入扫描资产失败：" + err.Error()), nil
			}
			out["imported_assets"] = importedAssets
			if len(assetErrors) > 0 {
				all := scanTrimErrors(append(append([]string{}, parseErrors...), assetErrors...))
				out["errors"] = all
				out["error_count"] = len(all)
			}
			importedFacts, deduped := 0, 0
			factErrors := make([]string, 0, 8)
			for index, spec := range plan.keptSpecs {
				if spec.Key == "" || existing[spec.Key] {
					deduped++
					continue
				}
				decision := plan.keptDecisions[index]
				assetID := int64(0)
				if index < len(assetIDs) {
					assetID = assetIDs[index]
				}
				if assetID <= 0 {
					factErrors = append(factErrors, "资产未写入，跳过事实："+spec.Summary)
					continue
				}
				payload := map[string]any{
					"fact_type": spec.FactType, "summary": spec.Summary, "detail": spec.Detail,
					"confidence": spec.Confidence, "source": source, "format": format,
					"scope": scope, "scanned_at": scannedAt.Format(time.RFC3339),
					"scanned_at_source": scannedAtSource,
					"dedupe_key":        spec.Key, "target": spec.Target, "scan_asset_id": assetID,
					"scope_status": decision.Status, "scope_basis": decision.Basis,
				}
				nodeID, err := t.ts.AddNodeLinked(db.KindFact, payload, 5, spec.State,
					t.worker, []int64{assetID}, t.ownerNode, db.RelYields)
				if err != nil {
					factErrors = append(factErrors, "写入事实失败："+err.Error())
					continue
				}
				_ = nodeID
				existing[spec.Key] = true
				importedFacts++
			}
			out["imported_facts"] = importedFacts
			out["deduped"] = deduped
			if len(factErrors) > 0 {
				base, _ := out["errors"].([]string)
				all := scanTrimErrors(append(append([]string{}, base...), factErrors...))
				out["errors"] = all
				out["error_count"] = len(all)
			}
			out["sample"] = scanSample(specs, plan.decisions, 5)
			return jsonResult(out)
		})
}

func readScanArtifact(root, file string) ([]byte, error) {
	rel, err := db.ValidateArtifactPath(strings.TrimPrefix(strings.TrimSpace(file), "artifact:"))
	if err != nil {
		return nil, err
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("打开任务目录：%w", err)
	}
	defer dir.Close()
	f, err := dir.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("file 必须是普通文件")
	}
	if info.Size() > scanMaxBytes {
		return nil, fmt.Errorf("扫描文件超过 16 MiB 上限")
	}
	data, err := io.ReadAll(io.LimitReader(f, scanMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > scanMaxBytes {
		return nil, fmt.Errorf("扫描文件超过 16 MiB 上限")
	}
	return data, nil
}

func (t *ToolSet) ingestScanAssets(ctx context.Context, specs []scanFactSpec) ([]int64, []string, int, error) {
	assets := make([]map[string]any, 0, len(specs))
	for _, spec := range specs {
		assets = append(assets, spec.Asset)
	}
	raw, err := json.Marshal(map[string]any{"assets": assets})
	if err != nil {
		return nil, nil, 0, err
	}
	res, err := t.insertAssets().Call(ctx, raw, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	var parsed struct {
		Results []struct {
			Index int   `json:"index"`
			ID    int64 `json:"id"`
		} `json:"results"`
		Errors []struct {
			Index int    `json:"index"`
			Error string `json:"error"`
		} `json:"errors"`
	}
	if text := strings.TrimSpace(res.Flatten()); text != "" {
		if err := json.Unmarshal([]byte(text), &parsed); err != nil {
			return nil, nil, 0, fmt.Errorf("insert_assets 返回无法解析：%w", err)
		}
	}
	ids := make([]int64, len(specs))
	for _, item := range parsed.Results {
		if item.Index >= 0 && item.Index < len(ids) {
			ids[item.Index] = item.ID
		}
	}
	errs := make([]string, 0, len(parsed.Errors))
	for _, item := range parsed.Errors {
		errs = append(errs, fmt.Sprintf("资产 %d：%s", item.Index, item.Error))
	}
	return ids, errs, len(parsed.Results), nil
}

func scanSample(specs []scanFactSpec, decisions []scanScopeDecision, limit int) []map[string]any {
	out := make([]map[string]any, 0, limit)
	for index, spec := range specs {
		if len(out) >= limit {
			break
		}
		if index < len(decisions) {
			decision := decisions[index]
			if decision.Status == scanScopeThirdParty || decision.Status == scanScopeOutOfScope {
				// 跳过的扫描结果只返回目标与分类，不带扫描正文，避免泄露敏感值。
				out = append(out, map[string]any{
					"target": scanSampleTarget(spec.Target), "scope_status": decision.Status,
					"scope_basis": decision.Basis, "reason": decision.Reason,
				})
				continue
			}
		}
		item := map[string]any{
			"target": spec.Target, "fact_type": spec.FactType,
			"confidence": spec.Confidence, "summary": truncRunesValue(spec.Summary, 160),
		}
		if index < len(decisions) {
			item["scope_status"] = decisions[index].Status
			item["scope_basis"] = decisions[index].Basis
		}
		out = append(out, item)
	}
	return out
}

func parseScanFile(format, source string, data []byte, limit int) ([]scanFactSpec, int, []string, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, 0, nil, nil
	}
	switch format {
	case "nmap_xml":
		return parseNmapXML(source, data, limit)
	case "nuclei_jsonl":
		return parseNucleiJSONL(source, data, limit)
	case "httpx_jsonl":
		return parseHttpxJSONL(source, data, limit)
	case "ffuf_json":
		return parseFfufJSON(source, data, limit)
	case "bbot_jsonl":
		return parseBBOTJSONL(source, data, limit)
	case "katana_jsonl":
		return parseKatanaJSONL(source, data, limit)
	}
	return nil, 0, nil, fmt.Errorf("unsupported format %q", format)
}

func scanURLAsset(rawURL string) map[string]any {
	return map[string]any{"type": "service", "url": strings.TrimSpace(rawURL)}
}

func scanHostPortAsset(host string, port int, service, protocol string) map[string]any {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		return map[string]any{
			"type": "ip", "ip": ip.String(),
			"open_ports": []map[string]any{{"port": port, "service": service}},
		}
	}
	if protocol == "" {
		protocol = "tcp"
	}
	return map[string]any{
		"type": "service", "domain": host, "port": port,
		"service_name": service, "proto": protocol,
	}
}

func scanDedupeKey(format, source, target, detail string) string {
	return format + "|" + source + "|" + strings.TrimSpace(target) + "|" + strings.TrimSpace(detail)
}

func parseNucleiJSONL(source string, data []byte, limit int) ([]scanFactSpec, int, []string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	specs := make([]scanFactSpec, 0, min(limit, 64))
	errors := make([]string, 0, 4)
	parsed := 0
	for scanner.Scan() {
		if parsed >= limit {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var item struct {
			TemplateID string `json:"template-id"`
			Info       struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			} `json:"info"`
			MatchedAt string `json:"matched-at"`
			Host      string `json:"host"`
			Type      string `json:"type"`
		}
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			errors = append(errors, "nuclei 行解析失败："+err.Error())
			continue
		}
		parsed++
		target := strings.TrimSpace(item.MatchedAt)
		if target == "" {
			target = strings.TrimSpace(item.Host)
		}
		if target == "" {
			errors = append(errors, "nuclei 结果缺少 matched-at/host")
			continue
		}
		asset := scanURLAsset(target)
		if !strings.Contains(target, "://") {
			asset = scanURLAsset("http://" + target)
		}
		summary := fmt.Sprintf("nuclei 候选：%s [%s] %s", item.Info.Name, item.Info.Severity, item.TemplateID)
		specs = append(specs, scanFactSpec{
			Asset: asset, Target: target, Summary: summary,
			Detail:   "扫描器命中只作为候选，必须实际验证后才能成为 finding",
			FactType: db.FactTypeHypothesis, Confidence: "inferred", State: "confirmed",
			Key: scanDedupeKey("nuclei", source, target, item.TemplateID),
		})
	}
	return specs, parsed, errors, scanner.Err()
}

func parseHttpxJSONL(source string, data []byte, limit int) ([]scanFactSpec, int, []string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	specs := make([]scanFactSpec, 0, min(limit, 64))
	errors := make([]string, 0, 4)
	parsed := 0
	for scanner.Scan() {
		if parsed >= limit {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var item struct {
			URL        string          `json:"url"`
			Input      string          `json:"input"`
			Host       string          `json:"host"`
			Port       json.RawMessage `json:"port"`
			StatusCode int             `json:"status_code"`
			Title      string          `json:"title"`
			Tech       json.RawMessage `json:"tech"`
		}
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			errors = append(errors, "httpx 行解析失败："+err.Error())
			continue
		}
		parsed++
		target := strings.TrimSpace(item.URL)
		if target == "" {
			target = strings.TrimSpace(item.Input)
		}
		if target == "" {
			errors = append(errors, "httpx 结果缺少 url/input")
			continue
		}
		tech := scanStringList(item.Tech)
		detail := fmt.Sprintf("status=%d title=%s tech=%s", item.StatusCode, item.Title, strings.Join(tech, ","))
		specs = append(specs, scanFactSpec{
			Asset: scanURLAsset(target), Target: target,
			Summary: fmt.Sprintf("httpx 观察到 %s：%s", target, detail),
			Detail:  detail, FactType: db.FactTypeObservation, Confidence: "observed", State: "confirmed",
			Key: scanDedupeKey("httpx", source, target, ""),
		})
	}
	return specs, parsed, errors, scanner.Err()
}

func parseFfufJSON(source string, data []byte, limit int) ([]scanFactSpec, int, []string, error) {
	var payload struct {
		Results []struct {
			URL    string `json:"url"`
			Input  string `json:"input"`
			Status int    `json:"status"`
			Length int    `json:"length"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, 0, nil, err
	}
	specs := make([]scanFactSpec, 0, min(limit, len(payload.Results)))
	errors := make([]string, 0, 4)
	parsed := 0
	for _, item := range payload.Results {
		if parsed >= limit {
			break
		}
		parsed++
		target := strings.TrimSpace(item.URL)
		if target == "" {
			target = strings.TrimSpace(item.Input)
		}
		if target == "" {
			errors = append(errors, "ffuf 结果缺少 url/input")
			continue
		}
		assetTarget := target
		if !strings.Contains(assetTarget, "://") {
			assetTarget = "http://" + assetTarget
		}
		detail := fmt.Sprintf("status=%d length=%d", item.Status, item.Length)
		specs = append(specs, scanFactSpec{
			Asset: scanURLAsset(assetTarget), Target: target,
			Summary: fmt.Sprintf("ffuf 候选路径 %s：%s", target, detail),
			Detail:  detail, FactType: db.FactTypeHypothesis, Confidence: "inferred", State: "confirmed",
			Key: scanDedupeKey("ffuf", source, target, ""),
		})
	}
	return specs, parsed, errors, nil
}

type nmapRun struct {
	Hosts []struct {
		Addresses []struct {
			Addr     string `xml:"addr,attr"`
			AddrType string `xml:"addrtype,attr"`
		} `xml:"address"`
		Ports []struct {
			Protocol string `xml:"protocol,attr"`
			PortID   int    `xml:"portid,attr"`
			State    struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service struct {
				Name    string `xml:"name,attr"`
				Product string `xml:"product,attr"`
				Version string `xml:"version,attr"`
			} `xml:"service"`
		} `xml:"ports>port"`
	} `xml:"host"`
}

func parseNmapXML(source string, data []byte, limit int) ([]scanFactSpec, int, []string, error) {
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, 0, nil, err
	}
	specs := make([]scanFactSpec, 0, min(limit, 64))
	errors := make([]string, 0, 4)
	parsed := 0
	for _, host := range run.Hosts {
		address := ""
		for _, item := range host.Addresses {
			if item.AddrType == "ipv4" || item.AddrType == "ipv6" {
				address = strings.TrimSpace(item.Addr)
				break
			}
		}
		if address == "" {
			errors = append(errors, "nmap host 缺少 IP 地址")
			continue
		}
		for _, port := range host.Ports {
			if parsed >= limit {
				break
			}
			if !strings.EqualFold(port.State.State, "open") {
				continue
			}
			parsed++
			service := port.Service.Name
			if service == "" {
				service = "unknown"
			}
			target := net.JoinHostPort(address, fmt.Sprint(port.PortID))
			detail := strings.TrimSpace(strings.Join(nonEmpty(service, port.Service.Product, port.Service.Version), " "))
			specs = append(specs, scanFactSpec{
				Asset:  scanHostPortAsset(address, port.PortID, service, port.Protocol),
				Target: target, Summary: fmt.Sprintf("nmap 开放端口 %s/%s %s", target, port.Protocol, detail),
				Detail: detail, FactType: db.FactTypeObservation, Confidence: "observed", State: "confirmed",
				Key: scanDedupeKey("nmap", source, target, port.Protocol),
			})
		}
	}
	return specs, parsed, errors, nil
}

func parseBBOTJSONL(source string, data []byte, limit int) ([]scanFactSpec, int, []string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	specs := make([]scanFactSpec, 0, min(limit, 64))
	errors := make([]string, 0, 4)
	parsed := 0
	for scanner.Scan() {
		if parsed >= limit {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var item map[string]any
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			errors = append(errors, "bbot 行解析失败："+err.Error())
			continue
		}
		parsed++
		kind := strings.ToUpper(scanString(item["type"]))
		target := scanFirstNonEmpty(scanString(item["data"]), scanString(item["host"]), scanString(item["url"]))
		switch kind {
		case "DNS_NAME":
			host := scanFirstNonEmpty(scanString(item["host"]), scanString(item["data"]))
			if host == "" {
				errors = append(errors, "bbot DNS_NAME 缺少 host/data")
				continue
			}
			specs = append(specs, scanFactSpec{
				Asset: map[string]any{"type": "subdomain", "domain": host}, Target: host,
				Summary: "bbot DNS 名称 " + host, Detail: host,
				FactType: db.FactTypeObservation, Confidence: "observed", State: "confirmed",
				Key: scanDedupeKey("bbot", source, host, "DNS_NAME"),
			})
		case "OPEN_TCP_PORT":
			host := scanString(item["host"])
			port := scanIntValue(item["port"])
			if host == "" || port <= 0 {
				if h, p, err := net.SplitHostPort(target); err == nil {
					host = h
					port, _ = strconv.Atoi(p)
				}
			}
			if host == "" || port <= 0 {
				errors = append(errors, "bbot OPEN_TCP_PORT 缺少 host/port")
				continue
			}
			addr := net.JoinHostPort(host, fmt.Sprint(port))
			specs = append(specs, scanFactSpec{
				Asset: scanHostPortAsset(host, port, "tcp", "tcp"), Target: addr,
				Summary: "bbot 开放 TCP 端口 " + addr, Detail: addr,
				FactType: db.FactTypeObservation, Confidence: "observed", State: "confirmed",
				Key: scanDedupeKey("bbot", source, addr, "OPEN_TCP_PORT"),
			})
		case "URL", "HTTP_RESPONSE":
			url := scanFirstNonEmpty(scanString(item["url"]), target)
			if url == "" {
				errors = append(errors, "bbot "+kind+" 缺少 url")
				continue
			}
			detail := fmt.Sprintf("status=%d title=%s", scanIntValue(item["status"]), scanString(item["title"]))
			specs = append(specs, scanFactSpec{
				Asset: scanURLAsset(url), Target: url,
				Summary: "bbot 观察到 " + url, Detail: detail,
				FactType: db.FactTypeObservation, Confidence: "observed", State: "confirmed",
				Key: scanDedupeKey("bbot", source, url, kind),
			})
		default:
			errors = append(errors, "bbot 未知类型，已跳过："+kind)
		}
	}
	return specs, parsed, errors, scanner.Err()
}

func parseKatanaJSONL(source string, data []byte, limit int) ([]scanFactSpec, int, []string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	specs := make([]scanFactSpec, 0, min(limit, 64))
	errors := make([]string, 0, 4)
	parsed := 0
	for scanner.Scan() {
		if parsed >= limit {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var item struct {
			URL        string `json:"url"`
			Endpoint   string `json:"endpoint"`
			Method     string `json:"method"`
			StatusCode int    `json:"status_code"`
			Request    struct {
				Endpoint string `json:"endpoint"`
				URL      string `json:"url"`
				Method   string `json:"method"`
			} `json:"request"`
			Response struct {
				StatusCode int `json:"status_code"`
			} `json:"response"`
		}
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			errors = append(errors, "katana 行解析失败："+err.Error())
			continue
		}
		parsed++
		target := scanFirstNonEmpty(item.URL, item.Request.Endpoint, item.Endpoint, item.Request.URL)
		if target == "" {
			errors = append(errors, "katana 结果缺少 url/endpoint")
			continue
		}
		assetTarget := target
		if !strings.Contains(assetTarget, "://") {
			assetTarget = "http://" + assetTarget
		}
		method := strings.ToUpper(scanFirstNonEmpty(item.Method, item.Request.Method))
		if method == "" {
			method = "GET"
		}
		status := item.StatusCode
		if status == 0 {
			status = item.Response.StatusCode
		}
		detail := fmt.Sprintf("method=%s status=%d", method, status)
		specs = append(specs, scanFactSpec{
			Asset: scanURLAsset(assetTarget), Target: target,
			Summary: fmt.Sprintf("katana 发现端点 %s %s", method, target),
			Detail:  detail, FactType: db.FactTypeObservation, Confidence: "observed", State: "confirmed",
			Key: scanDedupeKey("katana", source, target, method),
		})
	}
	return specs, parsed, errors, scanner.Err()
}

func scanString(value any) string {
	s, _ := value.(string)
	return strings.TrimSpace(s)
}

func scanStringList(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var single string
	if json.Unmarshal(raw, &single) == nil && strings.TrimSpace(single) != "" {
		return []string{strings.TrimSpace(single)}
	}
	return nil
}

func scanIntValue(value any) int {
	switch v := value.(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n := 0
		fmt.Sscanf(v, "%d", &n)
		return n
	}
	return 0
}

func nonEmpty(values ...string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			out = append(out, value)
		}
	}
	return out
}

func scanFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}
