package report

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// writeReproductionMarkdown renders the deterministic "复现步骤" block from the
// structured reproduction. It never reads the AI-written report, so prose steps
// produced by update_finding_report cannot leak into the delivered steps.
func writeReproductionMarkdown(b *strings.Builder, rep db.Reproduction) {
	b.WriteString("**复现步骤：**\n\n")
	if rep.Status() == db.ReproductionIncomplete {
		b.WriteString("复现步骤不完整。\n\n")
	}
	if len(rep.Steps) == 0 {
		return
	}
	if entry := redactReproduction(rep.EntryPoint); entry != "" {
		fmt.Fprintf(b, "- **入口**：%s\n", codeSpan(entry))
	}
	if len(rep.Prerequisites) > 0 {
		b.WriteString("- **前置条件**：\n")
		for _, prerequisite := range rep.Prerequisites {
			prerequisite = redactReproduction(prerequisite)
			if prerequisite == "" {
				continue
			}
			fmt.Fprintf(b, "  - %s\n", prerequisite)
		}
	}
	if len(rep.Prerequisites) > 0 || rep.EntryPoint != "" {
		b.WriteString("\n")
	}
	for i, step := range rep.Steps {
		fmt.Fprintf(b, "**步骤 %d**\n\n", i+1)
		if request := redactReproduction(step.Request); request != "" {
			fmt.Fprintf(b, "请求：\n\n%s\n\n", fencedBlock("http", request))
		}
		if response := redactReproduction(step.Response); response != "" {
			fmt.Fprintf(b, "响应：\n\n%s\n\n", fencedBlock("http", response))
		}
		if expected := redactReproduction(step.Expected); expected != "" {
			fmt.Fprintf(b, "**预期**：%s\n\n", expected)
		}
		if proves := redactReproduction(step.Proves); proves != "" {
			fmt.Fprintf(b, "**证明**：%s\n\n", proves)
		}
		if len(step.EvidenceRefs) > 0 {
			refs := make([]string, 0, len(step.EvidenceRefs))
			for _, ref := range step.EvidenceRefs {
				if ref = redactReproduction(ref); ref != "" {
					refs = append(refs, codeSpan(ref))
				}
			}
			if len(refs) > 0 {
				fmt.Fprintf(b, "**证据引用**：%s\n\n", strings.Join(refs, "、"))
			}
		}
		if trafficID := redactReproduction(step.TrafficID); trafficID != "" {
			note := ""
			if step.EvidenceStatus == db.ReproductionEvidenceUnverified {
				note = "（未核验）"
			}
			fmt.Fprintf(b, "**流量编号**：%s%s\n\n", codeSpan(trafficID), note)
		}
	}
	if provenance := redactReproduction(rep.Provenance); provenance != "" {
		fmt.Fprintf(b, "**来源**：%s\n\n", provenance)
	}
}

// redactReproduction applies the process-wide secret scrubber already used for
// review text and audit records. It does not invent credentials of its own.
func redactReproduction(text string) string {
	return strings.TrimSpace(intercept.RedactSecrets(text))
}

func codeSpan(text string) string {
	return "`" + strings.ReplaceAll(text, "`", "%60") + "`"
}

// fencedBlock chooses a fence longer than any backtick run in the body so
// attacker-controlled request/response text cannot terminate the block early.
func fencedBlock(language, body string) string {
	fence := "```"
	for strings.Contains(body, fence) {
		fence += "`"
	}
	return fence + language + "\n" + body + "\n" + fence
}
