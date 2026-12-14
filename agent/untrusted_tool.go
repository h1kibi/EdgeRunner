package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// untrustedTool frames the successful textual result of a target-facing tool at
// the tool boundary. captureRun records the conversation, but the model reads
// the Result returned by Call; framing only the transcript would not protect the
// live context.
type untrustedTool struct {
	actool.CoreTool
	source string
}

// AcceptsRawInput preserves the wrapped tool's raw-input contract.
func (u *untrustedTool) AcceptsRawInput() bool {
	if r, ok := u.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (u *untrustedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	res, err := u.CoreTool.Call(ctx, in, tc)
	if err != nil || res.IsError {
		return res, err
	}
	text := res.Flatten()
	if text == "" || strings.HasPrefix(text, "<UNTRUSTED_TOOL_OUTPUT") {
		return res, nil
	}
	framed := actool.Text(WrapUntrustedOutput(u.source, text))
	framed.Extra = res.Extra
	return framed, nil
}

// WrapUntrustedTool marks a target-facing tool's successful output as external
// content. An already-wrapped tool is returned unchanged so assembling the same
// tool through several lists cannot double-frame it.
func WrapUntrustedTool(t actool.CoreTool, source string) actool.CoreTool {
	if t == nil {
		return nil
	}
	if _, already := t.(*untrustedTool); already {
		return t
	}
	source = strings.TrimSpace(source)
	if source == "" {
		source = t.Name()
	}
	return &untrustedTool{CoreTool: t, source: source}
}

// defaultToolsWithUntrustedOutput returns the SDK default tools with Bash,
// Read and Grep output framed. Command output and repository/document contents
// are externally controlled data, not platform-authored instructions.
func defaultToolsWithUntrustedOutput() []actool.CoreTool {
	all := actool.DefaultTools()
	out := make([]actool.CoreTool, len(all))
	for i, t := range all {
		switch t.Name() {
		case "Bash", "Read", "Grep", "LS", "Glob":
			out[i] = WrapUntrustedTool(t, t.Name())
		default:
			out[i] = t
		}
	}
	return out
}
