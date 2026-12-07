package llmrec

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
)

// Errors below are deliberately static: a refused request must never echo the
// secret, or the content around it, back through usage, logs or an activity.
var (
	errSignedSecret   = errors.New("llm request refused: registered secret in a signed thinking block")
	errSignedToolCall = errors.New("llm request refused: registered secret in signed tool arguments")
	errOpaqueSecret   = errors.New("llm request refused: registered secret in a signature or opaque identifier")
	errSecretKey      = errors.New("llm request refused: registered secret in a JSON key")
	errToolInput      = errors.New("llm request refused: tool input is not one complete JSON value")
)

// redactRequest scrubs registered secrets from every model-visible field before
// the request reaches the provider. It runs for every call, independent of the
// diagnostic recording toggle, and returns the caller's value unchanged when no
// secret is present: slices and maps are copied only along the changed path.
//
// Fields that carry structural meaning (role, block type, thinking mode, tool
// ids, names and provider signatures) cannot be rewritten without breaking
// pairing or invalidating a signature, so a secret inside one aborts the call. A
// signed tool call whose arguments would need redaction aborts as well.
func redactRequest(req llm.CompletionRequest) (llm.CompletionRequest, error) {
	if system, changed := redactStrings(req.System); changed {
		req.System = system
	}

	// Thinking is a provider enum ("enabled"/"disabled"/""); rewriting it would
	// send an unrecognized mode, so a secret inside it refuses the call.
	if intercept.RedactSecrets(req.Thinking) != req.Thinking {
		return llm.CompletionRequest{}, errOpaqueSecret
	}

	if len(req.Messages) > 0 {
		var messages []llm.Message
		for i, msg := range req.Messages {
			if intercept.RedactSecrets(string(msg.Role)) != string(msg.Role) {
				return llm.CompletionRequest{}, errOpaqueSecret
			}
			content, changed, err := redactBlocks(msg.Content)
			if err != nil {
				return llm.CompletionRequest{}, err
			}
			if !changed {
				continue
			}
			if messages == nil {
				messages = slices.Clone(req.Messages)
			}
			messages[i].Content = content
		}
		if messages != nil {
			req.Messages = messages
		}
	}

	if len(req.Tools) > 0 {
		var tools []llm.ToolSchema
		for i, tool := range req.Tools {
			if name := intercept.RedactSecrets(tool.Name); name != tool.Name {
				return llm.CompletionRequest{}, errOpaqueSecret
			}
			description := intercept.RedactSecrets(tool.Description)
			schema, schemaChanged, err := redactSchema(tool.InputSchema)
			if err != nil {
				return llm.CompletionRequest{}, err
			}
			if description == tool.Description && !schemaChanged {
				continue
			}
			if tools == nil {
				tools = slices.Clone(req.Tools)
			}
			tools[i].Description = description
			if schemaChanged {
				tools[i].InputSchema = schema
			}
		}
		if tools != nil {
			req.Tools = tools
		}
	}

	if stop, changed := redactStrings(req.Stop); changed {
		req.Stop = stop
	}
	return req, nil
}

func redactStrings(in []string) ([]string, bool) {
	var out []string
	for i, value := range in {
		next := intercept.RedactSecrets(value)
		if next == value {
			continue
		}
		if out == nil {
			out = slices.Clone(in)
		}
		out[i] = next
	}
	if out != nil {
		return out, true
	}
	return in, false
}

func redactBlocks(blocks []llm.ContentBlock) ([]llm.ContentBlock, bool, error) {
	var out []llm.ContentBlock
	for i, block := range blocks {
		next, changed, err := redactBlock(block)
		if err != nil {
			return nil, false, err
		}
		if !changed {
			continue
		}
		if out == nil {
			out = slices.Clone(blocks)
		}
		out[i] = next
	}
	if out != nil {
		return out, true, nil
	}
	return blocks, false, nil
}

func redactBlock(block llm.ContentBlock) (llm.ContentBlock, bool, error) {
	// Every field below is emitted as-is by at least one provider encoder, so it
	// is checked regardless of block.Type: a populated stray field on a block of a
	// different type would otherwise travel unredacted.
	for _, fixed := range [...]string{
		string(block.Type),
		block.Signature,
		block.ID,
		block.Name,
		block.ThoughtSignature,
		block.ToolUseID,
	} {
		if intercept.RedactSecrets(fixed) != fixed {
			return block, false, errOpaqueSecret
		}
	}

	text, textChanged, err := redactText(block.Text)
	if err != nil {
		return block, false, err
	}
	thinking := intercept.RedactSecrets(block.Thinking)
	changed := textChanged || thinking != block.Thinking
	if thinking != block.Thinking && block.Signature != "" {
		return block, false, errSignedSecret
	}

	input, inputChanged, err := redactJSONValueBytes(block.Input)
	if err != nil {
		return block, false, err
	}
	if inputChanged && block.ThoughtSignature != "" {
		return block, false, errSignedToolCall
	}

	content, contentChanged, err := redactBlocks(block.Content)
	if err != nil {
		return block, false, err
	}
	if !changed && !inputChanged && !contentChanged {
		return block, false, nil
	}

	block.Text = text
	block.Thinking = thinking
	if inputChanged {
		block.Input = input
	}
	if contentChanged {
		block.Content = content
	}
	return block, true, nil
}

// redactText scrubs a message text block. A complete JSON object or array is
// decoded first so escaped secrets are seen as values and re-encoded, with the
// same number preservation as tool arguments; a secret in one of its object keys
// aborts the request. Anything else, including a JSON scalar or broken JSON, is
// treated as plain text. Unchanged text is returned as the original string.
func redactText(text string) (string, bool, error) {
	trimmed := strings.TrimSpace(text)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		redacted, changed, err := redactJSONValueBytes(json.RawMessage(text))
		if err == nil {
			if !changed {
				return text, false, nil
			}
			return string(redacted), true, nil
		}
		if errors.Is(err, errSecretKey) {
			return text, false, err
		}
	}
	next := intercept.RedactSecrets(text)
	return next, next != text, nil
}

// redactSchema walks a tool input schema with the same JSON traversal used for
// model-visible tool arguments. String leaves are scrubbed; a secret in a schema
// key aborts the request because renaming the key would change the tool contract.
// The original map is returned when nothing changed.
func redactSchema(schema map[string]any) (map[string]any, bool, error) {
	if schema == nil {
		return nil, false, nil
	}
	redacted, changed, secretKey := intercept.RedactJSONStrings(schema)
	if secretKey {
		return nil, false, errSecretKey
	}
	if !changed {
		return schema, false, nil
	}
	return redacted.(map[string]any), true, nil
}

// redactJSONValueBytes decodes one JSON value with UseNumber so large integers
// survive, scrubs its string leaves, and re-encodes only when a leaf changed.
// Unchanged input is returned as the original bytes. A secret in an object key
// aborts the request instead of renaming a historical tool parameter.
func redactJSONValueBytes(raw json.RawMessage) (json.RawMessage, bool, error) {
	if len(raw) == 0 {
		return raw, false, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false, errToolInput
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, false, errToolInput
	}
	redacted, changed, secretKey := intercept.RedactJSONStrings(value)
	if secretKey {
		return nil, false, errSecretKey
	}
	if !changed {
		return raw, false, nil
	}
	encoded, err := json.Marshal(redacted)
	if err != nil {
		return nil, false, errToolInput
	}
	return encoded, true, nil
}
