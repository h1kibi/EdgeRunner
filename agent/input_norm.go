package agent

import (
	"encoding/json"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// unwrapStringifiedArray recovers an array that a model sent as a JSON string
// ("[{\"summary\":\"x\"}]") instead of an array. Only a valid JSON array wrapped
// in a string is unwrapped; anything else is returned byte-for-byte.
func unwrapStringifiedArray(raw json.RawMessage) json.RawMessage {
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return raw
	}
	var inner string
	if json.Unmarshal(raw, &inner) != nil {
		return raw
	}
	inner = strings.TrimSpace(inner)
	if len(inner) < 2 || inner[0] != '[' || inner[len(inner)-1] != ']' || !json.Valid([]byte(inner)) {
		return raw
	}
	var arr []json.RawMessage
	if json.Unmarshal([]byte(inner), &arr) != nil {
		return raw
	}
	return json.RawMessage(inner)
}

// unwrapStringifiedObject recovers an object that a model sent as a JSON string
// ("{\"summary\":\"x\"}"). Only a valid JSON object is unwrapped; anything else is
// returned byte-for-byte.
func unwrapStringifiedObject(raw json.RawMessage) json.RawMessage {
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return raw
	}
	var inner string
	if json.Unmarshal(raw, &inner) != nil {
		return raw
	}
	inner = strings.TrimSpace(inner)
	if len(inner) < 2 || inner[0] != '{' || inner[len(inner)-1] != '}' || !json.Valid([]byte(inner)) {
		return raw
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(inner), &obj) != nil {
		return raw
	}
	return json.RawMessage(inner)
}

// objectArray reports whether raw is an array whose elements are all JSON objects.
func objectArray(raw json.RawMessage) (json.RawMessage, bool) {
	raw = unwrapStringifiedArray(raw)
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return raw, false
	}
	for _, item := range items {
		trimmed := strings.TrimSpace(string(item))
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return raw, false
		}
	}
	return raw, true
}

// normalizeToolInputArrays applies unwrapStringifiedArray to the named top-level
// fields and to the same fields inside intents/facts/assets array elements. It is
// the single entry normalization for write tools: handlers then unmarshal a shape
// they already understand.
func normalizeToolInputArrays(in json.RawMessage, arrayKeys ...string) json.RawMessage {
	if len(in) == 0 {
		return in
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(in, &obj) != nil {
		return in
	}
	changed := false
	for _, key := range arrayKeys {
		raw, ok := obj[key]
		if !ok {
			continue
		}
		if next := unwrapStringifiedArray(raw); string(next) != string(raw) {
			obj[key] = next
			changed = true
		}
	}
	for _, container := range []string{"intents", "facts", "assets"} {
		raw, ok := obj[container]
		if !ok {
			continue
		}
		if next, ok := normalizeArrayElements(raw, arrayKeys); ok {
			obj[container] = next
			changed = true
		}
	}
	if !changed {
		return in
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return in
	}
	return out
}

// normalizeArrayElements unwraps the named fields inside every object element of a
// top-level array. ok reports whether anything changed.
func normalizeArrayElements(raw json.RawMessage, keys []string) (json.RawMessage, bool) {
	var elements []json.RawMessage
	if json.Unmarshal(raw, &elements) != nil {
		return raw, false
	}
	changed := false
	for i, elem := range elements {
		var obj map[string]json.RawMessage
		if json.Unmarshal(elem, &obj) != nil {
			continue
		}
		elemChanged := false
		for _, key := range keys {
			v, ok := obj[key]
			if !ok {
				continue
			}
			if next := unwrapStringifiedArray(v); string(next) != string(v) {
				obj[key] = next
				elemChanged = true
			}
		}
		if !elemChanged {
			continue
		}
		encoded, err := json.Marshal(obj)
		if err != nil {
			continue
		}
		elements[i] = encoded
		changed = true
	}
	if !changed {
		return raw, false
	}
	out, err := json.Marshal(elements)
	if err != nil {
		return raw, false
	}
	return out, true
}

// looseID parses an id that may arrive as a JSON number or as a string carrying a
// common display prefix ("#14825", "intent:14825", "fact:14825"). Only a positive
// integer after the prefix is accepted; anything else is 0.
func looseID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		if n > 0 {
			return n
		}
		return 0
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return 0
	}
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '#'); i >= 0 {
		s = s[i+1:]
	} else if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[i+1:]
	}
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

// artifactCompareKey folds the two spellings of one absolute artifact path (drive
// form and /mnt/<drive> form) into a single comparison key. actool.ToWSLPath does
// the drive conversion; only the drive letter is lower-cased, the rest of the
// path keeps its case.
func artifactCompareKey(p string) string {
	key := actool.ToWSLPath(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
	if strings.HasPrefix(key, "/mnt/") && len(key) >= 6 {
		return key[:5] + strings.ToLower(key[5:6]) + key[6:]
	}
	return key
}

// normalizeIntentEnvelope unwraps the {"intent": ...} wrapper some models send
// to add_intent. The wrapped value may be an object, an array, a stringified
// array, or a stringified object; top-level siblings fill any field the wrapped
// object omits. A top-level intent_details array is the same input as intents,
// with intents taking precedence when both are present.
func normalizeIntentEnvelope(in json.RawMessage) json.RawMessage {
	if len(in) == 0 {
		return in
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(in, &obj) != nil {
		return in
	}
	changed := false
	if details, ok := obj["intent_details"]; ok {
		if items, ok := objectArray(details); ok {
			if _, exists := obj["intents"]; !exists {
				obj["intents"] = items
			}
			delete(obj, "intent_details")
			changed = true
		}
	}
	raw, ok := obj["intent"]
	if !ok {
		if !changed {
			return in
		}
		merged, err := json.Marshal(obj)
		if err != nil {
			return in
		}
		return merged
	}
	delete(obj, "intent")
	content := unwrapStringifiedArray(raw)
	content = unwrapStringifiedObject(content)
	trimmed := strings.TrimSpace(string(content))
	if len(trimmed) == 0 {
		return in
	}
	switch trimmed[0] {
	case '{':
		var inner map[string]json.RawMessage
		if json.Unmarshal(content, &inner) != nil {
			return in
		}
		for key, value := range obj {
			if _, exists := inner[key]; !exists {
				inner[key] = value
			}
		}
		merged, err := json.Marshal(inner)
		if err != nil {
			return in
		}
		return merged
	case '[':
		var items []json.RawMessage
		if json.Unmarshal(content, &items) != nil {
			return in
		}
		envelope := map[string]any{"intents": items}
		for key, value := range obj {
			if _, exists := envelope[key]; !exists {
				envelope[key] = value
			}
		}
		merged, err := json.Marshal(envelope)
		if err != nil {
			return in
		}
		return merged
	default:
		return in
	}
}
