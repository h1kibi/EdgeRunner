package agent

import "strings"

func truncateRunes(s string, limit int) string {
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	return string(runes[:limit]) + "…"
}

func appendNote(note, extra string) string {
	if strings.TrimSpace(note) == "" {
		return extra
	}
	if strings.TrimSpace(extra) == "" {
		return note
	}
	return note + "；" + extra
}
