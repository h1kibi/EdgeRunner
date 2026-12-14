// Package bench computes the L3 acceptance metrics for EdgeRunner benchmark runs.
package bench

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Challenge is one benchmark task normalized from the platform inventory. The
// adapter owns challenge codes, points and flag counts; planner and worker only
// consume the engagement type and generic targets.
type Challenge struct {
	Code            string `json:"code"`
	Difficulty      string `json:"difficulty"`
	Level           int    `json:"level"`
	Points          int    `json:"points"`
	Flags           int    `json:"flags"`
	ContainerStatus string `json:"container_status"`
}

// Inventory is a validated benchmark challenge list.
type Inventory struct {
	Challenges  []Challenge `json:"challenges"`
	TotalPoints int         `json:"total_points"`
	TotalFlags  int         `json:"total_flags"`
}

type inventoryEntry struct {
	UniqueCode      string `json:"unique_code"`
	Difficulty      string `json:"difficulty"`
	Level           int    `json:"level"`
	TotalScore      int    `json:"total_score"`
	FlagCount       int    `json:"flag_count"`
	ContainerStatus string `json:"container_status"`
}

// LoadInventory reads and validates a platform challenge inventory. Duplicate or
// empty codes and negative scores are rejected so progress cannot be miscounted.
func LoadInventory(path string) (*Inventory, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []inventoryEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("challenge inventory: %w", err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("challenge inventory: empty")
	}
	seen := make(map[string]bool, len(entries))
	out := &Inventory{Challenges: make([]Challenge, 0, len(entries))}
	for i, entry := range entries {
		code := strings.TrimSpace(entry.UniqueCode)
		if code == "" {
			return nil, fmt.Errorf("challenge %d: unique_code is required", i+1)
		}
		if seen[code] {
			return nil, fmt.Errorf("challenge %q duplicated", code)
		}
		seen[code] = true
		if entry.Level < 0 || entry.TotalScore < 0 || entry.FlagCount < 0 {
			return nil, fmt.Errorf("challenge %q: level/score/flag_count must not be negative", code)
		}
		out.Challenges = append(out.Challenges, Challenge{
			Code: code, Difficulty: strings.TrimSpace(entry.Difficulty),
			Level: entry.Level, Points: entry.TotalScore, Flags: entry.FlagCount,
			ContainerStatus: strings.TrimSpace(entry.ContainerStatus),
		})
		out.TotalPoints += entry.TotalScore
		out.TotalFlags += entry.FlagCount
	}
	return out, nil
}

// Has reports whether the inventory contains a challenge code.
func (inv *Inventory) Has(code string) bool {
	if inv == nil {
		return false
	}
	for _, challenge := range inv.Challenges {
		if challenge.Code == code {
			return true
		}
	}
	return false
}

// Progress is the flag-level view of one benchmark run. Points are awarded only
// when every flag of a challenge is recorded; partial flags stay visible in
// SolvedFlags without inventing partial credit.
type Progress struct {
	SolvedChallenges int `json:"solved_challenges"`
	TotalChallenges  int `json:"total_challenges"`
	SolvedFlags      int `json:"solved_flags"`
	TotalFlags       int `json:"total_flags"`
	EarnedPoints     int `json:"earned_points"`
	TotalPoints      int `json:"total_points"`
}

// Progress counts solved flags per challenge code, clamped to each challenge's
// declared flag count.
func (inv *Inventory) Progress(solved map[string]int) Progress {
	out := Progress{TotalChallenges: len(inv.Challenges), TotalFlags: inv.TotalFlags, TotalPoints: inv.TotalPoints}
	for _, challenge := range inv.Challenges {
		count := solved[challenge.Code]
		if count < 0 {
			count = 0
		}
		if count > challenge.Flags {
			count = challenge.Flags
		}
		out.SolvedFlags += count
		if challenge.Flags > 0 && count == challenge.Flags {
			out.SolvedChallenges++
			out.EarnedPoints += challenge.Points
		}
	}
	return out
}
