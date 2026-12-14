package agent

import "github.com/Autumn-27/artex/db"

// TaskEngagement is the task's engagement metadata seen by tools and the planner.
type TaskEngagement struct {
	Type           db.EngagementType
	ReadOnly       bool
	ReadOnlyReason string
	Program        db.ProgramProfile
	// RequireReproduction makes high/critical findings fail closed when no
	// structured reproduction can be produced. Real engagements enable it;
	// benchmark fixtures keep their historical behavior.
	RequireReproduction bool
}

// SetEngagement wires the task's engagement type and read-only policy.
func (t *ToolSet) SetEngagement(e TaskEngagement) {
	t.engagement = e
	t.requireReproduction = e.RequireReproduction
}
