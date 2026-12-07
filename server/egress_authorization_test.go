package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCreateTaskAllowsMissingEnvelope(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	autoPivot := true
	cases := []struct {
		name string
		opts db.TaskCreateOptions
	}{
		{name: "internal target", opts: db.TaskCreateOptions{}},
		{name: "auto pivot", opts: db.TaskCreateOptions{AutoPivotScope: &autoPivot}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			task, err := m.CreateTaskWithOptions(tc.name, "http://10.9.8.7/admin", tc.opts)
			if err != nil {
				t.Fatalf("empty envelope rejected: %v", err)
			}
			if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
				t.Fatalf("cleanup task %s: %v", task.ID, err)
			}
		})
	}
}

func TestCreateTaskDefaultsAutoPivotOff(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("default pivot", "https://app.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if task.lifecycleSnapshot().AutoPivotScope {
		t.Fatal("omitted auto pivot option was persisted as enabled")
	}
}
