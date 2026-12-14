package db

import "testing"

func TestNormalizeTaskNetworkZone(t *testing.T) {
	cases := []struct {
		name    string
		taskID  int64
		zone    string
		want    string
		wantErr bool
	}{
		{"empty resolves from asset", 7, "  ", "", false},
		{"global", 7, "GLOBAL", "global", false},
		{"task scope", 7, " Task:7:via:fh:2 ", "task:7:via:fh:2", false},
		{"task via asset", 7, "task:7:via:9", "task:7:via:9", false},
		{"task suffix typo", 7, "task:7:evil", "", true},
		{"other task", 7, "task:8:direct", "", true},
		{"arbitrary", 7, "zone-a", "", true},
		{"task id missing", 0, "task:0:direct", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeTaskNetworkZone(tc.taskID, tc.zone)
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Fatalf("NormalizeTaskNetworkZone(%d, %q) = %q, %v", tc.taskID, tc.zone, got, err)
			}
		})
	}
}
