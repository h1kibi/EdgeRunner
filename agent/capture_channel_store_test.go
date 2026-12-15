package agent

import "github.com/Autumn-27/artex/db"

// captureChannelStore is an in-memory ChannelStore for structured tools that
// register created target-side resources.
type captureChannelStore struct {
	upserts []db.TaskChannel
	states  []string
}

func (s *captureChannelStore) UpsertTaskChannel(in db.TaskChannel) (db.TaskChannel, error) {
	in.ID = int64(len(s.upserts) + 1)
	s.upserts = append(s.upserts, in)
	return in, nil
}

func (s *captureChannelStore) ListTaskChannels(int64, int) ([]db.TaskChannel, error) {
	return s.upserts, nil
}

func (s *captureChannelStore) SetTaskChannelState(_ int64, _, _, state, _ string) (bool, error) {
	s.states = append(s.states, state)
	for i := range s.upserts {
		if state != "" {
			s.upserts[i].State = state
			s.upserts[i].CleanupRequired = state != "cleaned"
		}
	}
	return true, nil
}
