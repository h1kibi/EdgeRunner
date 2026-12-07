package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestDefensePauseCancelsOnlyCurrentIntent(t *testing.T) {
	e := NewEngine(nil)
	firstCtx, firstCancel := context.WithCancelCause(context.Background())
	secondCtx, secondCancel := context.WithCancelCause(context.Background())
	defer firstCancel(nil)
	defer secondCancel(nil)
	e.registerWorkRunFull(41, "run-41", "7", "work#1", firstCancel, nil)
	e.registerWorkRunFull(42, "run-42", "7", "work#2", secondCancel, nil)

	if err := e.pauseIntentByDefense(7, 41, "目标连续返回挑战页"); err != nil {
		t.Fatal(err)
	}
	if code, _, _, ok := agent.AbortReason(firstCtx); !ok || code != pausedByDefenseCode {
		t.Fatalf("first intent code=%q ok=%v", code, ok)
	}
	if secondCtx.Err() != nil {
		t.Fatal("pausing one intent cancelled another intent")
	}

	_, completeFirst := e.detachWork(41)
	completeFirst(nil)
	_, completeSecond := e.detachWork(42)
	completeSecond(nil)
}
