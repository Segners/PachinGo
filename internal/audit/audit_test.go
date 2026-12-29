package audit_test

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Segners/PachinGo/internal/audit"
)

func TestLogAndTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Log("check", "web-01", true, "ok"); err != nil {
		t.Fatal(err)
	}
	if err := l.Log("upgrade", "web-01", false, "boom"); err != nil {
		t.Fatal(err)
	}
	events, err := l.Tail(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("len=%d", len(events))
	}
	if events[1].Action != "upgrade" || events[1].Success {
		t.Fatalf("%+v", events[1])
	}
}

func TestTailTruncationCorruptLineAndConcurrency(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.New(path)
	if err != nil {
		t.Fatal(err)
	}

	// Nil logger and zero limit must be safe no-ops.
	var nilLogger *audit.Logger
	if err := nilLogger.Log("noop", "", true, ""); err != nil {
		t.Fatal(err)
	}
	if evs, err := l.Tail(0); err != nil || evs != nil {
		t.Fatalf("expected nil on Tail(0), got %+v err=%v", evs, err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			_ = l.Log("check", fmt.Sprintf("host-%02d", id), true, "ok")
		}(i)
	}
	wg.Wait()

	// Append a malformed JSON line to ensure Tail skips corrupt lines gracefully.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{corrupt-json-line\n")
	_ = f.Close()

	tail5, err := l.Tail(5)
	if err != nil {
		t.Fatal(err)
	}
	if len(tail5) != 4 {
		// Last 5 lines include 4 valid + 1 corrupt line skipped.
		t.Fatalf("expected 4 valid events from last 5 lines, got %d", len(tail5))
	}
}
