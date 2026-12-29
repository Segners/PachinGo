package executor_test

import (
	"context"
	"testing"

	"github.com/Segners/PachinGo/internal/config"
	"github.com/Segners/PachinGo/internal/executor"
)

func TestNewSSHTargetAccessors(t *testing.T) {
	cfg := config.Default()
	raw := config.Target{Name: "web-01", Kind: config.KindVM, Host: "10.0.0.10"}
	st := executor.NewSSHTarget(cfg, raw)
	if st.Name() != "web-01" {
		t.Fatalf("Name=%q", st.Name())
	}
	if st.ConfigTarget().Host != "10.0.0.10" {
		t.Fatalf("ConfigTarget=%+v", st.ConfigTarget())
	}
}

func TestPoolSelectionErrorsAndEmptyEnabled(t *testing.T) {
	off := false
	cfg := config.Default()
	cfg.Targets = []config.Target{
		{Name: "disabled-vm", Kind: config.KindVM, Host: "10.0.0.5", Enabled: &off},
	}

	ctx := context.Background()

	// Empty selection with only disabled targets yields empty slice without error.
	res, err := executor.CheckAll(ctx, cfg, nil, nil)
	if err != nil || len(res) != 0 {
		t.Fatalf("CheckAll empty enabled: res=%+v err=%v", res, err)
	}

	// Unknown target must return an error across all pool entrypoints.
	if _, err := executor.CheckAll(ctx, cfg, []string{"ghost"}, nil); err == nil {
		t.Fatal("expected error for unknown target in CheckAll")
	}
	if _, err := executor.ApplyAll(ctx, cfg, []string{"ghost"}, nil); err == nil {
		t.Fatal("expected error for unknown target in ApplyAll")
	}
	if _, err := executor.ApplySecurityAll(ctx, cfg, []string{"ghost"}, nil); err == nil {
		t.Fatal("expected error for unknown target in ApplySecurityAll")
	}
	if _, err := executor.RebootAll(ctx, cfg, []string{"ghost"}, nil); err == nil {
		t.Fatal("expected error for unknown target in RebootAll")
	}

	// Disabled target explicitly requested must return an error.
	if _, err := executor.RebootAll(ctx, cfg, []string{"disabled-vm"}, nil); err == nil {
		t.Fatal("expected error for disabled target in RebootAll")
	}
}

func TestPoolRespectsCancelledContext(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []config.Target{
		{Name: "vm-01", Kind: config.KindVM, Host: "127.0.0.1", Port: 1},
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var logs []string
	res, err := executor.CheckAll(ctx, cfg, nil, func(target, line string) {
		logs = append(logs, target+":"+line)
	})
	if err != nil {
		t.Fatalf("unexpected pool error: %v", err)
	}
	if len(res) != 1 || res[0].Error == "" {
		t.Fatalf("expected target error on cancelled ctx, got %+v", res)
	}
	if len(logs) == 0 {
		t.Fatal("expected log callback invocations")
	}
}
