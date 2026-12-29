package main

import (
	"strings"
	"testing"
)

func TestRunCmdRequiresConfirm(t *testing.T) {
	cmd := newRunCmd()
	cmd.SetArgs([]string{})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("expected --confirm refusal, got %v", err)
	}

	cmdSec := newRunCmd()
	cmdSec.SetArgs([]string{"--security-only"})
	err = cmdSec.Execute()
	if err == nil || !strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("expected --confirm refusal with --security-only, got %v", err)
	}
}

func TestRebootCmdRequiresConfirm(t *testing.T) {
	cmd := newRebootCmd()
	cmd.SetArgs([]string{"--target", "web-01"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("expected --confirm refusal on reboot, got %v", err)
	}
}

func TestVersionCmdRuns(t *testing.T) {
	cmd := newVersionCmd()
	if err := cmd.Execute(); err != nil {
		t.Fatalf("version cmd failed: %v", err)
	}
}
