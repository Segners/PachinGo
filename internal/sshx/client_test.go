package sshx_test

import (
	"strings"
	"testing"

	"github.com/Segners/PachinGo/internal/sshx"
)

func TestSanitizeOutputRedactsSecretsAndANSI(t *testing.T) {
	raw := "\x1b]0;malicious-title\x07\x1b[31mPassword echo: Sup3rS3cret!\x1b[0m\nOK"
	got := sshx.SanitizeOutput(raw, "Sup3rS3cret!")
	if strings.Contains(got, "Sup3rS3cret!") {
		t.Fatalf("secret leaked in sanitized output: %q", got)
	}
	if strings.Contains(got, "\x1b") {
		t.Fatalf("ANSI escape leaked in sanitized output: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") || !strings.Contains(got, "OK") {
		t.Fatalf("unexpected sanitized output: %q", got)
	}
}

func TestShellQuote(t *testing.T) {
	got := sshx.ShellQuote("a'b")
	if got != `'a'\''b'` {
		t.Fatalf("ShellQuote = %q", got)
	}
}
