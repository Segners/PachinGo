package helper

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseInvocationAllowedForms(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		origCmd  string
		wantVerb string
		wantPM   string
	}{
		{
			name:     "direct cli check",
			args:     []string{"check"},
			wantVerb: VerbCheck,
		},
		{
			name:     "direct cli upgrade with pm",
			args:     []string{"upgrade", "--pm=apt"},
			wantVerb: VerbUpgrade,
			wantPM:   "apt",
		},
		{
			name:     "forcecommand with sudo prefix",
			origCmd:  "sudo -n /usr/local/sbin/pachingo-helper upgrade-security --pm=dnf",
			wantVerb: VerbUpgradeSecurity,
			wantPM:   "dnf",
		},
		{
			name:     "forcecommand bare verb",
			origCmd:  "reboot",
			wantVerb: VerbReboot,
		},
		{
			name:     "forcecommand inventory custom roots",
			origCmd:  "sudo -n /usr/local/sbin/pachingo-helper inventory --roots=/var/www,/opt/apps",
			wantVerb: VerbInventory,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv, err := ParseInvocation(tc.args, tc.origCmd)
			if err != nil {
				t.Fatalf("ParseInvocation unexpected error: %v", err)
			}
			if inv.Verb != tc.wantVerb {
				t.Fatalf("got verb %q, want %q", inv.Verb, tc.wantVerb)
			}
			if inv.PackageManager != tc.wantPM {
				t.Fatalf("got pm %q, want %q", inv.PackageManager, tc.wantPM)
			}
		})
	}
}

func TestParseInvocationRejectsInjectionAndGTFOBins(t *testing.T) {
	attacks := []struct {
		name    string
		args    []string
		origCmd string
	}{
		{name: "empty", origCmd: ""},
		{name: "arbitrary shell", origCmd: "/bin/sh"},
		{name: "semicolon chaining", origCmd: "check; id"},
		{name: "pipe chaining", origCmd: "check | cat /etc/shadow"},
		{name: "command substitution", origCmd: "check $(id)"},
		{name: "backtick substitution", origCmd: "check `id`"},
		{name: "apt pre-invoke GTFOBins flag", args: []string{"upgrade", "-o", "APT::Update::Pre-Invoke::=/bin/sh"}},
		{name: "extra package arg on upgrade", args: []string{"upgrade", "vim"}},
		{name: "extra arg on reboot", args: []string{"reboot", "--force"}},
		{name: "inventory path traversal", origCmd: "inventory --roots=/var/www/../../etc"},
		{name: "inventory sensitive /etc", origCmd: "inventory --roots=/etc"},
		{name: "inventory sensitive /root", origCmd: "inventory --roots=/root"},
		{name: "inventory .ssh segment", origCmd: "inventory --roots=/home/deploy/.ssh"},
		{name: "inventory root slash", origCmd: "inventory --roots=/"},
		{name: "newline injection", origCmd: "check\nid"},
	}

	for _, tc := range attacks {
		t.Run(tc.name, func(t *testing.T) {
			if inv, err := ParseInvocation(tc.args, tc.origCmd); err == nil {
				t.Fatalf("expected security rejection for %s, but got %+v", tc.name, inv)
			}
		})
	}
}

func TestBuildRemoteCommandAndExtractResponseRoundTrip(t *testing.T) {
	cmd := BuildRemoteCommand(true, Invocation{
		Verb:  VerbInventory,
		Roots: []string{"/var/www", "$HOME", "/etc"},
	})
	if strings.Contains(cmd, "$HOME") || strings.Contains(cmd, "/etc") {
		t.Fatalf("SanitizeClientRoots failed to scrub unsafe roots: %q", cmd)
	}

	inv, err := ParseInvocation(nil, cmd)
	if err != nil || inv.Verb != VerbInventory {
		t.Fatalf("round-trip ParseInvocation failed on %q: inv=%+v err=%v", cmd, inv, err)
	}

	payload, _ := json.Marshal(Response{
		OK:             true,
		Verb:           VerbCheck,
		OS:             "Debian GNU/Linux 12",
		PM:             "apt",
		RebootRequired: true,
		Updates: []UpdateItem{
			{Package: "openssl", CurrentVer: "3.0.11", AvailableVer: "3.0.14", Severity: "security"},
		},
	})
	rawOut := "→ [helper] vérification des paquets (apt)…\n✓ 1 mise(s) à jour\n" + JSONPrefix + string(payload) + "\n"

	resp, err := ExtractResponse(rawOut)
	if err != nil {
		t.Fatalf("ExtractResponse: %v", err)
	}
	if !resp.OK || len(resp.Updates) != 1 || resp.Updates[0].Package != "openssl" || !resp.RebootRequired {
		t.Fatalf("unexpected parsed response: %+v", resp)
	}
}
