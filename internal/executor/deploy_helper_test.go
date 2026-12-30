package executor

import (
	"strings"
	"testing"
)

func TestValidateSSHPublicKey(t *testing.T) {
	valid := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterial1234567890 pachingo@workstation"
	got, err := ValidateSSHPublicKey("  " + valid + "\n")
	if err != nil || got != valid {
		t.Fatalf("expected valid key, got %q err=%v", got, err)
	}

	invalid := []string{
		"",
		"not-a-key AAAA",
		"ssh-ed25519 AAAA; rm -rf /",
		"ssh-ed25519 AAAA\nssh-ed25519 BBBB",
		"ssh-ed25519 AAAA'quote",
	}
	for _, bad := range invalid {
		if _, err := ValidateSSHPublicKey(bad); err == nil {
			t.Fatalf("expected rejection for %q", bad)
		}
	}
}

func TestMapUnameArch(t *testing.T) {
	if a, err := MapUnameArch("x86_64\n"); err != nil || a != "amd64" {
		t.Fatalf("expected amd64, got %q err=%v", a, err)
	}
	if a, err := MapUnameArch("aarch64"); err != nil || a != "arm64" {
		t.Fatalf("expected arm64, got %q err=%v", a, err)
	}
	if _, err := MapUnameArch("mips64"); err == nil {
		t.Fatal("expected error for unsupported arch")
	}
}

func TestBuildAtomicInstallScriptIncludesSHA256AndPing(t *testing.T) {
	s := buildAtomicInstallScript("/tmp/.pachingo-helper.12345", "deadbeef", "ssh-ed25519 AAAATest user")
	for _, needle := range []string{
		"EXPECTED_SHA='deadbeef'",
		"pachingo-helper.new",
		`restrict,command="/usr/bin/sudo -n /usr/local/sbin/pachingo-helper"`,
		"/usr/local/sbin/pachingo-helper ping",
	} {
		if !strings.Contains(s, needle) {
			t.Fatalf("missing %q in atomic install script:\n%s", needle, s)
		}
	}
}

func TestNormalizeProxmoxEndpointAndParseResults(t *testing.T) {
	h, p, err := NormalizeProxmoxEndpoint("https://10.0.0.2:8006", 22)
	if err != nil || h != "10.0.0.2" || p != 22 {
		t.Fatalf("expected 10.0.0.2:22 when browser URL pasted, got %s:%d err=%v", h, p, err)
	}
	h2, p2, err := NormalizeProxmoxEndpoint("10.0.0.2:2222", 22)
	if err != nil || h2 != "10.0.0.2" || p2 != 2222 {
		t.Fatalf("expected 10.0.0.2:2222, got %s:%d err=%v", h2, p2, err)
	}

	raw := "PACHINGO_PVE_RES:101|BlazorP|10.0.20.12 fd00::12|amd64|ok|Installée & verrouillée\n" +
		"PACHINGO_PVE_RES:102|ProjectZomboid|10.0.100.12|amd64|err|Échec test\n"
	res := parseProxmoxLXCResults(raw)
	if len(res) != 2 || !res[0].Success || res[0].Name != "BlazorP" || res[0].IPs[0] != "10.0.20.12" || res[1].Success {
		t.Fatalf("unexpected parsed Proxmox LXC results: %+v", res)
	}

	pveScript := buildProxmoxRemotePushScript("/tmp/.pve", "deadbeef", "amd64", "ssh-ed25519 AAAATest user", "100 999")
	if strings.Contains(pveScript, "%!") || !strings.Contains(pveScript, `restrict,command="/usr/bin/sudo -n /usr/local/sbin/pachingo-helper" %s`) {
		t.Fatalf("invalid format expansion in buildProxmoxRemotePushScript:\n%s", pveScript)
	}
}
