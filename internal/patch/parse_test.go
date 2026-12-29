package patch_test

import (
	"testing"

	"github.com/Segners/PachinGo/internal/patch"
)

func TestParseAptUpgradable(t *testing.T) {
	out := `Listing...
curl/jammy-updates 7.81.0-1ubuntu1.16 amd64 [upgradable from: 7.81.0-1ubuntu1.15]
openssl/jammy-updates 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.12]
`
	updates := patch.ParseAptUpgradable(out)
	if len(updates) != 2 {
		t.Fatalf("len=%d", len(updates))
	}
	if updates[0].Package != "curl" || updates[0].CurrentVer != "7.81.0-1ubuntu1.15" {
		t.Fatalf("%+v", updates[0])
	}
	if updates[1].AvailableVer != "3.0.2-0ubuntu1.18" {
		t.Fatalf("%+v", updates[1])
	}
}

func TestParseDnfCheckUpdate(t *testing.T) {
	out := `Last metadata expiration check: 1:00:00 ago
bash.x86_64                  5.2.15-1.fc38               updates
vim-enhanced.x86_64          2:9.0.1500-1.fc38           updates
`
	updates := patch.ParseDnfCheckUpdate(out)
	if len(updates) != 2 {
		t.Fatalf("len=%d %+v", len(updates), updates)
	}
	if updates[0].Package != "bash" {
		t.Fatalf("%+v", updates[0])
	}
}

func TestParseApkVersion(t *testing.T) {
	out := `busybox-1.36.1-r0 < busybox-1.36.1-r15
musl-1.2.4-r2 < musl-1.2.5-r0
`
	updates := patch.ParseApkVersion(out)
	if len(updates) != 2 {
		t.Fatalf("len=%d %+v", len(updates), updates)
	}
	if updates[0].Package != "busybox" || updates[0].CurrentVer != "1.36.1-r0" || updates[0].AvailableVer != "1.36.1-r15" {
		t.Fatalf("%+v", updates[0])
	}
}

func TestSecuritySeverityClassification(t *testing.T) {
	aptOut := `Listing...
openssl/noble-security,noble-updates 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]
htop/noble-updates 3.3.0-4 amd64 [upgradable from: 3.3.0-3]
`
	aptUpd := patch.ParseAptUpgradable(aptOut)
	if len(aptUpd) != 2 || aptUpd[0].Severity != "security" || aptUpd[1].Severity != "regular" {
		t.Fatalf("unexpected apt severity: %+v", aptUpd)
	}

	dnfUpd := patch.ParseDnfCheckUpdate("openssl.x86_64 1:3.0.9-2.el9 baseos\nvim.x86_64 2:9.0-1.el9 appstream\n")
	dnfUpd = patch.MarkDnfSecurityAdvisories(dnfUpd, "RHSA-2026:1001 Important/Sec. openssl-1:3.0.9-2.el9.x86_64\n")
	if dnfUpd[0].Severity != "security" || dnfUpd[1].Severity != "regular" {
		t.Fatalf("unexpected dnf advisory severity: %+v", dnfUpd)
	}

	// Hyphenated Alpine package names + DNF security repository name fallback.
	apkUpd := patch.ParseApkVersion("ca-certificates-bundle-20240226-r0 < ca-certificates-bundle-20240705-r0\n")
	if len(apkUpd) != 1 || apkUpd[0].Package != "ca-certificates-bundle" || apkUpd[0].Severity != "regular" {
		t.Fatalf("unexpected apk hyphenated parse: %+v", apkUpd)
	}

	secRepoDnf := patch.ParseDnfCheckUpdate("curl.x86_64 7.88.1-1.el9 rhel-9-security\n")
	if len(secRepoDnf) != 1 || secRepoDnf[0].Severity != "security" {
		t.Fatalf("expected security repo classification: %+v", secRepoDnf)
	}
}
