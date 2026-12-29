package report_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Segners/PachinGo/internal/executor"
	"github.com/Segners/PachinGo/internal/inventory"
	"github.com/Segners/PachinGo/internal/patch"
	"github.com/Segners/PachinGo/internal/report"
	"github.com/xuri/excelize/v2"
)

func TestExport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.xlsx")
	inv := []inventory.HostInventory{
		{
			Name: "web-01", Kind: "vm", Host: "10.0.0.1", OS: "=cmd|' /C calc'!A0",
			Techs: []inventory.Tech{{Name: "React", Version: "18.2.0", Source: "package.json", Path: "/opt/a/package.json"}},
		},
	}
	checks := []executor.HostResult{
		{
			Name: "web-01", Kind: "vm", Host: "10.0.0.1", RebootRequired: true,
			Updates: []patch.Update{{Package: "curl", CurrentVer: "1", AvailableVer: "2", Severity: "security"}},
		},
	}
	if err := report.Export(path, inv, checks); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() < 100 {
		t.Fatalf("file too small: %d", fi.Size())
	}

	f, err := excelize.OpenFile(path)
	if err != nil {
		t.Fatalf("reopen xlsx: %v", err)
	}
	defer func() { _ = f.Close() }()

	for _, sheet := range []string{"Hosts", "Technologies", "Updates"} {
		idx, err := f.GetSheetIndex(sheet)
		if err != nil || idx < 0 {
			t.Fatalf("missing sheet %s (err=%v)", sheet, err)
		}
	}

	osCell, err := f.GetCellValue("Hosts", "D2")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(osCell, "'=") {
		t.Fatalf("expected formula-sanitized OS cell, got %q", osCell)
	}

	sevCell, err := f.GetCellValue("Updates", "F2")
	if err != nil {
		t.Fatal(err)
	}
	if sevCell != "security" {
		t.Fatalf("expected severity=security in Updates!F2, got %q", sevCell)
	}
}

func TestExportEmptyUpdatesWritesFallbackNote(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.xlsx")
	if err := report.Export(path, nil, nil); err != nil {
		t.Fatal(err)
	}
	f, err := excelize.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	note, err := f.GetCellValue("Updates", "A2")
	if err != nil || !strings.Contains(note, "no updates recorded") {
		t.Fatalf("expected fallback note, got %q err=%v", note, err)
	}
}

func TestSanitizeCellFormulaInjection(t *testing.T) {
	cases := map[string]string{
		"=cmd|' /C calc'!A0": "'=cmd|' /C calc'!A0",
		"+SUM(A1:A2)":        "'+SUM(A1:A2)",
		"@HYPERLINK(\"x\")":  "'@HYPERLINK(\"x\")",
		"-1+2":               "'-1+2",
		"-bash: not found":   "-bash: not found",
		"Ubuntu 24.04 LTS":   "Ubuntu 24.04 LTS",
	}
	for in, want := range cases {
		if got := report.SanitizeCell(in); got != want {
			t.Fatalf("SanitizeCell(%q) = %q, want %q", in, got, want)
		}
	}
}
