package report

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Segners/PachinGo/internal/executor"
	"github.com/Segners/PachinGo/internal/inventory"
	"github.com/xuri/excelize/v2"
)

type sheetStyles struct {
	header int
	even   int
	odd    int
	warn   int
	danger int
}

func newSheetStyles(f *excelize.File) sheetStyles {
	header, _ := f.NewStyle(&excelize.Style{
		Fill: excelize.Fill{Type: "pattern", Color: []string{"#0B1F3A"}, Pattern: 1},
		Font: &excelize.Font{Bold: true, Color: "#FFFFFF", Size: 11, Family: "Segoe UI"},
		Border: []excelize.Border{
			{Type: "bottom", Color: "#00B4E6", Style: 2},
		},
		Alignment: &excelize.Alignment{Vertical: "center"},
	})
	rowBorder := []excelize.Border{
		{Type: "bottom", Color: "#D5DEEA", Style: 1},
	}
	even, _ := f.NewStyle(&excelize.Style{
		Fill:      excelize.Fill{Type: "pattern", Color: []string{"#FFFFFF"}, Pattern: 1},
		Font:      &excelize.Font{Color: "#0B1F3A", Size: 10, Family: "Segoe UI"},
		Border:    rowBorder,
		Alignment: &excelize.Alignment{Vertical: "center"},
	})
	odd, _ := f.NewStyle(&excelize.Style{
		Fill:      excelize.Fill{Type: "pattern", Color: []string{"#F4F8FB"}, Pattern: 1},
		Font:      &excelize.Font{Color: "#0B1F3A", Size: 10, Family: "Segoe UI"},
		Border:    rowBorder,
		Alignment: &excelize.Alignment{Vertical: "center"},
	})
	warn, _ := f.NewStyle(&excelize.Style{
		Fill:      excelize.Fill{Type: "pattern", Color: []string{"#FEF3C7"}, Pattern: 1},
		Font:      &excelize.Font{Bold: true, Color: "#92400E", Size: 10, Family: "Segoe UI"},
		Border:    rowBorder,
		Alignment: &excelize.Alignment{Vertical: "center"},
	})
	danger, _ := f.NewStyle(&excelize.Style{
		Fill:      excelize.Fill{Type: "pattern", Color: []string{"#FEE2E2"}, Pattern: 1},
		Font:      &excelize.Font{Bold: true, Color: "#B42318", Size: 10, Family: "Segoe UI"},
		Border:    rowBorder,
		Alignment: &excelize.Alignment{Vertical: "center"},
	})
	return sheetStyles{
		header: header,
		even:   even,
		odd:    odd,
		warn:   warn,
		danger: danger,
	}
}

// SanitizeCell neutralizes spreadsheet formula injection and strips control characters.
func SanitizeCell(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || (r >= 0x20 && r != 0x7f) {
			b.WriteRune(r)
		} else if r == '\t' || r == '\r' {
			b.WriteByte(' ')
		}
	}
	clean := b.String()
	if clean == "" {
		return ""
	}
	switch clean[0] {
	case '=', '+', '@':
		return "'" + clean
	case '-':
		if len(clean) > 1 {
			next := clean[1]
			if (next >= '0' && next <= '9') || next == '=' || next == '+' || next == '@' {
				return "'" + clean
			}
		}
	}
	return clean
}

func sanitizeValue(v any) any {
	if s, ok := v.(string); ok {
		return SanitizeCell(s)
	}
	return v
}

// Export writes Hosts, Technologies and Updates sheets to path with styling and owner-only permissions.
func Export(path string, inv []inventory.HostInventory, checks []executor.HostResult) error {
	f := excelize.NewFile()
	defer func() { _ = f.Close() }()

	styles := newSheetStyles(f)

	hostsSheet := "Hosts"
	techSheet := "Technologies"
	updSheet := "Updates"

	_ = f.SetSheetName("Sheet1", hostsSheet)
	_, _ = f.NewSheet(techSheet)
	_, _ = f.NewSheet(updSheet)

	writeHosts(f, hostsSheet, styles, inv, checks)
	writeTechs(f, techSheet, styles, inv)
	writeUpdates(f, updSheet, styles, checks)

	if err := f.SaveAs(path); err != nil {
		return err
	}
	_ = os.Chmod(path, 0o600)
	return nil
}

func formatSheetHeader(f *excelize.File, sheet string, headers []string, widths []float64, styles sheetStyles, lastRow int) {
	_ = f.SetRowHeight(sheet, 1, 24)
	for i, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		_ = f.SetCellValue(sheet, cell, h)
		if i < len(widths) {
			col, _ := excelize.ColumnNumberToName(i + 1)
			_ = f.SetColWidth(sheet, col, col, widths[i])
		}
	}
	endColCell, _ := excelize.CoordinatesToCellName(len(headers), 1)
	_ = f.SetCellStyle(sheet, "A1", endColCell, styles.header)
	_ = f.SetPanes(sheet, &excelize.Panes{
		Freeze:      true,
		YSplit:      1,
		TopLeftCell: "A2",
		ActivePane:  "bottomLeft",
	})
	if lastRow >= 2 {
		lastCell, _ := excelize.CoordinatesToCellName(len(headers), lastRow)
		_ = f.AutoFilter(sheet, "A1:"+lastCell, []excelize.AutoFilterOptions{})
	}
}

func styleRow(f *excelize.File, sheet string, row, colCount int, styles sheetStyles) {
	_ = f.SetRowHeight(sheet, row, 20)
	st := styles.even
	if row%2 == 1 {
		st = styles.odd
	}
	startCell, _ := excelize.CoordinatesToCellName(1, row)
	endCell, _ := excelize.CoordinatesToCellName(colCount, row)
	_ = f.SetCellStyle(sheet, startCell, endCell, st)
}

func writeHosts(f *excelize.File, sheet string, styles sheetStyles, inv []inventory.HostInventory, checks []executor.HostResult) {
	headers := []string{"name", "kind", "host", "os", "last_scan", "reboot_required", "error"}
	widths := []float64{20, 10, 18, 26, 24, 18, 42}

	checkByName := map[string]executor.HostResult{}
	for _, c := range checks {
		checkByName[c.Name] = c
	}

	now := time.Now().UTC().Format(time.RFC3339)
	rows := make([]inventory.HostInventory, 0, len(inv)+len(checks))
	seen := map[string]struct{}{}
	for _, h := range inv {
		rows = append(rows, h)
		seen[h.Name] = struct{}{}
	}
	for _, c := range checks {
		if _, ok := seen[c.Name]; !ok {
			rows = append(rows, inventory.HostInventory{
				Name: c.Name, Kind: c.Kind, Host: c.Host, OS: c.OS, Error: c.Error,
			})
		}
	}

	for i, h := range rows {
		rowNum := i + 2
		reboot := false
		if c, ok := checkByName[h.Name]; ok {
			reboot = c.RebootRequired
			if h.OS == "" {
				h.OS = c.OS
			}
			if h.Error == "" {
				h.Error = c.Error
			}
		}
		vals := []any{h.Name, h.Kind, h.Host, h.OS, now, reboot, h.Error}
		styleRow(f, sheet, rowNum, len(headers), styles)
		for j, v := range vals {
			cell, _ := excelize.CoordinatesToCellName(j+1, rowNum)
			_ = f.SetCellValue(sheet, cell, sanitizeValue(v))
		}
		if reboot {
			rebootCell, _ := excelize.CoordinatesToCellName(6, rowNum)
			_ = f.SetCellStyle(sheet, rebootCell, rebootCell, styles.warn)
		}
		if h.Error != "" {
			errCell, _ := excelize.CoordinatesToCellName(7, rowNum)
			_ = f.SetCellStyle(sheet, errCell, errCell, styles.danger)
		}
	}
	formatSheetHeader(f, sheet, headers, widths, styles, len(rows)+1)
}

func writeTechs(f *excelize.File, sheet string, styles sheetStyles, inv []inventory.HostInventory) {
	headers := []string{"host", "kind", "tech", "version", "source", "path"}
	widths := []float64{20, 10, 18, 16, 18, 46}
	row := 2
	for _, h := range inv {
		for _, t := range h.Techs {
			vals := []any{h.Name, h.Kind, t.Name, t.Version, t.Source, t.Path}
			styleRow(f, sheet, row, len(headers), styles)
			for j, v := range vals {
				cell, _ := excelize.CoordinatesToCellName(j+1, row)
				_ = f.SetCellValue(sheet, cell, sanitizeValue(v))
			}
			row++
		}
	}
	formatSheetHeader(f, sheet, headers, widths, styles, row-1)
}

func writeUpdates(f *excelize.File, sheet string, styles sheetStyles, checks []executor.HostResult) {
	headers := []string{"host", "kind", "package", "current", "available", "severity"}
	widths := []float64{20, 10, 26, 22, 22, 14}
	row := 2
	for _, h := range checks {
		for _, u := range h.Updates {
			vals := []any{h.Name, h.Kind, u.Package, u.CurrentVer, u.AvailableVer, u.Severity}
			styleRow(f, sheet, row, len(headers), styles)
			for j, v := range vals {
				cell, _ := excelize.CoordinatesToCellName(j+1, row)
				_ = f.SetCellValue(sheet, cell, sanitizeValue(v))
			}
			row++
		}
	}
	if row == 2 {
		styleRow(f, sheet, 2, len(headers), styles)
		_ = f.SetCellValue(sheet, "A2", fmt.Sprintf("no updates recorded at %s", time.Now().UTC().Format(time.RFC3339)))
	}
	formatSheetHeader(f, sheet, headers, widths, styles, row-1)
}
