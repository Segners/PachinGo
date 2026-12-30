package helper

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	maxHelperCmdOutput = 4 << 20 // 4 MiB safety cap
	maxManifestSize    = 131072  // 128 KiB per manifest
	maxManifestCount   = 140
	maxWalkDepth       = 5
)

var cleanEnv = []string{
	"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	"LC_ALL=C",
	"LANG=C",
	"DEBIAN_FRONTEND=noninteractive",
}

// Execute runs a validated Invocation locally on the target Linux host without invoking any shell.
func Execute(ctx context.Context, inv Invocation, version string, logOut io.Writer) Response {
	osName := readOSPrettyName()
	pm, pmBin, pmErr := detectPackageManager(inv.PackageManager)

	resp := Response{
		Verb:    inv.Verb,
		Version: version,
		OS:      osName,
		PM:      pm,
	}

	if inv.Verb == VerbPing {
		resp.OK = true
		return resp
	}

	if inv.Verb == VerbInventory {
		resp.Techs = scanInventoryLocal(ctx, inv.Roots)
		resp.OK = true
		return resp
	}

	if os.Geteuid() != 0 {
		resp.Error = "pachingo-helper doit être exécuté en root via sudo (euid != 0)"
		return resp
	}

	if inv.Verb == VerbReboot {
		logLine(logOut, "→ [helper] programmation du redémarrage système (1s)…")
		if err := spawnDelayedReboot(); err != nil {
			resp.Error = fmt.Sprintf("impossible de programmer le redémarrage : %v", err)
			return resp
		}
		resp.OK = true
		resp.RebootScheduled = true
		logLine(logOut, "✓ redémarrage programmé")
		return resp
	}

	if pmErr != nil {
		resp.Error = pmErr.Error()
		return resp
	}

	switch inv.Verb {
	case VerbCheck:
		logLine(logOut, "→ [helper] vérification des paquets ("+pm+")…")
		updates, err := runCheckLocal(ctx, pm, pmBin)
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Updates = updates
		resp.RebootRequired = checkRebootRequiredLocal(ctx, pm)
		resp.OK = true
		logLine(logOut, fmt.Sprintf("✓ %d mise(s) à jour détectée(s), reboot=%v", len(updates), resp.RebootRequired))
		return resp

	case VerbUpgrade:
		logLine(logOut, "→ [helper] application des mises à jour ("+pm+")…")
		if err := runUpgradeLocal(ctx, pm, pmBin, false, logOut); err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.RebootRequired = checkRebootRequiredLocal(ctx, pm)
		resp.OK = true
		logLine(logOut, fmt.Sprintf("✓ mise à jour terminée, reboot=%v", resp.RebootRequired))
		return resp

	case VerbUpgradeSecurity:
		logLine(logOut, "→ [helper] application des correctifs de sécurité ("+pm+")…")
		if err := runUpgradeLocal(ctx, pm, pmBin, true, logOut); err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.RebootRequired = checkRebootRequiredLocal(ctx, pm)
		resp.OK = true
		logLine(logOut, fmt.Sprintf("✓ correctifs de sécurité appliqués, reboot=%v", resp.RebootRequired))
		return resp

	default:
		resp.Error = fmt.Sprintf("verbe non supporté : %s", inv.Verb)
		return resp
	}
}

func logLine(w io.Writer, msg string) {
	if w == nil {
		return
	}
	_, _ = fmt.Fprintln(w, msg)
}

func readOSPrettyName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			val := strings.TrimPrefix(line, "PRETTY_NAME=")
			return strings.Trim(val, `"'`)
		}
	}
	return ""
}

func findExecutable(candidates ...string) string {
	for _, p := range candidates {
		fi, err := os.Stat(p)
		if err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return p
		}
	}
	return ""
}

func detectPackageManager(override string) (pm string, bin string, err error) {
	table := []struct {
		name  string
		paths []string
	}{
		{"apt", []string{"/usr/bin/apt-get", "/bin/apt-get"}},
		{"dnf", []string{"/usr/bin/dnf", "/bin/dnf"}},
		{"yum", []string{"/usr/bin/yum", "/bin/yum"}},
		{"apk", []string{"/sbin/apk", "/usr/bin/apk"}},
	}

	if override != "" {
		for _, entry := range table {
			if entry.name == override {
				if p := findExecutable(entry.paths...); p != "" {
					return entry.name, p, nil
				}
				return "", "", fmt.Errorf("gestionnaire forcé %q introuvable sur cet hôte", override)
			}
		}
		return "", "", fmt.Errorf("gestionnaire %q invalide", override)
	}

	for _, entry := range table {
		if p := findExecutable(entry.paths...); p != "" {
			return entry.name, p, nil
		}
	}
	return "", "", errors.New("aucun gestionnaire supporté détecté (apt, dnf, yum, apk)")
}

func runExec(ctx context.Context, stream io.Writer, binPath string, args ...string) (string, int, error) {
	//nolint:gosec // binPath and args are strictly constructed from closed whitelists without any shell
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Dir = "/"
	cmd.Env = cleanEnv

	var capBuf limitedBuffer
	capBuf.max = maxHelperCmdOutput

	var outWriter io.Writer = &capBuf
	var forwarder *safeLineForwarder
	if stream != nil {
		forwarder = &safeLineForwarder{dest: stream}
		outWriter = io.MultiWriter(&capBuf, forwarder)
	}
	cmd.Stdout = outWriter
	cmd.Stderr = outWriter

	err := cmd.Run()
	if forwarder != nil {
		forwarder.Flush()
	}

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return capBuf.String(), exitCode, err
}

type limitedBuffer struct {
	b   bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	orig := len(p)
	rem := l.max - l.b.Len()
	if rem <= 0 {
		return orig, nil
	}
	if len(p) > rem {
		p = p[:rem]
	}
	_, err := l.b.Write(p)
	return orig, err
}

func (l *limitedBuffer) String() string {
	return l.b.String()
}

type safeLineForwarder struct {
	dest io.Writer
	buf  strings.Builder
}

func (s *safeLineForwarder) Write(p []byte) (int, error) {
	for _, b := range p {
		if b == '\n' {
			s.emitLine()
			continue
		}
		if b != '\r' {
			s.buf.WriteByte(b)
		}
	}
	return len(p), nil
}

func (s *safeLineForwarder) Flush() {
	if s.buf.Len() > 0 {
		s.emitLine()
	}
}

func (s *safeLineForwarder) emitLine() {
	line := s.buf.String()
	s.buf.Reset()
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, JSONPrefix) || strings.HasPrefix(trimmed, ErrPrefix) {
		return
	}
	_, _ = fmt.Fprintln(s.dest, line)
}

func runCheckLocal(ctx context.Context, pm, pmBin string) ([]UpdateItem, error) {
	switch pm {
	case "apt":
		_, _, _ = runExec(ctx, nil, pmBin, "update", "-qq")
		aptBin := findExecutable("/usr/bin/apt", "/bin/apt")
		if aptBin == "" {
			return nil, errors.New("/usr/bin/apt introuvable")
		}
		out, _, err := runExec(ctx, nil, aptBin, "list", "--upgradable")
		if err != nil {
			return nil, fmt.Errorf("apt list --upgradable: %w", err)
		}
		return ParseAptUpgradable(out), nil

	case "dnf", "yum":
		out, code, err := runExec(ctx, nil, pmBin, "check-update", "-q")
		// dnf/yum check-update returns exit code 100 when updates are available.
		if err != nil && code != 100 && strings.TrimSpace(out) == "" {
			return nil, fmt.Errorf("%s check-update: %w", pm, err)
		}
		updates := ParseDnfCheckUpdate(out)
		if len(updates) > 0 {
			if secOut, _, secErr := runExec(ctx, nil, pmBin, "updateinfo", "list", "security", "-q"); secErr == nil {
				updates = MarkDnfSecurityAdvisories(updates, secOut)
			}
		}
		return updates, nil

	case "apk":
		_, _, _ = runExec(ctx, nil, pmBin, "update", "-q")
		out, _, err := runExec(ctx, nil, pmBin, "version", "-l", "<")
		if err != nil && strings.TrimSpace(out) == "" {
			return nil, fmt.Errorf("apk version: %w", err)
		}
		return ParseApkVersion(out), nil

	default:
		return nil, fmt.Errorf("gestionnaire non supporté : %s", pm)
	}
}

func runUpgradeLocal(ctx context.Context, pm, pmBin string, securityOnly bool, stream io.Writer) error {
	switch pm {
	case "apt":
		if _, _, err := runExec(ctx, stream, pmBin, "update", "-y"); err != nil {
			return fmt.Errorf("apt-get update: %w", err)
		}
		if !securityOnly {
			_, _, err := runExec(
				ctx,
				stream,
				pmBin,
				"-y",
				"-o", "Dpkg::Options::=--force-confdef",
				"-o", "Dpkg::Options::=--force-confold",
				"upgrade",
			)
			return err
		}
		updates, err := runCheckLocal(ctx, pm, pmBin)
		if err != nil {
			return err
		}
		var secPkgs []string
		for _, u := range updates {
			if u.Severity == "security" && ValidPkgNameRe.MatchString(u.Package) {
				secPkgs = append(secPkgs, u.Package)
			}
		}
		if len(secPkgs) == 0 {
			logLine(stream, "✓ aucun paquet de sécurité en attente")
			return nil
		}
		args := []string{
			"-y",
			"-o", "Dpkg::Options::=--force-confdef",
			"-o", "Dpkg::Options::=--force-confold",
			"install",
			"--only-upgrade",
			"--",
		}
		args = append(args, secPkgs...)
		_, _, err = runExec(ctx, stream, pmBin, args...)
		return err

	case "dnf":
		if securityOnly {
			_, _, err := runExec(ctx, stream, pmBin, "upgrade", "--security", "-y")
			return err
		}
		_, _, err := runExec(ctx, stream, pmBin, "upgrade", "-y")
		return err

	case "yum":
		if securityOnly {
			_, _, err := runExec(ctx, stream, pmBin, "update", "--security", "-y")
			return err
		}
		_, _, err := runExec(ctx, stream, pmBin, "update", "-y")
		return err

	case "apk":
		if _, _, err := runExec(ctx, stream, pmBin, "update"); err != nil {
			return err
		}
		_, _, err := runExec(ctx, stream, pmBin, "upgrade")
		return err

	default:
		return fmt.Errorf("gestionnaire non supporté : %s", pm)
	}
}

func checkRebootRequiredLocal(ctx context.Context, pm string) bool {
	switch pm {
	case "apt":
		if _, err := os.Stat("/run/reboot-required"); err == nil {
			return true
		}
		if _, err := os.Stat("/var/run/reboot-required"); err == nil {
			return true
		}
		return false

	case "dnf", "yum":
		if nr := findExecutable("/usr/bin/needs-restarting", "/bin/needs-restarting"); nr != "" {
			_, code, _ := runExec(ctx, nil, nr, "-r")
			return code == 1
		}
		curBytes, err := os.ReadFile("/proc/sys/kernel/osrelease")
		if err != nil {
			return false
		}
		cur := strings.TrimSpace(string(curBytes))
		entries, err := os.ReadDir("/lib/modules")
		if err != nil || len(entries) == 0 {
			return false
		}
		var names []string
		for _, e := range entries {
			if e.IsDir() {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		return len(names) > 0 && cur != "" && names[len(names)-1] != cur

	default:
		return false
	}
}

func spawnDelayedReboot() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	//nolint:gosec // spawns our own root-owned binary with an internal constant flag
	cmd := exec.Command(exe, DelayedRebootArg)
	cmd.Dir = "/"
	cmd.Env = cleanEnv
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	detachProcess(cmd)
	return cmd.Start()
}

// ExecuteDelayedReboot waits 1 second so the SSH session closes cleanly, then triggers system reboot.
func ExecuteDelayedReboot() error {
	if os.Geteuid() != 0 {
		return errors.New("root required")
	}
	time.Sleep(1 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	candidates := []struct {
		bin  string
		args []string
	}{
		{"/bin/systemctl", []string{"reboot"}},
		{"/usr/bin/systemctl", []string{"reboot"}},
		{"/sbin/shutdown", []string{"-r", "now"}},
		{"/usr/sbin/shutdown", []string{"-r", "now"}},
		{"/sbin/reboot", nil},
		{"/usr/sbin/reboot", nil},
	}
	for _, c := range candidates {
		if findExecutable(c.bin) != "" {
			if _, _, err := runExec(ctx, nil, c.bin, c.args...); err == nil {
				return nil
			}
		}
	}
	return errors.New("no working reboot binary found")
}

func scanInventoryLocal(ctx context.Context, roots []string) []TechItem {
	var techs []TechItem

	// 1. Global runtime probes using verified absolute binary paths (isolated, no shell)
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	if goBin := findExecutable("/usr/local/go/bin/go", "/usr/bin/go", "/bin/go"); goBin != "" {
		if out, _, err := runExec(probeCtx, nil, goBin, "version"); err == nil {
			if v := matchFirstGroup(out, `go version go([0-9][^\s]*)`); v != "" {
				techs = append(techs, TechItem{Name: "Go", Version: v, Source: "global", Path: goBin})
			}
		}
	}

	if dkBin := findExecutable("/usr/bin/docker", "/usr/local/bin/docker"); dkBin != "" {
		if out, _, err := runExec(probeCtx, nil, dkBin, "--version"); err == nil {
			if v := matchFirstGroup(out, `(?i)Docker version\s+([0-9][^,\s]*)`); v != "" {
				techs = append(techs, TechItem{Name: "Docker", Version: v, Source: "global", Path: dkBin})
			}
		}
	}

	if dnBin := findExecutable("/usr/bin/dotnet", "/usr/local/bin/dotnet", "/usr/share/dotnet/dotnet"); dnBin != "" {
		if out, _, err := runExec(probeCtx, nil, dnBin, "--version"); err == nil {
			line := strings.TrimSpace(strings.SplitN(out, "\n", 2)[0])
			if regexp.MustCompile(`^[0-9]`).MatchString(line) {
				techs = append(techs, TechItem{Name: ".NET", Version: line, Source: "global", Path: dnBin})
			}
		}
		if out, _, err := runExec(probeCtx, nil, dnBin, "--list-runtimes"); err == nil {
			if v := matchFirstGroup(out, `(?i)Microsoft\.AspNetCore\.App\s+([0-9][^\s]*)`); v != "" {
				techs = append(techs, TechItem{Name: "ASP.NET Core", Version: v, Source: "global", Path: dnBin})
			}
		}
	}

	// Python isolated mode (-I) prevents importing modules from cwd or untrusted PYTHONPATH
	if pyBin := findExecutable("/usr/bin/python3", "/usr/local/bin/python3"); pyBin != "" {
		pyCode := `import importlib; [print(lbl+":"+getattr(m,"__version__","present")) for mod,lbl in [("flask","Flask"),("django","Django"),("fastapi","FastAPI")] for m in [importlib.util.find_spec(mod) and importlib.import_module(mod)] if m]`
		if out, _, err := runExec(probeCtx, nil, pyBin, "-I", "-c", pyCode); err == nil {
			for _, line := range strings.Split(out, "\n") {
				parts := strings.SplitN(strings.TrimSpace(line), ":", 2)
				if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
					techs = append(techs, TechItem{Name: parts[0], Version: parts[1], Source: "global", Path: "python3"})
				}
			}
		}
	}

	// 2. Bounded, non-symlink-following filesystem manifest scan
	if len(roots) == 0 {
		roots = defaultSafeScanRoots
	}
	scanned := 0
	for _, r := range roots {
		cleanRoot, err := ValidateSafeRoot(r)
		if err != nil {
			continue
		}
		walkBoundedDir(cleanRoot, 0, &scanned, &techs)
		if scanned >= maxManifestCount {
			break
		}
	}

	return DedupeTechItems(techs)
}

var skippedDirNames = map[string]struct{}{
	"node_modules": {},
	".git":         {},
	".venv":        {},
	"venv":         {},
	"vendor":       {},
	".ssh":         {},
	".cache":       {},
	"proc":         {},
	"sys":          {},
	"dev":          {},
}

func isInterestingManifest(name string) (matched bool, needsContent bool) {
	lower := strings.ToLower(name)
	switch lower {
	case "package.json", "requirements.txt", "pyproject.toml", "composer.json", "go.mod":
		return true, true
	case "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
		"blazor.webassembly.js", "blazor.server.js":
		return true, false
	}
	if strings.HasSuffix(lower, ".csproj") || strings.HasSuffix(lower, ".fsproj") || strings.HasSuffix(lower, ".deps.json") {
		return true, true
	}
	return false, false
}

func walkBoundedDir(dir string, depth int, scanned *int, out *[]TechItem) {
	if depth > maxWalkDepth || *scanned >= maxManifestCount {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if *scanned >= maxManifestCount {
			return
		}
		name := entry.Name()
		// Never follow symlinks
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		fullPath := filepath.ToSlash(filepath.Join(dir, name))
		if entry.IsDir() {
			if _, skip := skippedDirNames[name]; skip {
				continue
			}
			if _, err := ValidateSafeRoot(fullPath); err != nil {
				continue
			}
			walkBoundedDir(fullPath, depth+1, scanned, out)
			continue
		}
		if !entry.Type().IsRegular() {
			continue
		}
		ok, needsContent := isInterestingManifest(name)
		if !ok {
			continue
		}
		*scanned++
		content := ""
		if needsContent {
			content = readLimitedRegularFile(fullPath, maxManifestSize)
			if content == "" {
				continue
			}
		}
		*out = append(*out, ParseManifestTechs(fullPath, content)...)
	}
}

func readLimitedRegularFile(filePath string, limit int64) string {
	//nolint:gosec // filePath is a verified regular non-symlink manifest inside allowed scan roots
	f, err := os.Open(filePath)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return ""
	}
	return string(data)
}
