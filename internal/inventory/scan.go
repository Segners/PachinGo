package inventory

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/Segners/PachinGo/internal/config"
	"github.com/Segners/PachinGo/internal/helper"
	"github.com/Segners/PachinGo/internal/patch"
	"github.com/Segners/PachinGo/internal/sshx"
)

// Tech is a detected technology and version.
type Tech struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source"` // global | package.json | requirements.txt | pyproject.toml
	Path    string `json:"path,omitempty"`
}

// HostInventory is the scan result for one host.
type HostInventory struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Host  string `json:"host"`
	OS    string `json:"os,omitempty"`
	Techs []Tech `json:"techs"`
	Error string `json:"error,omitempty"`
}

func scanHostViaHelper(ctx context.Context, cfg *config.Config, t config.Target, client *sshx.Client, inv *HostInventory) {
	useSudo := !strings.EqualFold(cfg.EffectiveUser(t), "root")
	cmd := helper.BuildRemoteCommand(useSudo, helper.Invocation{
		Verb:  helper.VerbInventory,
		Roots: cfg.ScanRoots,
	})
	out, _ := client.Run(ctx, cmd)
	resp, err := helper.ExtractResponse(out)
	if err != nil {
		inv.Error = err.Error()
		return
	}
	if resp.OS != "" {
		inv.OS = resp.OS
	}
	techs := make([]Tech, 0, len(resp.Techs))
	for _, it := range resp.Techs {
		techs = append(techs, Tech{
			Name:    it.Name,
			Version: it.Version,
			Source:  it.Source,
			Path:    it.Path,
		})
	}
	inv.Techs = dedupeTechs(techs)
}

// ScanHost connects and detects Angular, React, Flask, Django, Blazor/.NET.
func ScanHost(ctx context.Context, cfg *config.Config, t config.Target) HostInventory {
	inv := HostInventory{
		Name:  t.Name,
		Kind:  string(t.Kind),
		Host:  t.Host,
		Techs: []Tech{},
	}
	client, err := sshx.Dial(ctx, cfg, t)
	if err != nil {
		inv.Error = err.Error()
		return inv
	}
	defer func() { _ = client.Close() }()

	if cfg.EffectiveMode(t) == config.ModeHelper {
		scanHostViaHelper(ctx, cfg, t, client, &inv)
		return inv
	}

	mgr, mgrErr := patch.New(ctx, client)
	if mgrErr != nil && helper.IsHelperInterceptOutput(mgrErr.Error()) {
		scanHostViaHelper(ctx, cfg, t, client, &inv)
		return inv
	}
	if mgrErr == nil {
		inv.OS = mgr.OSPrettyName(ctx)
	}

	techs := scanGlobal(ctx, client)
	techs = append(techs, scanProjects(ctx, client, cfg.ScanRoots)...)
	inv.Techs = dedupeTechs(techs)
	return inv
}

// ScanAll inventorie les technos des cibles demandées.
// Une liste de noms vide couvre toutes les cibles activées.
func ScanAll(ctx context.Context, cfg *config.Config, names []string) ([]HostInventory, error) {
	targets, err := cfg.SelectTargets(names)
	if err != nil {
		return nil, err
	}
	out := make([]HostInventory, len(targets))
	limit := cfg.Concurrency
	if limit <= 0 {
		limit = 1
	}
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t config.Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = ScanHost(ctx, cfg, t)
		}(i, t)
	}
	wg.Wait()
	return out, nil
}

func randomNonce() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "7f4a9c2e1b8d0365"
	}
	return hex.EncodeToString(b[:])
}

// scanGlobal probes global runtimes and frameworks in a single SSH round-trip.
func scanGlobal(ctx context.Context, client *sshx.Client) []Tech {
	nonce := randomNonce()
	sec := func(tag string) string { return "__PG_" + nonce + "_" + tag + "__" }

	script := `
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
echo "` + sec("NG") + `"
ng version 2>/dev/null | head -35 || true
echo "` + sec("REACT") + `"
npm ls -g react --depth=0 2>/dev/null | head -10 || true
echo "` + sec("PY") + `"
(python3 - <<'PYEOF'
for mod, label in [("flask", "Flask"), ("django", "Django"), ("fastapi", "FastAPI")]:
    try:
        m = __import__(mod)
        v = getattr(m, "__version__", "")
        if not v and mod == "django":
            import django
            v = django.get_version()
        if v:
            print(f"{label}:{v}")
    except Exception:
        pass
PYEOF
) 2>/dev/null || true
echo "` + sec("PIP") + `"
(pip3 show flask django fastapi 2>/dev/null || pip show flask django fastapi 2>/dev/null) || true
echo "` + sec("DOTNET_VER") + `"
dotnet --version 2>/dev/null | head -3 || true
echo "` + sec("DOTNET_RT") + `"
dotnet --list-runtimes 2>/dev/null | head -20 || true
echo "` + sec("GO") + `"
go version 2>/dev/null | head -2 || true
echo "` + sec("DOCKER") + `"
docker --version 2>/dev/null | head -2 || true
`
	out, err := client.Shell(ctx, script)
	if err != nil && strings.TrimSpace(out) == "" {
		return nil
	}
	out = strings.ReplaceAll(out, "\r", "")

	sections := map[string]string{}
	var currentTag string
	var buf strings.Builder
	prefix := "__PG_" + nonce + "_"
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, prefix) && strings.HasSuffix(trimmed, "__") {
			if currentTag != "" {
				sections[currentTag] = buf.String()
				buf.Reset()
			}
			currentTag = strings.TrimSuffix(strings.TrimPrefix(trimmed, prefix), "__")
			continue
		}
		if currentTag != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	if currentTag != "" {
		sections[currentTag] = buf.String()
	}

	var techs []Tech

	if ngOut := sections["NG"]; ngOut != "" {
		if v := matchFirst(ngOut, `(?i)Angular CLI:\s*([0-9][^\s]*)`); v != "" {
			techs = append(techs, Tech{Name: "Angular", Version: v, Source: "global", Path: "ng"})
		} else if v := matchFirst(ngOut, `(?i)@angular/core\s+([0-9][^\s]*)`); v != "" {
			techs = append(techs, Tech{Name: "Angular", Version: v, Source: "global", Path: "ng"})
		}
	}

	if reactOut := sections["REACT"]; reactOut != "" {
		if v := matchFirst(reactOut, `react@([0-9][^\s]*)`); v != "" {
			techs = append(techs, Tech{Name: "React", Version: v, Source: "global", Path: "npm -g"})
		}
	}

	if pyOut := sections["PY"]; pyOut != "" {
		for _, line := range strings.Split(pyOut, "\n") {
			parts := strings.SplitN(strings.TrimSpace(line), ":", 2)
			if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
				techs = append(techs, Tech{Name: parts[0], Version: parts[1], Source: "global", Path: "python"})
			}
		}
	}

	if pipOut := sections["PIP"]; pipOut != "" {
		var curName string
		for _, line := range strings.Split(pipOut, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(strings.ToLower(line), "name:") {
				raw := strings.ToLower(strings.TrimSpace(line[5:]))
				switch raw {
				case "flask":
					curName = "Flask"
				case "django":
					curName = "Django"
				case "fastapi":
					curName = "FastAPI"
				default:
					curName = ""
				}
			} else if curName != "" && strings.HasPrefix(strings.ToLower(line), "version:") {
				ver := strings.TrimSpace(line[8:])
				if ver != "" && !hasTech(techs, curName) {
					techs = append(techs, Tech{Name: curName, Version: ver, Source: "global", Path: "pip"})
				}
				curName = ""
			}
		}
	}

	if dnVer := strings.TrimSpace(sections["DOTNET_VER"]); dnVer != "" {
		v := firstLine(dnVer)
		if v != "" && regexp.MustCompile(`^[0-9]`).MatchString(v) {
			techs = append(techs, Tech{Name: ".NET", Version: v, Source: "global", Path: "dotnet"})
		}
	}
	if dnRT := sections["DOTNET_RT"]; dnRT != "" {
		if v := matchFirst(dnRT, `(?i)Microsoft\.AspNetCore\.App\s+([0-9][^\s]*)`); v != "" && !hasTech(techs, "ASP.NET Core") {
			techs = append(techs, Tech{Name: "ASP.NET Core", Version: v, Source: "global", Path: "dotnet --list-runtimes"})
		}
	}

	if goOut := sections["GO"]; goOut != "" {
		if v := matchFirst(goOut, `go version go([0-9][^\s]*)`); v != "" {
			techs = append(techs, Tech{Name: "Go", Version: v, Source: "global", Path: "go"})
		}
	}

	if dkOut := sections["DOCKER"]; dkOut != "" {
		if v := matchFirst(dkOut, `(?i)Docker version\s+([0-9][^,\s]*)`); v != "" {
			techs = append(techs, Tech{Name: "Docker", Version: v, Source: "global", Path: "docker"})
		}
	}

	return techs
}

const maxManifestBytes = 131072 // 128 KiB cap per remote manifest file

// BuildProjectFindScript builds a safe POSIX shell script that locates project manifests without eval.
func BuildProjectFindScript(roots []string) string {
	if len(roots) == 0 {
		roots = []string{"/var/www", "/opt", "/srv", "/app", "$HOME"}
	}
	return `
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
set --` + " " + strings.Join(quoteAll(roots), " ") + `
for r in "$@"; do
  case "$r" in
    '$HOME') r="$HOME" ;;
    '$HOME/'*) sub=${r#'$HOME/'}; r="$HOME/$sub" ;;
    '~') r="$HOME" ;;
    '~/'*) sub=${r#'~/'}; r="$HOME/$sub" ;;
  esac
  case "$r" in
    /*) ;;
    *) continue ;;
  esac
  [ -d "$r" ] || continue
  find "$r" -maxdepth 5 \
    \( -name node_modules -o -name .git -o -name .venv -o -name venv -o -name vendor \) -prune -o \
    -type f \( \
      -name package.json -o \
      -name requirements.txt -o \
      -name pyproject.toml -o \
      -name composer.json -o \
      -name go.mod -o \
      -name docker-compose.yml -o \
      -name docker-compose.yaml -o \
      -name compose.yml -o \
      -name compose.yaml -o \
      -name '*.csproj' -o \
      -name '*.fsproj' -o \
      -name 'blazor.webassembly.js' -o \
      -name 'blazor.server.js' -o \
      -name '*.deps.json' \
    \) -print 2>/dev/null
done | head -120
`
}

// scanProjects locates and reads all discovered manifest files in a single streamed SSH command.
func scanProjects(ctx context.Context, client *sshx.Client, roots []string) []Tech {
	nonce := randomNonce()
	beginMark := "___PG_BEGIN_" + nonce + "___:"
	endMark := "___PG_END_" + nonce + "___"

	batchScript := fmt.Sprintf(`(%s) | while IFS= read -r f; do
  [ -n "$f" ] || continue
  printf '%%s%%s\n' '%s' "$f"
  case "$f" in
    *blazor.webassembly.js|*blazor.server.js|*docker-compose.yml|*docker-compose.yaml|*compose.yml|*compose.yaml)
      ;;
    *)
      head -c %d -- "$f" 2>/dev/null || true
      printf '\n'
      ;;
  esac
  printf '%%s\n' '%s'
done`, BuildProjectFindScript(roots), beginMark, maxManifestBytes, endMark)

	out, err := client.Shell(ctx, batchScript)
	if err != nil && strings.TrimSpace(out) == "" {
		return nil
	}
	out = strings.ReplaceAll(out, "\r", "")

	var techs []Tech
	var curPath string
	var body strings.Builder

	flushFile := func(path, content string) {
		if path == "" || !strings.HasPrefix(path, "/") {
			return
		}
		lower := strings.ToLower(path)
		switch {
		case strings.HasSuffix(path, "package.json"):
			techs = append(techs, ParsePackageJSON(content, path)...)
		case strings.HasSuffix(path, "requirements.txt"):
			techs = append(techs, ParseRequirements(content, path)...)
		case strings.HasSuffix(path, "pyproject.toml"):
			techs = append(techs, ParsePyProject(content, path)...)
		case strings.HasSuffix(path, "composer.json"):
			techs = append(techs, ParseComposerJSON(content, path)...)
		case strings.HasSuffix(path, "go.mod"):
			techs = append(techs, ParseGoMod(content, path)...)
		case strings.HasSuffix(lower, ".csproj"), strings.HasSuffix(lower, ".fsproj"):
			techs = append(techs, ParseDotNetProject(content, path)...)
		case strings.HasSuffix(path, "blazor.webassembly.js"):
			techs = append(techs, Tech{Name: "Blazor", Version: "WebAssembly", Source: "deployed", Path: path})
		case strings.HasSuffix(path, "blazor.server.js"):
			techs = append(techs, Tech{Name: "Blazor", Version: "Server", Source: "deployed", Path: path})
		case strings.HasSuffix(lower, "docker-compose.yml"),
			strings.HasSuffix(lower, "docker-compose.yaml"),
			strings.HasSuffix(lower, "/compose.yml"),
			strings.HasSuffix(lower, "/compose.yaml"):
			techs = append(techs, Tech{Name: "Docker Compose", Version: "stack", Source: "compose", Path: path})
		case strings.HasSuffix(path, ".deps.json"):
			techs = append(techs, ParseDepsJSON(content, path)...)
		}
	}

	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, beginMark) {
			curPath = strings.TrimSpace(strings.TrimPrefix(line, beginMark))
			body.Reset()
			continue
		}
		if strings.TrimSpace(line) == endMark {
			flushFile(curPath, body.String())
			curPath = ""
			body.Reset()
			continue
		}
		if curPath != "" {
			body.WriteString(line)
			body.WriteByte('\n')
		}
	}
	return techs
}

func quoteAll(roots []string) []string {
	out := make([]string, len(roots))
	for i, r := range roots {
		out[i] = shellQuote(r)
	}
	return out
}

func shellQuote(s string) string {
	return `'` + strings.ReplaceAll(s, `'`, `'\''`) + `'`
}

type packageJSON struct {
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

// ParsePackageJSON extracts JS/TS framework versions from package.json content.
func ParsePackageJSON(content, path string) []Tech {
	var pkg packageJSON
	if err := json.Unmarshal([]byte(content), &pkg); err != nil {
		return nil
	}
	var techs []Tech
	lookup := func(name, dep string) {
		if v, ok := pkg.Dependencies[dep]; ok {
			techs = append(techs, Tech{Name: name, Version: cleanSemver(v), Source: "package.json", Path: path})
			return
		}
		if v, ok := pkg.DevDependencies[dep]; ok {
			techs = append(techs, Tech{Name: name, Version: cleanSemver(v), Source: "package.json", Path: path})
		}
	}
	lookup("Angular", "@angular/core")
	lookup("React", "react")
	lookup("Vue", "vue")
	lookup("Next.js", "next")
	lookup("Nuxt", "nuxt")
	lookup("NestJS", "@nestjs/core")
	return techs
}

var reqLine = regexp.MustCompile(`(?i)^(flask|django|fastapi)(?:\[[^\]]*\])?\s*([=<>!~]+)\s*([^\s;#]+)`)

func normalizePyFramework(raw string) string {
	switch strings.ToLower(raw) {
	case "django":
		return "Django"
	case "fastapi":
		return "FastAPI"
	default:
		return "Flask"
	}
}

// ParseRequirements extracts Flask/Django/FastAPI from requirements.txt.
func ParseRequirements(content, path string) []Tech {
	var techs []Tech
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := reqLine.FindStringSubmatch(line)
		if m != nil {
			name := normalizePyFramework(m[1])
			techs = append(techs, Tech{Name: name, Version: cleanSemver(m[3]), Source: "requirements.txt", Path: path})
			continue
		}
		lower := strings.ToLower(line)
		for _, pair := range []struct{ prefix, label string }{
			{"flask", "Flask"},
			{"django", "Django"},
			{"fastapi", "FastAPI"},
		} {
			if strings.HasPrefix(lower, pair.prefix) && !containsWord(techs, pair.label) {
				techs = append(techs, Tech{Name: pair.label, Version: extractBareVersion(line), Source: "requirements.txt", Path: path})
			}
		}
	}
	return techs
}

// ParsePyProject extracts Flask/Django/FastAPI from pyproject.toml.
func ParsePyProject(content, path string) []Tech {
	var techs []Tech
	patterns := []struct {
		name string
		re   *regexp.Regexp
	}{
		{"Flask", regexp.MustCompile(`(?i)["']flask(?:\[.*?\])?([=<>!~]+)([^"'\s,]+)["']`)},
		{"Django", regexp.MustCompile(`(?i)["']django(?:\[.*?\])?([=<>!~]+)([^"'\s,]+)["']`)},
		{"FastAPI", regexp.MustCompile(`(?i)["']fastapi(?:\[.*?\])?([=<>!~]+)([^"'\s,]+)["']`)},
		{"Flask", regexp.MustCompile(`(?i)(?m)^\s*flask\s*=\s*["']?([^"'\s]+)`)},
		{"Django", regexp.MustCompile(`(?i)(?m)^\s*django\s*=\s*["']?([^"'\s]+)`)},
		{"FastAPI", regexp.MustCompile(`(?i)(?m)^\s*fastapi\s*=\s*["']?([^"'\s]+)`)},
	}
	for _, p := range patterns {
		for _, m := range p.re.FindAllStringSubmatch(content, -1) {
			ver := ""
			if len(m) >= 3 {
				ver = m[2]
			} else if len(m) == 2 {
				ver = m[1]
			}
			if ver != "" && !containsWord(techs, p.name) {
				techs = append(techs, Tech{Name: p.name, Version: cleanSemver(ver), Source: "pyproject.toml", Path: path})
			}
		}
	}
	return techs
}

type composerJSON struct {
	Require    map[string]string `json:"require"`
	RequireDev map[string]string `json:"require-dev"`
}

// ParseComposerJSON extracts Laravel and Symfony versions from composer.json.
func ParseComposerJSON(content, path string) []Tech {
	var comp composerJSON
	if err := json.Unmarshal([]byte(content), &comp); err != nil {
		return nil
	}
	var techs []Tech
	lookup := func(name, dep string) {
		if v, ok := comp.Require[dep]; ok && !containsWord(techs, name) {
			techs = append(techs, Tech{Name: name, Version: cleanSemver(v), Source: "composer.json", Path: path})
			return
		}
		if v, ok := comp.RequireDev[dep]; ok && !containsWord(techs, name) {
			techs = append(techs, Tech{Name: name, Version: cleanSemver(v), Source: "composer.json", Path: path})
		}
	}
	lookup("Laravel", "laravel/framework")
	lookup("Symfony", "symfony/framework-bundle")
	lookup("Symfony", "symfony/http-kernel")
	return techs
}

// ParseGoMod extracts the Go toolchain version from go.mod.
func ParseGoMod(content, path string) []Tech {
	ver := matchFirst(content, `(?m)^go\s+([0-9][^\s]*)`)
	if ver == "" {
		return nil
	}
	return []Tech{{
		Name:    "Go",
		Version: cleanSemver(ver),
		Source:  "go.mod",
		Path:    path,
	}}
}

// ParseDotNetProject detects Blazor / ASP.NET Core from a .csproj/.fsproj.
func ParseDotNetProject(content, path string) []Tech {
	content = strings.ReplaceAll(content, "\r", "")
	var techs []Tech

	tfm := matchFirst(content, `(?i)<TargetFramework>\s*([^<]+)\s*</TargetFramework>`)
	if tfm == "" {
		tfm = matchFirst(content, `(?i)<TargetFrameworks>\s*([^<]+)\s*</TargetFrameworks>`)
		if tfm != "" {
			tfm = strings.Split(tfm, ";")[0]
		}
	}
	tfm = strings.TrimSpace(tfm)

	isBlazor := strings.Contains(content, "Microsoft.NET.Sdk.BlazorWebAssembly") ||
		regexp.MustCompile(`(?i)Microsoft\.AspNetCore\.Components(\.Web(Assembly)?)?`).MatchString(content) ||
		regexp.MustCompile(`(?i)<PackageReference[^>]*Include\s*=\s*["']Microsoft\.AspNetCore\.Components`).MatchString(content)

	isAspNet := isBlazor ||
		strings.Contains(content, "Microsoft.NET.Sdk.Web") ||
		regexp.MustCompile(`(?i)Microsoft\.AspNetCore\.`).MatchString(content)

	if isBlazor {
		ver := blazorVersion(content)
		if ver == "" {
			ver = tfm
		}
		if ver == "" {
			ver = "present"
		}
		techs = append(techs, Tech{Name: "Blazor", Version: cleanSemver(ver), Source: "csproj", Path: path})
	}
	if isAspNet && !isBlazor {
		ver := tfm
		if ver == "" {
			ver = "present"
		}
		techs = append(techs, Tech{Name: "ASP.NET Core", Version: cleanSemver(ver), Source: "csproj", Path: path})
	}
	if tfm != "" && (isBlazor || isAspNet) {
		techs = append(techs, Tech{Name: ".NET", Version: cleanSemver(tfm), Source: "csproj", Path: path})
	}
	return techs
}

func blazorVersion(content string) string {
	patterns := []string{
		`(?i)<PackageReference[^>]*Include\s*=\s*["']Microsoft\.AspNetCore\.Components\.WebAssembly["'][^>]*Version\s*=\s*["']([^"']+)["']`,
		`(?i)<PackageReference[^>]*Include\s*=\s*["']Microsoft\.AspNetCore\.Components\.Web["'][^>]*Version\s*=\s*["']([^"']+)["']`,
		`(?i)<PackageReference[^>]*Include\s*=\s*["']Microsoft\.AspNetCore\.Components\.WebAssembly["'][^>]*>\s*<Version>\s*([^<]+)\s*</Version>`,
		`(?i)<PackageReference[^>]*Include\s*=\s*["']Microsoft\.AspNetCore\.Components\.Web["'][^>]*>\s*<Version>\s*([^<]+)\s*</Version>`,
	}
	for _, p := range patterns {
		if v := matchFirst(content, p); v != "" {
			return v
		}
	}
	return ""
}

// ParseDepsJSON detects Blazor from a published *.deps.json.
func ParseDepsJSON(content, path string) []Tech {
	lower := strings.ToLower(content)
	if !strings.Contains(lower, "microsoft.aspnetcore.components") {
		return nil
	}
	ver := matchFirst(content, `(?i)"Microsoft\.AspNetCore\.Components\.Web(?:Assembly)?/([0-9][^"]*)"`)
	if ver == "" {
		ver = matchFirst(content, `(?i)"Microsoft\.AspNetCore\.App/([0-9][^"]*)"`)
	}
	if ver == "" {
		ver = "present"
	}
	return []Tech{{
		Name:    "Blazor",
		Version: cleanSemver(ver),
		Source:  "deps.json",
		Path:    path,
	}}
}

func cleanSemver(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "^")
	v = strings.TrimPrefix(v, "~")
	v = strings.TrimPrefix(v, ">=")
	v = strings.TrimPrefix(v, "<=")
	v = strings.TrimPrefix(v, "==")
	v = strings.TrimPrefix(v, "~=")
	v = strings.TrimPrefix(v, ">")
	v = strings.TrimPrefix(v, "<")
	return strings.TrimSpace(v)
}

func extractBareVersion(line string) string {
	re := regexp.MustCompile(`[=<>!~]+\s*([0-9][^\s;#]*)`)
	if m := re.FindStringSubmatch(line); m != nil {
		return cleanSemver(m[1])
	}
	return "present"
}

func matchFirst(s, pattern string) string {
	re := regexp.MustCompile(pattern)
	m := re.FindStringSubmatch(s)
	if len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func hasTech(techs []Tech, name string) bool {
	return containsWord(techs, name)
}

func containsWord(techs []Tech, name string) bool {
	for _, t := range techs {
		if t.Name == name {
			return true
		}
	}
	return false
}

func dedupeTechs(in []Tech) []Tech {
	type key struct{ name, path, source string }
	seen := map[key]struct{}{}
	out := make([]Tech, 0, len(in))
	for _, t := range in {
		k := key{t.Name, t.Path, t.Source}
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, t)
	}
	return out
}
