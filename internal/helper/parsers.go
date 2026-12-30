package helper

import (
	"encoding/json"
	"regexp"
	"strings"
)

var (
	ValidPkgNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9+._-]{0,127}$`)
	aptLineRe      = regexp.MustCompile(`^([^\s/]+)/([^\s]+)\s+(\S+)\s+\S+\s+\[upgradable from:\s*([^\]]+)\]`)
	dnfLineRe      = regexp.MustCompile(`^(\S+)\s+(\S+)\s+(\S+)`)
	apkVerRe       = regexp.MustCompile(`^(.*)-([0-9].*)$`)
	reqLineRe      = regexp.MustCompile(`(?i)^(flask|django|fastapi)(?:\[[^\]]*\])?\s*([=<>!~]+)\s*([^\s;#]+)`)
	bareVerRe      = regexp.MustCompile(`[=<>!~]+\s*([0-9][^\s;#]*)`)
)

// ParseAptUpgradable parses `apt list --upgradable` output.
func ParseAptUpgradable(out string) []UpdateItem {
	var updates []UpdateItem
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Listing") {
			continue
		}
		m := aptLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		sev := "regular"
		if strings.Contains(strings.ToLower(m[2]), "security") {
			sev = "security"
		}
		updates = append(updates, UpdateItem{
			Package:      m[1],
			AvailableVer: m[3],
			CurrentVer:   m[4],
			Severity:     sev,
		})
	}
	return updates
}

// ParseDnfCheckUpdate parses `dnf check-update` / `yum check-update` output.
func ParseDnfCheckUpdate(out string) []UpdateItem {
	var updates []UpdateItem
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(strings.ReplaceAll(line, "\r", ""))
		if line == "" || strings.HasPrefix(line, "Last metadata") || strings.HasPrefix(line, "Security:") {
			continue
		}
		m := dnfLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		pkg := m[1]
		if i := strings.LastIndex(pkg, "."); i > 0 {
			pkg = pkg[:i]
		}
		sev := "regular"
		if strings.Contains(strings.ToLower(m[3]), "security") {
			sev = "security"
		}
		updates = append(updates, UpdateItem{
			Package:      pkg,
			AvailableVer: m[2],
			CurrentVer:   "",
			Severity:     sev,
		})
	}
	return updates
}

// MarkDnfSecurityAdvisories marks security updates using `dnf/yum updateinfo list security`.
func MarkDnfSecurityAdvisories(updates []UpdateItem, advisoryOut string) []UpdateItem {
	if strings.TrimSpace(advisoryOut) == "" || len(updates) == 0 {
		return updates
	}
	lines := strings.Split(strings.ReplaceAll(advisoryOut, "\r", ""), "\n")
	for i := range updates {
		prefix := updates[i].Package + "-"
		for _, line := range lines {
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			nevra := fields[len(fields)-1]
			if strings.HasPrefix(nevra, prefix) {
				updates[i].Severity = "security"
				break
			}
		}
	}
	return updates
}

// ParseApkVersion parses `apk version -l '<'` output.
func ParseApkVersion(out string) []UpdateItem {
	var updates []UpdateItem
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(strings.ReplaceAll(line, "\r", ""))
		if line == "" || !strings.Contains(line, "<") {
			continue
		}
		parts := strings.SplitN(line, "<", 2)
		if len(parts) != 2 {
			continue
		}
		left := strings.TrimSpace(parts[0])
		right := strings.TrimSpace(parts[1])
		if left == "" || right == "" {
			continue
		}
		name := left
		if m := apkVerRe.FindStringSubmatch(left); m != nil {
			name = m[1]
		}
		updates = append(updates, UpdateItem{
			Package:      name,
			CurrentVer:   strings.TrimPrefix(left, name+"-"),
			AvailableVer: strings.TrimPrefix(right, name+"-"),
			Severity:     "regular",
		})
	}
	return updates
}

// ParseManifestTechs parses a manifest file content based on its path and returns detected technologies.
func ParseManifestTechs(path, content string) []TechItem {
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(path, "package.json"):
		return parsePackageJSON(content, path)
	case strings.HasSuffix(path, "requirements.txt"):
		return parseRequirements(content, path)
	case strings.HasSuffix(path, "pyproject.toml"):
		return parsePyProject(content, path)
	case strings.HasSuffix(path, "composer.json"):
		return parseComposerJSON(content, path)
	case strings.HasSuffix(path, "go.mod"):
		return parseGoMod(content, path)
	case strings.HasSuffix(lower, ".csproj"), strings.HasSuffix(lower, ".fsproj"):
		return parseDotNetProject(content, path)
	case strings.HasSuffix(path, "blazor.webassembly.js"):
		return []TechItem{{Name: "Blazor", Version: "WebAssembly", Source: "deployed", Path: path}}
	case strings.HasSuffix(path, "blazor.server.js"):
		return []TechItem{{Name: "Blazor", Version: "Server", Source: "deployed", Path: path}}
	case strings.HasSuffix(lower, "docker-compose.yml"),
		strings.HasSuffix(lower, "docker-compose.yaml"),
		strings.HasSuffix(lower, "/compose.yml"),
		strings.HasSuffix(lower, "/compose.yaml"):
		return []TechItem{{Name: "Docker Compose", Version: "stack", Source: "compose", Path: path}}
	case strings.HasSuffix(path, ".deps.json"):
		return parseDepsJSON(content, path)
	default:
		return nil
	}
}

func parsePackageJSON(content, filePath string) []TechItem {
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal([]byte(content), &pkg); err != nil {
		return nil
	}
	var techs []TechItem
	lookup := func(name, dep string) {
		if v, ok := pkg.Dependencies[dep]; ok {
			techs = append(techs, TechItem{Name: name, Version: cleanSemver(v), Source: "package.json", Path: filePath})
			return
		}
		if v, ok := pkg.DevDependencies[dep]; ok {
			techs = append(techs, TechItem{Name: name, Version: cleanSemver(v), Source: "package.json", Path: filePath})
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

func parseRequirements(content, filePath string) []TechItem {
	var techs []TechItem
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := reqLineRe.FindStringSubmatch(line); m != nil {
			techs = append(techs, TechItem{
				Name:    normalizePyName(m[1]),
				Version: cleanSemver(m[3]),
				Source:  "requirements.txt",
				Path:    filePath,
			})
			continue
		}
		lower := strings.ToLower(line)
		for _, pair := range []struct{ prefix, label string }{
			{"flask", "Flask"},
			{"django", "Django"},
			{"fastapi", "FastAPI"},
		} {
			if strings.HasPrefix(lower, pair.prefix) && !hasTechItem(techs, pair.label) {
				ver := "present"
				if m := bareVerRe.FindStringSubmatch(line); m != nil {
					ver = cleanSemver(m[1])
				}
				techs = append(techs, TechItem{Name: pair.label, Version: ver, Source: "requirements.txt", Path: filePath})
			}
		}
	}
	return techs
}

func parsePyProject(content, filePath string) []TechItem {
	var techs []TechItem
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
			if ver != "" && !hasTechItem(techs, p.name) {
				techs = append(techs, TechItem{Name: p.name, Version: cleanSemver(ver), Source: "pyproject.toml", Path: filePath})
			}
		}
	}
	return techs
}

func parseComposerJSON(content, filePath string) []TechItem {
	var comp struct {
		Require    map[string]string `json:"require"`
		RequireDev map[string]string `json:"require-dev"`
	}
	if err := json.Unmarshal([]byte(content), &comp); err != nil {
		return nil
	}
	var techs []TechItem
	lookup := func(name, dep string) {
		if v, ok := comp.Require[dep]; ok && !hasTechItem(techs, name) {
			techs = append(techs, TechItem{Name: name, Version: cleanSemver(v), Source: "composer.json", Path: filePath})
			return
		}
		if v, ok := comp.RequireDev[dep]; ok && !hasTechItem(techs, name) {
			techs = append(techs, TechItem{Name: name, Version: cleanSemver(v), Source: "composer.json", Path: filePath})
		}
	}
	lookup("Laravel", "laravel/framework")
	lookup("Symfony", "symfony/framework-bundle")
	lookup("Symfony", "symfony/http-kernel")
	return techs
}

func parseGoMod(content, filePath string) []TechItem {
	ver := matchFirstGroup(content, `(?m)^go\s+([0-9][^\s]*)`)
	if ver == "" {
		return nil
	}
	return []TechItem{{Name: "Go", Version: cleanSemver(ver), Source: "go.mod", Path: filePath}}
}

func parseDotNetProject(content, filePath string) []TechItem {
	content = strings.ReplaceAll(content, "\r", "")
	var techs []TechItem
	tfm := matchFirstGroup(content, `(?i)<TargetFramework>\s*([^<]+)\s*</TargetFramework>`)
	if tfm == "" {
		tfm = matchFirstGroup(content, `(?i)<TargetFrameworks>\s*([^<]+)\s*</TargetFrameworks>`)
		if tfm != "" {
			tfm = strings.Split(tfm, ";")[0]
		}
	}
	tfm = strings.TrimSpace(tfm)

	isBlazor := strings.Contains(content, "Microsoft.NET.Sdk.BlazorWebAssembly") ||
		regexp.MustCompile(`(?i)Microsoft\.AspNetCore\.Components(\.Web(Assembly)?)?`).MatchString(content)
	isAspNet := isBlazor ||
		strings.Contains(content, "Microsoft.NET.Sdk.Web") ||
		regexp.MustCompile(`(?i)Microsoft\.AspNetCore\.`).MatchString(content)

	if isBlazor {
		ver := tfm
		if ver == "" {
			ver = "present"
		}
		techs = append(techs, TechItem{Name: "Blazor", Version: cleanSemver(ver), Source: "csproj", Path: filePath})
	} else if isAspNet {
		ver := tfm
		if ver == "" {
			ver = "present"
		}
		techs = append(techs, TechItem{Name: "ASP.NET Core", Version: cleanSemver(ver), Source: "csproj", Path: filePath})
	}
	if tfm != "" && (isBlazor || isAspNet) {
		techs = append(techs, TechItem{Name: ".NET", Version: cleanSemver(tfm), Source: "csproj", Path: filePath})
	}
	return techs
}

func parseDepsJSON(content, filePath string) []TechItem {
	if !strings.Contains(strings.ToLower(content), "microsoft.aspnetcore.components") {
		return nil
	}
	ver := matchFirstGroup(content, `(?i)"Microsoft\.AspNetCore\.Components\.Web(?:Assembly)?/([0-9][^"]*)"`)
	if ver == "" {
		ver = matchFirstGroup(content, `(?i)"Microsoft\.AspNetCore\.App/([0-9][^"]*)"`)
	}
	if ver == "" {
		ver = "present"
	}
	return []TechItem{{Name: "Blazor", Version: cleanSemver(ver), Source: "deps.json", Path: filePath}}
}

func normalizePyName(raw string) string {
	switch strings.ToLower(raw) {
	case "django":
		return "Django"
	case "fastapi":
		return "FastAPI"
	default:
		return "Flask"
	}
}

func cleanSemver(v string) string {
	v = strings.TrimSpace(v)
	for _, p := range []string{"^", "~", ">=", "<=", "==", "~=", ">", "<"} {
		v = strings.TrimPrefix(v, p)
	}
	return strings.TrimSpace(v)
}

func matchFirstGroup(s, pattern string) string {
	re := regexp.MustCompile(pattern)
	if m := re.FindStringSubmatch(s); len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func hasTechItem(list []TechItem, name string) bool {
	for _, t := range list {
		if t.Name == name {
			return true
		}
	}
	return false
}

// DedupeTechItems removes duplicate (Name, Path, Source) tuples.
func DedupeTechItems(in []TechItem) []TechItem {
	type key struct{ name, path, source string }
	seen := map[key]struct{}{}
	out := make([]TechItem, 0, len(in))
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
