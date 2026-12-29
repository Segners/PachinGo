package inventory_test

import (
	"strings"
	"testing"

	"github.com/Segners/PachinGo/internal/inventory"
)

func TestParsePackageJSON(t *testing.T) {
	content := `{
  "dependencies": {
    "@angular/core": "^17.3.0",
    "react": "~18.2.0"
  }
}`
	techs := inventory.ParsePackageJSON(content, "/opt/app/package.json")
	if len(techs) != 2 {
		t.Fatalf("len=%d %+v", len(techs), techs)
	}
	byName := map[string]string{}
	for _, tech := range techs {
		byName[tech.Name] = tech.Version
	}
	if byName["Angular"] != "17.3.0" || byName["React"] != "18.2.0" {
		t.Fatalf("%v", byName)
	}
}

func TestParseRequirements(t *testing.T) {
	content := `# deps
Flask==3.0.2
Django>=4.2.0
requests==2.31.0
`
	techs := inventory.ParseRequirements(content, "/opt/api/requirements.txt")
	if len(techs) != 2 {
		t.Fatalf("len=%d %+v", len(techs), techs)
	}
}

func TestParsePyProject(t *testing.T) {
	content := `
[project]
dependencies = [
  "flask>=3.0.0",
  "django==4.2.11",
]
`
	techs := inventory.ParsePyProject(content, "/opt/api/pyproject.toml")
	if len(techs) < 1 {
		t.Fatalf("expected techs, got %+v", techs)
	}
}

func TestParseDotNetProjectBlazor(t *testing.T) {
	content := `
<Project Sdk="Microsoft.NET.Sdk.BlazorWebAssembly">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.AspNetCore.Components.Web" Version="8.0.4" />
  </ItemGroup>
</Project>
`
	techs := inventory.ParseDotNetProject(content, "/opt/blazor/App.csproj")
	byName := map[string]string{}
	for _, tech := range techs {
		byName[tech.Name] = tech.Version
	}
	if byName["Blazor"] != "8.0.4" {
		t.Fatalf("Blazor=%q techs=%+v", byName["Blazor"], techs)
	}
	if byName[".NET"] != "net8.0" {
		t.Fatalf(".NET=%q", byName[".NET"])
	}
}

func TestParseDepsJSON(t *testing.T) {
	content := `{
  "libraries": {
    "Microsoft.AspNetCore.Components.Web/8.0.2": { "type": "package" }
  }
}`
	techs := inventory.ParseDepsJSON(content, "/var/www/site/App.deps.json")
	if len(techs) != 1 || techs[0].Name != "Blazor" || techs[0].Version != "8.0.2" {
		t.Fatalf("%+v", techs)
	}
}

func TestBuildProjectFindScriptNoEval(t *testing.T) {
	script := inventory.BuildProjectFindScript([]string{"/var/www", "$HOME/apps", "~/srv"})
	if strings.Contains(script, "eval ") {
		t.Fatalf("find script must never use eval:\n%s", script)
	}
	if !strings.Contains(script, "-name node_modules") || !strings.Contains(script, "-type f") {
		t.Fatalf("expected pruning and -type f in find script:\n%s", script)
	}
}

func TestExtendedFrameworkParsers(t *testing.T) {
	pkg := `{"dependencies":{"vue":"^3.4.21","next":"14.2.3","@nestjs/core":"^10.3.0"}}`
	jsTechs := inventory.ParsePackageJSON(pkg, "/srv/web/package.json")
	if len(jsTechs) != 3 {
		t.Fatalf("expected 3 JS techs, got %+v", jsTechs)
	}

	req := "fastapi[standard]>=0.111.0\n"
	pyTechs := inventory.ParseRequirements(req, "/srv/api/requirements.txt")
	if len(pyTechs) != 1 || pyTechs[0].Name != "FastAPI" || pyTechs[0].Version != "0.111.0" {
		t.Fatalf("unexpected fastapi parse: %+v", pyTechs)
	}

	comp := `{"require":{"php":"^8.2","laravel/framework":"^11.0"}}`
	phpTechs := inventory.ParseComposerJSON(comp, "/var/www/app/composer.json")
	if len(phpTechs) != 1 || phpTechs[0].Name != "Laravel" || phpTechs[0].Version != "11.0" {
		t.Fatalf("unexpected composer parse: %+v", phpTechs)
	}

	gomod := "module example.com/api\n\ngo 1.26.2\n"
	goTechs := inventory.ParseGoMod(gomod, "/opt/svc/go.mod")
	if len(goTechs) != 1 || goTechs[0].Name != "Go" || goTechs[0].Version != "1.26.2" {
		t.Fatalf("unexpected go.mod parse: %+v", goTechs)
	}

	symComp := `{"require":{"symfony/framework-bundle":"^7.1"}}`
	symTechs := inventory.ParseComposerJSON(symComp, "/var/www/sym/composer.json")
	if len(symTechs) != 1 || symTechs[0].Name != "Symfony" || symTechs[0].Version != "7.1" {
		t.Fatalf("unexpected symfony parse: %+v", symTechs)
	}

	poetry := "[tool.poetry.dependencies]\nfastapi = \"^0.115.0\"\n"
	poetryTechs := inventory.ParsePyProject(poetry, "/srv/api/pyproject.toml")
	if len(poetryTechs) != 1 || poetryTechs[0].Name != "FastAPI" || poetryTechs[0].Version != "0.115.0" {
		t.Fatalf("unexpected poetry fastapi parse: %+v", poetryTechs)
	}

	aspnetProj := `<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup></Project>`
	netTechs := inventory.ParseDotNetProject(aspnetProj, "/opt/api/Api.csproj")
	if len(netTechs) != 2 || netTechs[0].Name != "ASP.NET Core" || netTechs[1].Name != ".NET" {
		t.Fatalf("unexpected aspnet parse: %+v", netTechs)
	}
}
