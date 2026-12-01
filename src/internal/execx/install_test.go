package execx

import (
	"errors"
	"regexp"
	"testing"
)

var packageID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.@+_-]*$`)

// Every catalogued tool is one impr runs, every id looks like a package id
// (never a flag), and every install and uninstall form passes Check.
func TestCatalogFormsPassCheck(t *testing.T) {
	tools, forms := 0, 0
	for _, tool := range CatalogTools() {
		tools++
		if _, ok := Allowed[tool]; !ok {
			t.Errorf("catalog tool %q is not on the allow-list", tool)
		}
		for goos, src := range Catalog[tool] {
			if goos != "windows" && goos != "darwin" && goos != "linux" {
				t.Errorf("%s: unknown GOOS %q", tool, goos)
			}
			if len(src.Packages) == 0 && src.Note == "" && src.Instead == "" {
				t.Errorf("%s on %s: no package, note or alternative", tool, goos)
			}
			for _, p := range src.Packages {
				if !packageID.MatchString(p.ID) {
					t.Errorf("%s on %s: package id %q", tool, goos, p.ID)
				}
				if err := Check(InstallCmd(p)); err != nil {
					t.Errorf("install %v: %v", p, err)
				}
				forms++
				if u, ok := UninstallCmd(p); ok {
					if err := Check(u); err != nil {
						t.Errorf("uninstall %v: %v", p, err)
					}
					forms++
				}
			}
		}
	}
	if tools < 15 || forms < 40 {
		t.Fatalf("checked %d tools and %d forms, want at least 15 and 40", tools, forms)
	}
}

// A package manager runs nothing but a catalogued install or uninstall: no
// other package, no extra flag (above all none that accepts an agreement on
// the person's behalf), no other subcommand.
func TestCheckRefusesOtherManagerForms(t *testing.T) {
	for _, c := range []Cmd{
		{Tool: Winget, Args: []string{"install", "--exact", "--id", "Some.Other.Package", "--source", "winget"}},
		{Tool: Winget, Args: []string{"install", "--exact", "--id", "Microsoft.WindowsSDK.10.0.26100", "--source", "winget", "--accept-package-agreements"}},
		{Tool: Winget, Args: []string{"upgrade", "--all"}},
		{Tool: Brew, Args: []string{"install", "wget"}},
		{Tool: Brew, Args: []string{"install", "osslsigncode", "--HEAD"}},
		{Tool: Brew, Args: []string{"update"}},
		{Tool: AptGet, Args: []string{"install", "--yes", "osslsigncode;", "rm"}},
		{Tool: AptGet, Args: []string{"upgrade"}},
		{Tool: Dnf, Args: []string{"install", "--assumeyes", "git", "--nogpgcheck"}},
		{Tool: XcodeSelect, Args: []string{"--switch", "/tmp/x"}},
	} {
		err := Check(c)
		if !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s %v: got %v, want ErrNotAllowed", c.Tool, c.Args, err)
		}
	}
}

func TestNeedsRoot(t *testing.T) {
	for m, want := range map[string]bool{AptGet: true, Dnf: true, Brew: false, Winget: false, XcodeSelect: false} {
		if NeedsRoot(m) != want {
			t.Errorf("NeedsRoot(%s) = %v", m, !want)
		}
	}
}
