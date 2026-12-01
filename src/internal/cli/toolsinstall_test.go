package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sangehq/imprimatur/src/internal/execx"
)

// pkgRunner is a host with some tools on PATH. It records what it ran, and
// refuses what execx.Check refuses, as the real runner does.
type pkgRunner struct {
	have map[string]bool
	ran  [][]string
	exit int
}

func (r *pkgRunner) LookPath(tool string) (string, error) {
	if r.have[tool] {
		return "/fake/bin/" + tool, nil
	}
	return "", execx.ErrNotFound
}

func (r *pkgRunner) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	if err := execx.Check(c); err != nil {
		return execx.Result{}, err
	}
	r.ran = append(r.ran, append([]string{c.Tool}, c.Args...))
	if r.exit == 0 && len(c.Args) > 0 && c.Args[0] == "install" {
		r.have[installedTool(c)] = true
	}
	return execx.Result{ExitCode: r.exit}, nil
}

// installedTool is the tool a catalogued install brings (the test hosts only
// install one package per run).
func installedTool(c execx.Cmd) string {
	id := c.Args[len(c.Args)-1]
	if c.Tool == execx.Winget {
		id = c.Args[3]
	}
	for _, tool := range execx.CatalogTools() {
		for _, src := range execx.Catalog[tool] {
			for _, p := range src.Packages {
				if p.Manager == c.Tool && p.ID == id {
					return tool
				}
			}
		}
	}
	return ""
}

func toolsHarness(t *testing.T, goos string, have ...string) (*harness, *pkgRunner) {
	t.Helper()
	h := newHarness(t)
	h.os = goos
	r := &pkgRunner{have: map[string]bool{}}
	for _, x := range have {
		r.have[x] = true
	}
	h.run = r
	return h, r
}

func installed(t *testing.T, h *harness) map[string]execx.Package {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(h.env["IMPR_STATE_DIR"], installedFile))
	if os.IsNotExist(err) {
		return map[string]execx.Package{}
	}
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]execx.Package{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// install runs the one catalogued command, records it, and uninstall removes
// exactly that and forgets it.
func TestToolsInstallAndUninstallRoundTrip(t *testing.T) {
	h, r := toolsHarness(t, "darwin", "brew")
	h.ok("tools", "install", "osslsigncode", "--yes")
	if len(r.ran) != 1 || strings.Join(r.ran[0], " ") != "brew install osslsigncode" {
		t.Fatalf("ran %v, want brew install osslsigncode", r.ran)
	}
	if got := installed(t, h)["osslsigncode"]; got.Manager != execx.Brew || got.ID != "osslsigncode" {
		t.Fatalf("recorded %+v", got)
	}
	_, _, errOut := h.impr("tools", "install", "osslsigncode", "--yes")
	if len(r.ran) != 1 || !strings.Contains(errOut, "present") {
		t.Fatalf("a present tool was installed again: ran %v, said %q", r.ran, errOut)
	}
	h.ok("tools", "uninstall", "--yes")
	if len(r.ran) != 2 || strings.Join(r.ran[1], " ") != "brew uninstall osslsigncode" {
		t.Fatalf("ran %v, want brew uninstall osslsigncode second", r.ran)
	}
	if len(installed(t, h)) != 0 {
		t.Fatalf("still recorded: %v", installed(t, h))
	}
}

func TestToolsInstallOnWindowsUsesWinget(t *testing.T) {
	h, r := toolsHarness(t, "windows", "winget")
	h.ok("tools", "install", "signtool", "--yes")
	want := "winget install --exact --id Microsoft.WindowsSDK.10.0.26100 --source winget"
	if len(r.ran) != 1 || strings.Join(r.ran[0], " ") != want {
		t.Fatalf("ran %v, want %s", r.ran, want)
	}
}

func TestToolsInstallDryRunRunsNothing(t *testing.T) {
	h, r := toolsHarness(t, "darwin", "brew")
	code, out, errOut := h.impr("tools", "install", "gpg", "minisign", "--dry-run", "--json")
	if code != 0 || len(r.ran) != 0 {
		t.Fatalf("code %d ran %v: %s", code, r.ran, errOut)
	}
	var doc struct {
		Tools []InstallRow `json:"tools"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Tools) != 2 || doc.Tools[0].State != "would-install" || strings.Join(doc.Tools[0].Command, " ") != "brew install gnupg" {
		t.Fatalf("rows %+v", doc.Tools)
	}
}

// With no one at a terminal and no --yes, nothing is installed.
func TestToolsInstallNeedsAGoAhead(t *testing.T) {
	h, r := toolsHarness(t, "darwin", "brew")
	code, _, errOut := h.impr("tools", "install", "osslsigncode")
	if code != 1 || len(r.ran) != 0 || !strings.Contains(errOut, "--yes") {
		t.Fatalf("code %d ran %v: %s", code, r.ran, errOut)
	}
}

// apt-get and dnf need root, and impr never starts sudo: it says the command.
func TestToolsInstallRootManagerAsUserPrintsSudo(t *testing.T) {
	h, r := toolsHarness(t, "linux", "apt-get")
	code, _, errOut := h.impr("tools", "install", "osslsigncode", "--yes")
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	if code != 5 || len(r.ran) != 0 || !strings.Contains(errOut, "sudo apt-get install --yes osslsigncode") {
		t.Fatalf("code %d ran %v: %s", code, r.ran, errOut)
	}
}

// A tool that does not exist on the OS, or one impr did not install, is
// skipped, never acted on.
func TestToolsInstallSkipsWhatItCannotOrShouldNotTouch(t *testing.T) {
	h, r := toolsHarness(t, "darwin", "brew", "gpg")
	_, _, out := h.impr("tools", "install", "signtool", "--yes")
	if len(r.ran) != 0 || !strings.Contains(out, "osslsigncode") {
		t.Fatalf("signtool on macOS: ran %v, said %q", r.ran, out)
	}
	if code, _, _ := h.impr("tools", "install", "signtool", "--strict"); code != 2 {
		t.Fatalf("--strict skip exit %d, want 2", code)
	}
	_, _, out = h.impr("tools", "uninstall", "gpg", "--yes")
	if len(r.ran) != 0 || !strings.Contains(out, "did not install") {
		t.Fatalf("uninstalled a tool impr did not install: ran %v, said %q", r.ran, out)
	}
	if code, _, _ := h.impr("tools", "install", "not-a-tool"); code != 1 {
		t.Fatalf("unknown tool exit %d, want 1", code)
	}
}

// A failed install is reported and not recorded.
func TestToolsInstallFailureIsNotRecorded(t *testing.T) {
	h, r := toolsHarness(t, "darwin", "brew")
	r.exit = 1
	if code, _, _ := h.impr("tools", "install", "minisign", "--yes"); code != 5 {
		t.Fatalf("exit %d, want 5", code)
	}
	if len(installed(t, h)) != 0 {
		t.Fatal("a failed install was recorded")
	}
}

// The null device is a character device too, so a script's </dev/null must
// not read as a person at a terminal who could answer a question.
func TestNullDeviceIsNotATerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if isTerminal(f) {
		t.Fatalf("%s was taken for a terminal", os.DevNull)
	}
	reg, err := os.CreateTemp(t.TempDir(), "f")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Close() }()
	if isTerminal(reg) {
		t.Fatal("a regular file was taken for a terminal")
	}
}
