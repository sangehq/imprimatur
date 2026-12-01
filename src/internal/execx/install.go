package execx

import (
	"slices"
	"sort"
	"strings"
)

// Package managers impr may run, for `impr tools install` and `impr tools
// uninstall` only, and only in the exact forms InstallForms and
// UninstallForms build from Catalog. An install never passes a flag that
// accepts a licence or agreement on the person's behalf: winget and the
// macOS installer ask them.
const (
	Winget      = "winget"       // Windows
	Brew        = "brew"         // macOS (Homebrew)
	AptGet      = "apt-get"      // Debian, Ubuntu
	Dnf         = "dnf"          // Fedora, RHEL
	XcodeSelect = "xcode-select" // macOS command line tools (xcrun, lipo)
)

// Package is one way to install a tool: a package manager and the package's
// id in it. Cask is a Homebrew cask rather than a formula.
type Package struct {
	Manager string `json:"manager"`
	ID      string `json:"id"`
	Cask    bool   `json:"cask,omitempty"`
}

// Source is how a tool gets onto one OS: the packages to try, in order (the
// first whose manager is installed wins), or a note when there is nothing to
// install (part of the OS) or the tool does not exist there (Instead).
type Source struct {
	Packages []Package `json:"packages,omitempty"`
	Note     string    `json:"note,omitempty"`
	Instead  string    `json:"instead,omitempty"`
}

// Catalog is how each allowed tool is installed, per GOOS. Every id was looked
// up on 2026-12-01 in its own index: winget-pkgs manifests, formulae.brew.sh,
// packages.debian.org (trixie) and packages.fedoraproject.org. A tool missing
// for an OS has no install there.
var Catalog = map[string]map[string]Source{
	"signtool": {
		"windows": {Packages: []Package{{Manager: Winget, ID: "Microsoft.WindowsSDK.10.0.26100"}},
			Note: "the Windows SDK 10.0.26100 from Microsoft; signtool.exe lands under Windows Kits\\10\\bin"},
		"darwin": {Instead: "osslsigncode signs Authenticode on this OS (impr tools install osslsigncode)"},
		"linux":  {Instead: "osslsigncode signs Authenticode on this OS (impr tools install osslsigncode)"},
	},
	"osslsigncode": {
		"darwin":  {Packages: []Package{{Manager: Brew, ID: "osslsigncode"}}},
		"linux":   {Packages: []Package{{Manager: AptGet, ID: "osslsigncode"}, {Manager: Dnf, ID: "osslsigncode"}}},
		"windows": {Instead: "signtool signs Authenticode on Windows (impr tools install signtool)"},
	},
	"certutil":   {"windows": {Note: "part of Windows"}},
	"powershell": {"windows": {Note: "part of Windows"}},
	"codesign":   {"darwin": {Note: "part of macOS"}},
	"ditto":      {"darwin": {Note: "part of macOS"}},
	"spctl":      {"darwin": {Note: "part of macOS"}},
	"security":   {"darwin": {Note: "part of macOS"}},
	"xcrun": {"darwin": {Packages: []Package{{Manager: XcodeSelect, ID: "command-line-tools"}},
		Note: "the Xcode command line tools, which bring notarytool and stapler"}},
	"lipo": {"darwin": {Packages: []Package{{Manager: XcodeSelect, ID: "command-line-tools"}},
		Note: "the Xcode command line tools"}},
	"secret-tool": {"linux": {Packages: []Package{{Manager: AptGet, ID: "libsecret-tools"}, {Manager: Dnf, ID: "libsecret"}}}},
	"gpg": {
		"darwin":  {Packages: []Package{{Manager: Brew, ID: "gnupg"}}},
		"linux":   {Packages: []Package{{Manager: AptGet, ID: "gnupg"}, {Manager: Dnf, ID: "gnupg2"}}},
		"windows": {Packages: []Package{{Manager: Winget, ID: "GnuPG.GnuPG"}}},
	},
	"minisign": {
		"darwin":  {Packages: []Package{{Manager: Brew, ID: "minisign"}}},
		"linux":   {Packages: []Package{{Manager: AptGet, ID: "minisign"}, {Manager: Dnf, ID: "minisign"}}},
		"windows": {Packages: []Package{{Manager: Winget, ID: "jedisct1.minisign"}}},
	},
	"ssh-keygen": {
		"darwin":  {Note: "part of macOS"},
		"linux":   {Packages: []Package{{Manager: AptGet, ID: "openssh-client"}, {Manager: Dnf, ID: "openssh-clients"}}},
		"windows": {Note: "the OpenSSH Client optional feature (Settings, System, Optional features)"},
	},
	"cosign": {
		"darwin":  {Packages: []Package{{Manager: Brew, ID: "cosign"}}},
		"linux":   {Packages: []Package{{Manager: AptGet, ID: "cosign"}}},
		"windows": {Packages: []Package{{Manager: Winget, ID: "Sigstore.Cosign"}}},
	},
	"go": {
		"darwin":  {Packages: []Package{{Manager: Brew, ID: "go"}}},
		"windows": {Packages: []Package{{Manager: Winget, ID: "GoLang.Go"}}},
		"linux":   {Note: "install Go from https://go.dev/dl (distribution packages are often older than go.mod needs)"},
	},
	"git": {
		"darwin":  {Packages: []Package{{Manager: Brew, ID: "git"}}},
		"linux":   {Packages: []Package{{Manager: AptGet, ID: "git"}, {Manager: Dnf, ID: "git"}}},
		"windows": {Packages: []Package{{Manager: Winget, ID: "Git.Git"}}},
	},
	"az": {
		"windows": {Packages: []Package{{Manager: Winget, ID: "Microsoft.AzureCLI"}}},
		"darwin":  {Note: "install the Azure CLI from https://learn.microsoft.com/cli/azure/install-azure-cli"},
		"linux":   {Note: "install the Azure CLI from https://learn.microsoft.com/cli/azure/install-azure-cli"},
	},
	"openssl": {
		"darwin":  {Packages: []Package{{Manager: Brew, ID: "openssl@3"}}},
		"linux":   {Packages: []Package{{Manager: AptGet, ID: "openssl"}, {Manager: Dnf, ID: "openssl"}}},
		"windows": {Packages: []Package{{Manager: Winget, ID: "ShiningLight.OpenSSL.Light"}}},
	},
}

// NeedsRoot is whether the manager writes system folders, so it runs as root
// (impr never starts sudo itself).
func NeedsRoot(manager string) bool { return manager == AptGet || manager == Dnf }

// InstallCmd is the one command that installs pkg.
func InstallCmd(pkg Package) Cmd {
	switch pkg.Manager {
	case Winget:
		return Cmd{Tool: Winget, Args: []string{"install", "--exact", "--id", pkg.ID, "--source", "winget"}}
	case Brew:
		if pkg.Cask {
			return Cmd{Tool: Brew, Args: []string{"install", "--cask", pkg.ID}}
		}
		return Cmd{Tool: Brew, Args: []string{"install", pkg.ID}}
	case AptGet:
		return Cmd{Tool: AptGet, Args: []string{"install", "--yes", pkg.ID}}
	case Dnf:
		return Cmd{Tool: Dnf, Args: []string{"install", "--assumeyes", pkg.ID}}
	case XcodeSelect:
		return Cmd{Tool: XcodeSelect, Args: []string{"--install"}}
	}
	return Cmd{}
}

// UninstallCmd is the one command that removes pkg, and false when impr
// cannot remove it (the Xcode command line tools have no uninstall command).
func UninstallCmd(pkg Package) (Cmd, bool) {
	switch pkg.Manager {
	case Winget:
		return Cmd{Tool: Winget, Args: []string{"uninstall", "--exact", "--id", pkg.ID, "--source", "winget"}}, true
	case Brew:
		if pkg.Cask {
			return Cmd{Tool: Brew, Args: []string{"uninstall", "--cask", pkg.ID}}, true
		}
		return Cmd{Tool: Brew, Args: []string{"uninstall", pkg.ID}}, true
	case AptGet:
		return Cmd{Tool: AptGet, Args: []string{"remove", "--yes", pkg.ID}}, true
	case Dnf:
		return Cmd{Tool: Dnf, Args: []string{"remove", "--assumeyes", pkg.ID}}, true
	}
	return Cmd{}, false
}

// managerForms is every command line a package manager may be run with: the
// install and uninstall of each catalogued package, and nothing else.
func managerForms(manager string) [][]string {
	var out [][]string
	for _, osSrc := range Catalog {
		for _, src := range osSrc {
			for _, p := range src.Packages {
				if p.Manager != manager {
					continue
				}
				out = append(out, InstallCmd(p).Args)
				if u, ok := UninstallCmd(p); ok {
					out = append(out, u.Args)
				}
			}
		}
	}
	return out
}

// checkManager refuses a package-manager command that is not one of its
// catalogued forms.
func checkManager(c Cmd) error {
	forms := managerForms(c.Tool)
	if slices.ContainsFunc(forms, func(f []string) bool { return slices.Equal(f, c.Args) }) {
		return nil
	}
	return &formError{tool: c.Tool, args: c.Args, n: len(forms)}
}

type formError struct {
	tool string
	args []string
	n    int
}

func (e *formError) Error() string {
	return e.tool + " " + strings.Join(e.args, " ") + ": " + ErrNotAllowed.Error() + " (only the install and uninstall of a catalogued package)"
}

func (e *formError) Unwrap() error { return ErrNotAllowed }

// CatalogTools is every tool with a catalogue entry, sorted.
func CatalogTools() []string {
	out := make([]string, 0, len(Catalog))
	for k := range Catalog {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
