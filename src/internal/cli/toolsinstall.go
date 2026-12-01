package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sangehq/imprimatur/src/internal/artifact"
	"github.com/sangehq/imprimatur/src/internal/contract"
	"github.com/sangehq/imprimatur/src/internal/execx"
)

// installedFile records, in the state dir, the packages `impr tools install`
// added, so `impr tools uninstall` removes only those and never a tool the
// person had before.
const installedFile = "tools-installed.json"

// InstallRow is one tool in `impr tools install --json` and `uninstall --json`.
type InstallRow struct {
	Tool    string         `json:"tool"`
	State   string         `json:"state"` // present, installed, would-install, removed, would-remove, skipped
	Package *execx.Package `json:"package,omitempty"`
	Command []string       `json:"command,omitempty"`
	Note    string         `json:"note,omitempty"`
}

func (a *App) euid() int {
	if a.Geteuid != nil {
		return a.Geteuid()
	}
	return os.Geteuid()
}

func (a *App) installedPath() (string, error) {
	d, err := a.dirs()
	if err != nil {
		return "", contract.Wrap(contract.Unavailable, err, "locate the imprimatur state")
	}
	return filepath.Join(d.State, installedFile), nil
}

func (a *App) loadInstalled() (map[string]execx.Package, error) {
	path, err := a.installedPath()
	if err != nil {
		return nil, err
	}
	out := map[string]execx.Package{}
	b, err := os.ReadFile(path) //nolint:gosec // G304: impr's own state file
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, contract.Wrap(contract.Unavailable, err, "read %s", path)
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, contract.Wrap(contract.Unavailable, err, "read %s", path)
	}
	return out, nil
}

func (a *App) saveInstalled(m map[string]execx.Package) error {
	path, err := a.installedPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return contract.Wrap(contract.Unavailable, err, "create %s", filepath.Dir(path))
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return artifact.WriteFile(path, append(b, '\n'), 0o600)
}

// pickPackage is the first package whose manager this host has.
func (a *App) pickPackage(src execx.Source) (execx.Package, bool) {
	r := a.runner()
	for _, p := range src.Packages {
		if p.Manager == execx.XcodeSelect && a.GOOS == "darwin" {
			return p, true
		}
		if _, err := r.LookPath(p.Manager); err == nil {
			return p, true
		}
	}
	return execx.Package{}, false
}

// approve asks the person at the terminal before a package manager runs,
// unless --yes was given. With no person there and no --yes it refuses.
func (a *App) approve(p parsed, what string) error {
	if p.on("yes") {
		return nil
	}
	ask := a.confirm()
	if ask == nil {
		return contract.New(contract.Usage, "%s needs your go-ahead, and no one is at a terminal to give it", what).
			WithFix("run it again at a terminal, or pass --yes")
	}
	if !ask(what+"? type yes to go ahead", "yes") {
		return contract.New(contract.Skipped, "%s: not confirmed, nothing was run", what)
	}
	return nil
}

func showCmd(c execx.Cmd) string { return strings.Join(append([]string{c.Tool}, c.Args...), " ") }

// toolsInstall installs each named tool with the host's package manager, in
// the catalogued form only, after asking (impr tools install NAME...).
func (a *App) toolsInstall(ctx context.Context, p parsed, names []string) (int, error) {
	if len(names) == 0 {
		return 0, contract.New(contract.Usage, "impr tools install needs the tools to install").
			WithFix("impr tools install signtool", "impr tools list (what is missing)")
	}
	installed, err := a.loadInstalled()
	if err != nil {
		return 0, err
	}
	rows := []InstallRow{}
	skipped := false
	r := a.runner()
	for _, name := range names {
		src, ok := execx.Catalog[name][a.GOOS]
		if _, known := execx.Catalog[name]; !known {
			return 0, contract.New(contract.Usage, "%s is not a tool impr installs", name).WithFix("impr tools list")
		}
		row := InstallRow{Tool: name, Note: src.Note}
		switch {
		case !ok:
			row.State, row.Note, skipped = "skipped", "not available on "+a.GOOS, true
		case src.Instead != "":
			row.State, row.Note, skipped = "skipped", src.Instead, true
		}
		if row.State == "" {
			if path, err := r.LookPath(name); err == nil {
				row.State, row.Note = "present", path
			}
		}
		if row.State == "" {
			pkg, found := a.pickPackage(src)
			if !found {
				row.State, skipped = "skipped", true
				if row.Note == "" {
					row.Note = "no package manager for it on this host"
				}
			} else {
				cmd := execx.InstallCmd(pkg)
				row.Package, row.Command = &pkg, append([]string{cmd.Tool}, cmd.Args...)
				switch {
				case execx.NeedsRoot(pkg.Manager) && a.euid() != 0:
					return 0, contract.New(contract.Unavailable, "%s installs %s as root, and impr never starts sudo itself", pkg.Manager, name).
						WithFix("sudo " + showCmd(cmd))
				case p.on("dry-run"):
					row.State = "would-install"
				default:
					a.say("install   %s: %s", name, showCmd(cmd))
					if row.Note != "" {
						a.say("          %s", row.Note)
					}
					if err := a.approve(p, "install "+name+" with "+pkg.Manager); err != nil {
						return 0, err
					}
					res, err := r.Run(ctx, cmd)
					if err != nil {
						return 0, contract.Wrap(contract.Unavailable, err, "run %s", pkg.Manager)
					}
					if res.ExitCode != 0 {
						return 0, contract.New(contract.Unavailable, "%s exited %d installing %s", pkg.Manager, res.ExitCode, name).
							WithDetails(res.Output())
					}
					row.State = "installed"
					installed[name] = pkg
					if err := a.saveInstalled(installed); err != nil {
						return 0, err
					}
				}
			}
		}
		rows = append(rows, row)
	}
	return a.reportInstall(p, rows, skipped)
}

// toolsUninstall removes what toolsInstall added, and nothing else.
func (a *App) toolsUninstall(ctx context.Context, p parsed, names []string) (int, error) {
	installed, err := a.loadInstalled()
	if err != nil {
		return 0, err
	}
	if len(names) == 0 {
		for n := range installed {
			names = append(names, n)
		}
		slices.Sort(names)
	}
	rows := []InstallRow{}
	skipped := false
	for _, name := range names {
		pkg, ok := installed[name]
		if !ok {
			rows, skipped = append(rows, InstallRow{Tool: name, State: "skipped", Note: "impr did not install it, so impr leaves it"}), true
			continue
		}
		cmd, can := execx.UninstallCmd(pkg)
		if !can {
			rows, skipped = append(rows, InstallRow{Tool: name, State: "skipped", Package: &pkg, Note: pkg.Manager + " has no uninstall command; remove it by hand"}), true
			continue
		}
		row := InstallRow{Tool: name, Package: &pkg, Command: append([]string{cmd.Tool}, cmd.Args...)}
		switch {
		case execx.NeedsRoot(pkg.Manager) && a.euid() != 0:
			return 0, contract.New(contract.Unavailable, "%s removes %s as root, and impr never starts sudo itself", pkg.Manager, name).
				WithFix("sudo " + showCmd(cmd))
		case p.on("dry-run"):
			row.State = "would-remove"
		default:
			a.say("uninstall %s: %s", name, showCmd(cmd))
			if err := a.approve(p, "uninstall "+name+" with "+pkg.Manager); err != nil {
				return 0, err
			}
			res, err := a.runner().Run(ctx, cmd)
			if err != nil {
				return 0, contract.Wrap(contract.Unavailable, err, "run %s", pkg.Manager)
			}
			if res.ExitCode != 0 {
				return 0, contract.New(contract.Unavailable, "%s exited %d removing %s", pkg.Manager, res.ExitCode, name).WithDetails(res.Output())
			}
			row.State = "removed"
			delete(installed, name)
			if err := a.saveInstalled(installed); err != nil {
				return 0, err
			}
		}
		rows = append(rows, row)
	}
	return a.reportInstall(p, rows, skipped)
}

func (a *App) reportInstall(p parsed, rows []InstallRow, skipped bool) (int, error) {
	if p.on("json") {
		a.json(map[string]any{"contract": contract.Version, "tools": rows})
	} else {
		for _, r := range rows {
			line := r.State
			if len(r.Command) > 0 && (r.State == "would-install" || r.State == "would-remove") {
				line += ": " + strings.Join(r.Command, " ")
			}
			if r.Note != "" && r.State != "installed" && r.State != "removed" {
				line += " (" + r.Note + ")"
			}
			a.say("tools     %-13s %s", r.Tool, line)
		}
	}
	if skipped && p.on("strict") {
		return int(contract.Skipped), nil
	}
	return 0, nil
}
