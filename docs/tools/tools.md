# `impr tools`

`impr tools` has four subcommands: `list` and `pin` for the external tools impr runs, and `install` and
`uninstall` to put a missing one on the host with its package manager, on Windows, macOS and Linux.

```bash
impr tools list [--json]
impr tools pin NAME
impr tools install NAME... [--yes] [--dry-run] [--json] [--strict]
impr tools uninstall [NAME...] [--yes] [--dry-run] [--json] [--strict]
```

## `list` and `pin`

`list` shows every tool impr may run: where it is, its SHA-256, and whether it is pinned. A missing tool that
impr can install on this OS says so: `not found (impr tools install signtool)`. `pin NAME` prints the pin for the
tool `PATH` finds, to set with `impr config set tools.NAME …` ([configuration](config.md)).

## `install`

`impr tools install NAME` installs a missing tool with the host's package manager, in one fixed command per
package, after you type `yes`. `--yes` skips the question, for scripts; with no one at a terminal and no `--yes`,
nothing runs. `--dry-run` prints the command and runs nothing. A tool already on `PATH` is left as it is.

```bash
impr tools install signtool --dry-run   # what it would run, and nothing else
impr tools install signtool             # Windows: the Windows SDK, through winget
impr tools install osslsigncode         # macOS: Homebrew; Linux: apt-get or dnf, as root
```

On Windows, `impr tools install signtool` runs exactly `winget install --exact --id
Microsoft.WindowsSDK.10.0.26100 --source winget`.

| Tool | Windows | macOS | Linux |
| --- | --- | --- | --- |
| `signtool` | winget `Microsoft.WindowsSDK.10.0.26100` | use `osslsigncode` | use `osslsigncode` |
| `osslsigncode` | use `signtool` | brew `osslsigncode` | apt `osslsigncode`, dnf `osslsigncode` |
| `xcrun`, `lipo` | — | `xcode-select --install` | — |
| `codesign`, `ditto`, `spctl`, `security` | — | part of macOS | — |
| `certutil`, `powershell` | part of Windows | — | — |
| `secret-tool` | — | — | apt `libsecret-tools`, dnf `libsecret` |
| `gpg` | winget `GnuPG.GnuPG` | brew `gnupg` | apt `gnupg`, dnf `gnupg2` |
| `minisign` | winget `jedisct1.minisign` | brew `minisign` | apt `minisign`, dnf `minisign` |
| `ssh-keygen` | the OpenSSH Client optional feature | part of macOS | apt `openssh-client`, dnf `openssh-clients` |
| `cosign` | winget `Sigstore.Cosign` | brew `cosign` | apt `cosign` |
| `go` | winget `GoLang.Go` | brew `go` | from <https://go.dev/dl> |
| `git` | winget `Git.Git` | brew `git` | apt `git`, dnf `git` |
| `az` | winget `Microsoft.AzureCLI` | [Microsoft's instructions](https://learn.microsoft.com/cli/azure/install-azure-cli) | the same |
| `openssl` | winget `ShiningLight.OpenSSL.Light` | brew `openssl@3` | apt `openssl`, dnf `openssl` |

Every id was looked up on 2026-12-01 in its own index (winget-pkgs, formulae.brew.sh, packages.debian.org for
trixie, packages.fedoraproject.org). The table is `execx.Catalog` in the source, which is also the only list of
commands impr lets a package manager run.

- **What impr runs.** `winget`, `brew`, `apt-get`, `dnf` and `xcode-select` are on impr's tool allow-list for
  this command only, and only as the install or uninstall of a package in the table. Another package, another
  subcommand or an extra flag is refused before anything starts.
- **Agreements stay yours.** impr never passes a flag that accepts a licence or source agreement for you, so
  winget and the macOS installers ask you themselves.
- **Root.** `apt-get` and `dnf` write system folders, and impr never starts `sudo`. As a normal user it prints the
  command to run, such as `sudo apt-get install --yes osslsigncode`, and exits 5.
- **Several managers.** On Linux the first manager the host has is used: `apt-get`, then `dnf`.
- **The Windows SDK** is a few hundred megabytes from Microsoft. `signtool.exe` lands under
  `Windows Kits\10\bin\<version>\<arch>`, where impr finds it without a change to `PATH`.

## `uninstall`

`impr tools uninstall NAME` removes a tool, but only one that `impr tools install` installed: each install is
recorded in the state folder (`tools-installed.json`). A tool you installed yourself is skipped, never removed.
With no names, it removes everything impr installed. It asks first, as `install` does. The Xcode command line
tools have no uninstall command, so they are skipped with a note.

## Exit codes

`0` when every tool is present, installed or removed; `1` for a usage error (an unknown tool, or no go-ahead);
`2` with `--strict` when a tool was skipped (not available on this OS, nothing to install, or not installed by
impr); `5` when a package manager is missing, needs root, or fails.

---

[← Docs index](../../README.md#documentation)
