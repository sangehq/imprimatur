# `impr rules`

Renders an AppLocker policy and a WDAC supplemental policy that allow exactly
the signed Windows files a request lists.

```bash
impr rules --request FILE [--json] [--strict] [--out-dir DIR]
```

The request is what sange writes from a signed manifest (SD-099); fields impr
does not know are ignored, since shapes only gain fields:

```json
{
  "contract": 1,
  "manifestDigest": "sha256:<hex>", "commit": "<sha>", "version": "v0.1.0", "fileVersion": "0.1.0.0", "scope": "version",
  "publisher": {"subject": "O=ACME LTD, L=LONDON, C=GB", "leafCn": "Acme Ltd", "issuerName": "Acme Issuing CA",
                "issuerTbs": "<hex TBS hash of the CA below the root>", "eku": "1.3.6.1.4.1.311.97.990309390.766961637.919164696.192717234", "product": "tool"},
  "files": [{"path": "build/windows/tool.exe", "sha256": "<hex>", "collection": "Exe", "binaryName": "tool.exe"}],
  "options": {"name": "tool", "enforce": false, "basePolicyId": "{GUID}", "appLocker": true, "wdac": true,
              "userOrGroupSid": "S-1-1-0", "binaryNames": {}}
}
```

`scope` is optional: `publisher`, `product`, `file` or `version`, as under [From signed files](#from-signed-files).
Without it, a request with no `product` gets publisher rules and one with a `product` gets `version` rules
(`file` when `fileVersion` is empty), which is what every request before `scope` existed meant.

## From signed files

```bash
impr rules build/windows/tool.exe build/windows/core.dll --scope version --product "Acme Tool" \
  --file-version 1.2.0.0 --base-policy {6b2a1c3d-0000-4000-8000-00000000abcd} --out-dir policies
```

- **Which files.** The files named on the command line; with none, the Windows binaries (`.exe`, `.dll`)
  of `build/build-manifest.json`, or of `--manifest FILE`. Files and `--manifest` together are refused.
- **Whose files.** From a build manifest, each path must resolve inside the build's root. When the signed
  record `impr sign` wrote (`impr-manifest.json`) sits beside it, it must belong to that build manifest,
  every Windows file must be one it signed, and each file's sha256 must be the one it recorded; its
  profile is the default `--profile` when this machine has it. With no record, rules are refused (exit 4):
  rules for an unsigned build are rules for whoever signed the files. `--without-signed-record` renders
  them anyway, with a note that nothing was checked against a signing run; `--strict` refuses even then.
- **`--profile NAME`.** Each file's signing certificate must be one the profile's Windows configuration
  pins (its thumbprint and subject, or one of its signers'). A file signed by any other certificate gets
  no rules (exit 4).
- **Names and versions from the files.** A rule names each binary by the `OriginalFilename` in its version
  information when it has one (so the amd64 and arm64 builds of one program make one rule), else by its
  file name. `--scope version` without `--file-version` takes the lowest `FileVersion` among the files.
  `--name` defaults to the product, for every scope but `publisher`.
- **AppLocker needs a trusted root.** AppLocker matches a publisher rule only when the file's signature
  chains to a root the machine trusts; a file signed by a self-signed test certificate is denied until that
  certificate is in the machine's Root and TrustedPublisher stores. WDAC pins the certificate itself and
  needs no such trust. Checked on Windows 11 ARM64 on 2026-12-01: the signed file was allowed and an
  unsigned copy denied under both, enforced.
- **What it reads.** Instead of a `--request`, impr reads each named `.exe` or `.dll`'s Authenticode
  signature. It takes the publisher name in AppLocker's form (the subject's `O`, `L`, `S` and `C`,
  upper-cased, without the `CN`: `O=ACME LTD, L=LONDON, C=GB`) and the leaf's common name. It also takes the certificate WDAC
  pins: the highest one below the root that the signature carries, as WDAC's Publisher level does (for a
  chain root → PCA → issuing CA → leaf, the PCA, which outlives the issuing CAs Artifact Signing rotates).
  It is pinned by its TBS hash, computed with the same hash as that certificate's own signature.
- **Integrity first.** Each file is checked against its own signature before any rule is made: the
  file's Authenticode hash must equal the signed one, and the leaf's key must have made the signature.
  A file changed after signing is refused with exit 4, so it is never allow-listed. This checks
  integrity, not trust: whether Windows trusts the certificate is what the rules' pins decide.
- **Timestamp.** A signature without a timestamp stops being valid when its certificate expires; impr
  warns for each such file.
- **Artifact Signing EKU.** For an Artifact Signing certificate, impr reads the certificate profile's own
  EKU (under `1.3.6.1.4.1.311.97`) from the file and pins it, so the rule matches your profile and no
  other customer of the service. `--eku` overrides it, but the generic Artifact Signing EKU
  `1.3.6.1.4.1.311.97.1.0` is refused, and so is an EKU the certificate does not carry. A `--request`
  carrying the generic EKU still renders, with a note saying how wide it is.
- **One publisher.** Every file must share one publisher subject, one certificate below the root (the
  PCA) and one certificate profile EKU, which is one set of rules. The issuing CAs between the PCA and the
  leaf may differ: builds signed on different days under Artifact Signing's rotating CAs belong together.
- **Scopes.** The same four as the PowerShell toolkit; none is a hash rule.
  - `publisher` allows anything that publisher signs.
  - `product` (the default) allows any file of the named product, any version (AppLocker
    `ProductName=PRODUCT BinaryName=*`; WDAC `ProductName`).
  - `file` allows the named product's listed binaries, any version (`BinaryName=TOOL.EXE`, low `0.0.0.0`;
    WDAC `FileName`).
  - `version` is `file` at `--file-version` or newer.

  Before 2026-11-17 `product` wrote what `file` writes now, and `file` was refused.
- **WDAC needs a base policy.** A WDAC supplemental policy is rendered only with `--base-policy`, the base
  policy's `{GUID}`. Without one, the output is AppLocker only, and impr says so.
- **A base policy, only when asked.** `--wdac-base` (or `options.basePolicy` in a request) renders the WDAC
  policy as a base policy instead, as the PowerShell line did without `--base`: its own `PolicyID` as its
  `BasePolicyID`, `Enabled:UMCI`, and `Enabled:Audit Mode` unless `--enforce`, written as `wdac-base.xml`.
  It is for merging into the machine's base policy (`Merge-CIPolicy`); deployed on its own in enforced mode
  it would allow only this program and block Windows itself, and a note says so. It cannot be combined with
  `--base-policy`.
- **Product name.** Without `--product`, impr reads the ProductName from the files' own version information
  (which `impr build` embeds), and every file must name the same product. `--product` overrides it, and a
  file with no ProductName needs it.
- **Default rules.** `--include-default-rules` (or `"includeDefaultRules": true` in a request) adds
  AppLocker's standard default rules to each collection: Program Files and the Windows folder for
  everyone, and everything for Administrators. Without them, enforcing a collection also blocks Windows
  itself, so add them unless the machine already has them. The Windows folder rule also allows the
  user-writable folders under it, such as `Windows\Temp`, a known AppLocker bypass, and the answer's notes
  say so.
- **Same output as a request.** Everything else (AuditOnly unless `--enforce`, `BUILTIN\Users` unless `--sid`) is
  exactly what a request produces.

## Test a policy on Windows

```powershell
impr rules test --policy policies\applocker.xml build\windows\tool.exe build\windows\core.dll
```

- **What it asks.** It asks Windows, through `Test-AppLockerPolicy`, whether the policy would allow each
  file for that user (default `BUILTIN\Users`, the group impr's rules name; `--user` picks another),
  without deploying anything. It exits 4 when any file would be
  denied, and 5 when Windows answers for fewer files than were named (a file never tested is never
  reported as allowed). `--json`: `{"contract":1,"ok":true,"policy":"…","user":"BUILTIN\\Users","results":[{"path":"…","decision":"Allowed","rule":"…"}]}`.
- **Windows only.** Elsewhere it exits 5.
- **How PowerShell runs.** impr passes its own fixed script inline (`-EncodedCommand`), which execution
  policy does not govern, so there is no `-ExecutionPolicy Bypass` and no script file that could be
  swapped between impr checking it and PowerShell running it. The tool allow-list runs PowerShell only
  with that exact command line. The policy path, the user and the files reach the script as environment
  variables (the files one per line), so no value is ever parsed as PowerShell.

## The answer

```json
{"contract":1,"renderer":"imprimatur v0.1.0","manifestDigest":"sha256:<hex>","files":[...],
 "appLocker":"<?xml ...><AppLockerPolicy ...>","wdac":"<?xml ...><SiPolicy ...>","notes":["..."]}
```

`files` are the request's, sorted by path, and `manifestDigest` is the
request's: sange accepts the answer only when both match. Without `--json` the
XML is printed on stdout; `--out-dir` also writes `applocker.xml` and
`wdac-supplemental.xml` (or `wdac-base.xml`). On Windows, the WDAC policy written there is compiled into a
`.cip` beside it with `ConvertFrom-CIPolicy`, through impr's own embedded script, which proves Windows
accepts it; a policy that does not compile fails the run and is kept to look at, and a Windows without the
ConfigCI module (Home editions) skips it with a note.

## What the policies allow

- With `publisher.product`: one AppLocker rule per collection (`Exe`, `Msi`,
  `Script`, `Dll`) and binary name, for that publisher and product, at
  `fileVersion` or newer; WDAC file attributes with the same names and minimum
  version. Without it: anything the publisher signs.
- Allow rules apply to `options.userOrGroupSid`, by default `BUILTIN\Users` (S-1-5-32-545): signed-in users,
  not the anonymous and service identities `Everyone` also covers. A note names the user. AppLocker's
  standard default rules (`--include-default-rules`) keep their usual Everyone and Administrators.
- AppLocker collections are `AuditOnly` unless `options.enforce`. A WDAC supplemental policy takes its
  mode from its base policy, so `enforce` does not change it; a note says so.
- The WDAC `PolicyID` is derived from the base policy, publisher, leaf, product and name (or taken from
  `policyId`), so each build of one product replaces the same supplemental policy.
- WDAC is a supplemental policy of `basePolicyId` unless `basePolicy` asks for a base policy, its signer pinned by
  the TBS hash of the certificate below the root (`issuerTbs`), the leaf's common name and, when given,
  the EKU.
- No file-hash rules, no base policy unless asked, and no randomness: rule and policy ids
  are derived from the inputs, so the same request renders the same bytes.

A request with no files, a non-Windows file, a wrong collection, a missing
publisher fact, no base policy id for WDAC, or another contract version is a
usage error (exit 1). See [migration](../recipes/migrate-from-powershell.md) for how this compares with the
PowerShell line.

---

[← Docs index](../../README.md#documentation)
