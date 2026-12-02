package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Owner, 2026-12-01: loose `impr sign FILE...` without --root writes its
// record beside the files (their deepest common folder), never into the
// current folder, which a normal user may not be able to write (C:\ on
// Windows gave "Access is denied" on the devbox).
func TestLooseSignWritesBesideTheFiles(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("needs ssh-keygen")
	}
	h := newHarness(t)
	internalSSHProfile(t, h, "p")
	plain := t.TempDir()
	write := func(rel string) string {
		t.Helper()
		p := filepath.Join(plain, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(randHex(t, 16)), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	sign := func(files ...string) sangeSignResult {
		t.Helper()
		var res sangeSignResult
		args := append([]string{"sign"}, files...)
		out := h.ok(append(args, "--profile", "p", "--purpose", "internal", "--platforms", "checksums", "--json")...)
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatal(err)
		}
		return res
	}
	one := write("dist/win/tool.exe")
	res := sign(one)
	if filepath.Dir(res.ManifestPath) != filepath.Dir(one) {
		t.Fatalf("one file: the record is at %s, not beside %s", res.ManifestPath, one)
	}
	if loose := mustRead(t, filepath.Join(filepath.Dir(one), "impr-loose-manifest.json")); !strings.Contains(string(loose), `"path": "tool.exe"`) {
		t.Fatalf("one file: the loose manifest does not name tool.exe relative to its folder: %s", loose)
	}
	two := write("dist/mac/tool")
	res = sign(one, two)
	if filepath.Dir(res.ManifestPath) != filepath.Join(plain, "dist") {
		t.Fatalf("two files: the record is at %s, not in their common folder", res.ManifestPath)
	}
	for _, f := range []string{"impr-loose-manifest.json", "impr-manifest.json", "SHA256SUMS"} {
		if _, err := os.Stat(filepath.Join(cwd, f)); !os.IsNotExist(err) {
			t.Fatalf("%s was written into the current folder %s", f, cwd)
		}
	}
	// An explicit --root still decides.
	h.ok("sign", one, "--root", plain, "--profile", "p", "--purpose", "internal", "--platforms", "checksums")
	if _, err := os.Stat(filepath.Join(plain, "impr-manifest.json")); err != nil {
		t.Fatalf("--root %s: %v", plain, err)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p) //nolint:gosec // G304: a test's own file
	if err != nil {
		t.Fatal(err)
	}
	return b
}
