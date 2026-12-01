package backend

import (
	"context"
	"crypto/sha1" //nolint:gosec // G505: certificate thumbprints are SHA-1
	"crypto/x509/pkix"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/sangehq/imprimatur/src/internal/contract"
	"github.com/sangehq/imprimatur/src/internal/execx"
	"github.com/sangehq/imprimatur/src/internal/profile"
	"github.com/sangehq/imprimatur/src/internal/testpe"
)

// signtoolWrapped is `signtool verify /pa` on a file signed by a throwaway
// self-signed test certificate, as Windows 11 ARM64 printed it on the devbox
// on 2026-12-01 (security/w5/diag-verify.txt): the error wraps over two lines.
const signtoolWrapped = "File: C:\\impr-diag\\hello.exe\r\nIndex  Algorithm  Timestamp    \r\n========================================\r\n\r\n" +
	"Number of errors: 1\r\n\r\nSignTool Error: A certificate chain processed, but terminated in a root\r\n" +
	"\tcertificate which is not trusted by the trust provider.\r\n"

// A test profile pinned by thumbprint accepts an untrusted test root even
// when signtool wraps its message, and a refusal names the SignTool error,
// not the "File:" line above it.
func TestUntrustedRootWrappedOverLines(t *testing.T) {
	if !untrustedRootOnly(signtoolWrapped) {
		t.Fatal("signtool's wrapped untrusted-root message was not recognised")
	}
	wrappedMismatch := strings.Replace(signtoolWrapped, "Number of errors: 1", "Message digest\r\n\tmismatch", 1)
	if untrustedRootOnly(wrappedMismatch) {
		t.Fatal("a wrapped digest mismatch was read as an untrusted root only")
	}
	f := execx.NewFake("signtool")
	f.Handle = func(c execx.Cmd) execx.Result {
		if len(c.Args) > 0 && c.Args[0] == "verify" {
			return execx.Result{ExitCode: 1, Stdout: []byte(signtoolWrapped)}
		}
		return execx.Result{}
	}
	ca := testpe.NewCA(t, "impr devbox test")
	exe, leaf := testpe.SignedWith(t, t.TempDir(), "hello.exe", pkix.Name{CommonName: "impr devbox test"}, ca, testpe.Options{Timestamped: true})
	sum := sha1.Sum(leaf.Raw) //nolint:gosec // G401: a certificate thumbprint is SHA-1 by definition
	thumb := strings.ToUpper(hex.EncodeToString(sum[:]))
	for _, tc := range []struct {
		purpose profile.Purpose
		ok      bool
	}{{profile.PurposeTest, true}, {profile.PurposeRelease, false}} {
		b := &Authenticode{H: fakeHost("windows", f, nil), Spec: profile.WindowsSpec{Kind: "authenticode", Backend: profile.BackendCertStore, Thumbprint: thumb}}
		err := b.Verify(context.Background(), Artifact{Path: exe, Rel: "hello.exe"}, winProfile(b.Spec, tc.purpose))
		if tc.ok && err != nil {
			t.Fatalf("%s profile: %v", tc.purpose, err)
		}
		if !tc.ok {
			e, isE := err.(*contract.Error)
			if contract.CodeOf(err) != contract.VerifyFailed || !isE || !strings.Contains(strings.Join(e.Details, " "), "SignTool Error") {
				t.Fatalf("%s profile: want the SignTool error in the detail, got %v", tc.purpose, err)
			}
		}
	}
}
