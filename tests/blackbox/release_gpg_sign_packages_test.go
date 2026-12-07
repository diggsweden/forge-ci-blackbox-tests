// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
// SPDX-License-Identifier: EUPL-1.2 OR GPL-3.0-or-later

//go:build blackbox

// `release gpg sign-packages` detach-signs the distro packages under --dir
// with the key in GPG_PRIVATE_KEY, after checking it is the key
// GPG_FINGERPRINT names. Each secret has one variable: the retired
// GPG_SIGNING_KEY, GPG_SIGNING_PASSWORD and GPG_SIGNING_FINGERPRINT are not
// read.

package blackbox

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// signPackagesPassphrase is required by the command; the throwaway key has
// no passphrase, so gpg ignores it.
const signPackagesPassphrase = "synthetic-passphrase"

// signPackagesDir is a working directory with one package under dist/.
func signPackagesDir(t *testing.T) (dir, pkg string) {
	t.Helper()

	dir = t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "dist"), 0o755); err != nil {
		t.Fatal(err)
	}

	pkg = filepath.Join(dir, "dist", "app_1.0.0_amd64.deb")
	if err := os.WriteFile(pkg, []byte("synthetic package\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	return dir, pkg
}

func TestReleaseGPGSignPackages_SignsWithTheNamedKey(t *testing.T) {
	t.Parallel()

	requireTool(t, "gpg")
	key := bootstrapGPGKey(t)
	dir, pkg := signPackagesDir(t)

	env := key.signingEnv(t)
	env["GPG_FINGERPRINT"] = key.fingerprint
	env["GPG_PASSPHRASE"] = signPackagesPassphrase

	_, stderr, code := run(t, runOpts{dir: dir, env: env}, "release", "gpg", "sign-packages")
	if code != 0 {
		t.Fatalf("sign-packages exit %d\nstderr: %s", code, stderr)
	}

	sig := pkg + ".sig"
	if !fileExists(sig) {
		t.Fatalf("no signature at %s", sig)
	}

	cmd := toolCommand(t, dir, map[string]string{"GNUPGHOME": key.gnupgHome}, "gpg", "--verify", sig, pkg)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("gpg --verify failed: %v\n%s", err, out)
	}
}

// TestReleaseGPGSignPackages_RefusesWithoutItsKeyMaterial: a missing
// fingerprint, a fingerprint naming another key, and the retired variable
// names are each refused before anything is signed, and no refusal echoes
// the key.
func TestReleaseGPGSignPackages_RefusesWithoutItsKeyMaterial(t *testing.T) {
	t.Parallel()

	requireTool(t, "gpg")
	key := bootstrapGPGKey(t)
	private := key.signingEnv(t)["GPG_PRIVATE_KEY"]

	pass := signPackagesPassphrase

	for name, tc := range map[string]struct {
		env      map[string]string
		wantExit int
		wantErr  string
	}{
		"no fingerprint": {
			map[string]string{"GPG_PRIVATE_KEY": private, "GPG_PASSPHRASE": pass},
			exitUsage, "pass --fingerprint or set $GPG_FINGERPRINT",
		},
		"retired fingerprint name": {
			map[string]string{"GPG_PRIVATE_KEY": private, "GPG_PASSPHRASE": pass, "GPG_SIGNING_FINGERPRINT": key.fingerprint},
			exitUsage, "pass --fingerprint or set $GPG_FINGERPRINT",
		},
		"retired key name": {
			map[string]string{"GPG_SIGNING_KEY": private, "GPG_PASSPHRASE": pass, "GPG_FINGERPRINT": key.fingerprint},
			exitNoPerm, "set $GPG_PRIVATE_KEY",
		},
		"retired passphrase name": {
			map[string]string{"GPG_PRIVATE_KEY": private, "GPG_SIGNING_PASSWORD": pass, "GPG_FINGERPRINT": key.fingerprint},
			exitNoPerm, "set $GPG_PASSPHRASE",
		},
		"another key's fingerprint": {
			map[string]string{"GPG_PRIVATE_KEY": private, "GPG_PASSPHRASE": pass, "GPG_FINGERPRINT": strings.Repeat("A", 40)},
			exitValidation, "fingerprint does not match expected",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir, pkg := signPackagesDir(t)
			env := map[string]string{"GNUPGHOME": t.TempDir()}
			maps.Copy(env, tc.env)

			stdout, stderr, code := run(t, runOpts{dir: dir, env: env}, "release", "gpg", "sign-packages")
			if code != tc.wantExit {
				t.Fatalf("exit %d, want %d\nstderr: %s", code, tc.wantExit, stderr)
			}

			assertContains(t, "refusal", stderr, tc.wantErr)

			if fileExists(pkg + ".sig") {
				t.Errorf("refused run wrote %s.sig", pkg)
			}

			if strings.Contains(stdout+stderr, "PRIVATE KEY BLOCK") {
				t.Errorf("refusal echoed the private key:\nstdout: %s\nstderr: %s", stdout, stderr)
			}
		})
	}
}
