// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
// SPDX-License-Identifier: EUPL-1.2 OR GPL-3.0-or-later

//go:build blackbox

package blackbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostedSource_VerifiesCommittedBytesBeforeExtraction(t *testing.T) {
	t.Parallel()
	repo, root := t.TempDir(), t.TempDir()
	gitAt(t, repo, "init")
	writeHandoffFile(t, filepath.Join(repo, "main.go"), "package main\n")
	gitAt(t, repo, "add", "main.go")
	gitAt(t, repo, "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "-m", "fixture")
	commit := strings.TrimSpace(gitAt(t, repo, "rev-parse", "HEAD"))
	writeHandoffFile(t, filepath.Join(repo, "main.go"), "dirty")
	writeHandoffFile(t, filepath.Join(repo, "extra"), "untracked")
	bundle, lock, plan := filepath.Join(root, "source.tar"), filepath.Join(root, "toolchain.lock"), filepath.Join(root, "plan.json")
	writeHandoffFile(t, lock, "reviewed lock bytes\n")
	invoke := func(args ...string) string {
		t.Helper()
		stdout, stderr, code := run(t, runOpts{dir: root}, append([]string{"platform"}, args...)...)
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", args[0], code, stderr)
		}

		return stdout
	}
	var pack struct {
		Commit string `json:"source_commit"`
		Digest string `json:"bundle_sha256"`
		Bytes  int64  `json:"bundle_bytes"`
	}
	decodeJSON(t, "pack receipt", invoke("hosted-pack", "--repo-root", repo, "--commit", commit, "--out", bundle), &pack)
	info, err := os.Stat(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if pack.Commit != commit || pack.Digest != sha256File(t, bundle) || pack.Bytes != info.Size() {
		t.Fatalf("incorrect pack receipt: %+v", pack)
	}
	receipt := invoke("hosted-plan", "--recipe", "go", "--target", "darwin/arm64", "--commit", commit, "--bundle-sha256", pack.Digest, "--toolchain-version", "1.27.4", "--toolchain-lock-sha256", sha256File(t, lock), "--xcode-build", "16C5032a", "--macos-minimum", "13.0", "--binary", "app")
	writeHandoffFile(t, plan, receipt)
	var authorized struct {
		Digest string `json:"plan_sha256"`
	}
	decodeJSON(t, "plan receipt", receipt, &authorized)
	for _, tc := range []string{"valid", "wrong authorization", "changed plan", "changed lock", "changed bundle"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, "source")
			planFile, lockFile, bundleFile, digest := plan, lock, bundle, authorized.Digest
			switch tc {
			case "wrong authorization":
				digest = strings.Repeat("0", 64)
			case "changed plan":
				planFile = filepath.Join(dir, "plan")
				writeHandoffFile(t, planFile, strings.Replace(receipt, "16C5032a", "16C5032b", 1))
			case "changed lock":
				lockFile = filepath.Join(dir, "lock")
				writeHandoffFile(t, lockFile, "other lock")
			case "changed bundle":
				bundleFile = filepath.Join(dir, "bundle")
				writeHandoffFile(t, bundleFile, readFile(t, bundle)+"x")
			}
			_, stderr, code := run(t, runOpts{dir: root}, "platform", "hosted-unpack", "--project-plan", planFile, "--project-plan-sha256", digest,
				"--toolchain-lock", lockFile, "--bundle", bundleFile, "--destination", dest)
			if tc != "valid" {
				if _, err := os.Lstat(dest); code != exitValidation || !os.IsNotExist(err) {
					t.Fatalf("refusal exit=%d, destination stat=%v: %s", code, err, stderr)
				}

				return
			}
			if code != 0 || readFile(t, filepath.Join(dest, "source", "main.go")) != "package main\n" {
				t.Fatalf("unpack exit=%d: %s", code, stderr)
			}
			if _, err := os.Stat(filepath.Join(dest, "source", "extra")); !os.IsNotExist(err) {
				t.Fatalf("untracked file stat: %v", err)
			}
		})
	}
}
