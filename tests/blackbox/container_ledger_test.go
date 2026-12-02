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

// TestContainerLedger_Validate covers `container ledger validate`, which
// re-checks the recorded entries against the release tag at the trust
// boundary. It is offline: the ledger is written as release-images publish
// records it, and promotion against a registry is covered in
// container_release_images_test.go.
//
// Covered: validate accepts the matching release tag, rejects a tag the
// final_tag is not scoped to, and rejects a malformed digest.
func TestContainerLedger_Validate(t *testing.T) {
	t.Parallel()

	dig := "sha256:" + strings.Repeat("a", 64)
	dist := filepath.Join(t.TempDir(), "dist")

	if err := os.MkdirAll(dist, 0o700); err != nil {
		t.Fatal(err)
	}

	entry := func(digest string) map[string]any {
		return map[string]any{
			"role":      "distroless",
			"ref":       "ghcr.io/fixture/demo@" + dig,
			"digest":    digest,
			"final_tag": "ghcr.io/fixture/demo:v1.2.3",
			"sbom":      "dist/image-sbom-amd64.cyclonedx.json",
		}
	}

	ledger := filepath.Join(dist, "release-images.json")
	writeReleaseImageLedger(t, ledger, entry(dig))

	// validate accepts the entry for the matching release tag.
	if _, stderr, code := run(t, runOpts{},
		"container", "ledger", "validate", "--ledger", ledger, "--tag", "v1.2.3"); code != 0 {
		t.Fatalf("ledger validate (matching tag) exit=%d stderr=%s", code, stderr)
	}

	// ...and rejects it (EX_VALIDATION) when final_tag is not scoped to the tag.
	// The message is pinned, not just the code: every rule in ValidateAll exits
	// 1, so a bare code check cannot tell the scoping rule from any other one.
	_, stderr, code := run(t, runOpts{},
		"container", "ledger", "validate", "--ledger", ledger, "--tag", "v9.9.9")
	if code != exitValidation {
		t.Errorf("ledger validate (wrong tag) exit=%d, want 1 (EX_VALIDATION)", code)
	}

	assertContains(t, "ledger validate (wrong tag)", stderr,
		`final_tag "ghcr.io/fixture/demo:v1.2.3" must be scoped to release tag "v9.9.9"`)

	// A malformed digest is refused, and the message names the digest rule, so
	// this cannot pass on some other validation failure.
	bad := filepath.Join(dist, "bad.json")
	writeReleaseImageLedger(t, bad, entry("sha256:short"))

	_, stderr, code = run(t, runOpts{},
		"container", "ledger", "validate", "--ledger", bad, "--tag", "v1.2.3")
	if code != exitValidation {
		t.Errorf("ledger validate (bad digest) exit=%d, want 1 (EX_VALIDATION)", code)
	}

	assertContains(t, "ledger validate (bad digest)", stderr, `digest must be sha256:<64 hex>: "sha256:short"`)
}

// TestContainerLedger_EmptyLedgerIsRefusedByDefault pins the release gate.
//
// As a release gate an empty ledger is never legitimate: it means publication
// recorded no image, or wrote a different --ledger path. Validation refuses
// by default, with --allow-empty for the deliberate case.
func TestContainerLedger_EmptyLedgerIsRefusedByDefault(t *testing.T) {
	t.Parallel()

	ledger := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(ledger, []byte("[]\n"), 0o644); err != nil {
		t.Fatalf("write empty ledger: %v", err)
	}

	_, stderr, code := run(t, runOpts{},
		"container", "ledger", "validate", "--ledger", ledger, "--tag", "v1.2.3")
	if code != exitValidation {
		t.Errorf("validate on an empty ledger exit=%d, want 1 (EX_VALIDATION)", code)
	}

	// The message names the path, so an operator who pointed --ledger at the
	// wrong file can see which file was empty.
	assertContains(t, "validate (empty ledger)", stderr, "contains no entries")
	assertContains(t, "validate (empty ledger)", stderr, ledger)

	// --allow-empty is the deliberate opt-out.
	_, stderr, code = run(t, runOpts{},
		"container", "ledger", "validate", "--ledger", ledger, "--tag", "v1.2.3", "--allow-empty")
	if code != 0 {
		t.Fatalf("validate --allow-empty exit=%d, want 0\nstderr: %s", code, stderr)
	}

	assertContains(t, "validate --allow-empty", stderr, "0 entr(y/ies) valid")
}
