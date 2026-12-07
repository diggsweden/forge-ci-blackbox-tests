// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
// SPDX-License-Identifier: EUPL-1.2 OR GPL-3.0-or-later
//go:build blackbox

// `container runtime-images plan` publication policy: the promotion policy
// moves a tag named after the publication branch, so a branch whose tag the
// policy gives another meaning (a release tag or alias, latest, weekly, a
// sha- commit tag) is refused before any plan exists.
package blackbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestContainerRuntimeImagesPlan_RefusesAPolicyTagNamedBranch(t *testing.T) {
	t.Parallel()

	roster := filepath.Join(t.TempDir(), "images.json")
	if err := os.WriteFile(roster, []byte(`[{"target":"go","name":"runtime-go","archs":["amd64"]}]`), 0o600); err != nil {
		t.Fatal(err)
	}

	const sha = "0123456789012345678901234567890123456789"

	plan := func(t *testing.T, branch string) (string, string, int) {
		t.Helper()

		return run(t, runOpts{}, "container", "runtime-images", "plan",
			"--roster", roster,
			"--platform-matrix", `[{"platform":"linux/amd64","suffix":"amd64"}]`,
			"--image-namespace", "registry.example/acme",
			"--source-sha", sha, "--checked-out-sha", sha, "--run-id", "1-1",
			"--publication-ref", "refs/heads/"+branch, "--publication-branch", branch)
	}

	for _, branch := range []string{"v1", "1.2", "v1.2", "latest", "v1.2.3", "v2.0.0-rc.1", "weekly", "sha-0123456789ab"} {
		t.Run(branch, func(t *testing.T) {
			t.Parallel()

			stdout, stderr, code := plan(t, branch)
			if code != exitValidation {
				t.Fatalf("branch %q: exit %d, want %d\nstderr: %s", branch, code, exitValidation, stderr)
			}

			assertContains(t, "names the alias", stderr, `would move the policy tag "`+branch+`"`)

			if stdout != "" {
				t.Errorf("refused plan printed a plan: %s", stdout)
			}
		})
	}

	// The controls: a branch that only contains a policy tag plans, so the
	// refusal above is the branch name and not the roster or the identity
	// flags.
	for _, branch := range []string{"main", "release/v1.2.3", "weekly-sync", "latest-fixes"} {
		t.Run(branch, func(t *testing.T) {
			t.Parallel()

			if _, stderr, code := plan(t, branch); code != 0 {
				t.Fatalf("branch %s: exit %d\nstderr: %s", branch, code, stderr)
			}
		})
	}
}
