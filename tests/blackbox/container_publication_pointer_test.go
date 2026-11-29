// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
// SPDX-License-Identifier: EUPL-1.2 OR GPL-3.0-or-later

//go:build blackbox

package blackbox

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestContainerPublication_RefusesReleaseAliasPointers: an image published
// from a branch or tag moves a tag named after it. A name shaped like a
// release alias would move the tag a stable release owns, so it is refused
// before anything is built; other names publish as before.
func TestContainerPublication_RefusesReleaseAliasPointers(t *testing.T) {
	t.Parallel()

	for _, scenario := range []struct {
		ref, refType string
		refused      bool
	}{
		{ref: "main", refType: "branch"},
		{ref: "v1-maintenance", refType: "branch"},
		{ref: "123-fix-login", refType: "branch"},
		{ref: "v1", refType: "branch", refused: true},
		{ref: "v1.2", refType: "branch", refused: true},
		{ref: "latest", refType: "branch", refused: true},
		{ref: "2", refType: "tag", refused: true},
	} {
		t.Run(scenario.ref, func(t *testing.T) {
			t.Parallel()

			work := t.TempDir()

			_, stderr, code := run(t, runOpts{dir: work, env: map[string]string{
				"FORGE_CI_PROVIDER": "local", "FORGE_CI_RUNNER": "github",
				"GITHUB_OUTPUT": filepath.Join(work, "github-output"),
			}}, "container", "release-images", "direct-plan",
				"--policy-json", `{"name":"app","container-file":"Containerfile","context":".","platforms":"linux/amd64"}`,
				"--image-repository", "registry.example/org/app",
				"--release-tag", scenario.ref, "--ref-type", scenario.refType,
				"--release-sha", strings.Repeat("a", 40))

			if !scenario.refused {
				if code != 0 {
					t.Fatalf("exit %d\nstderr: %s", code, stderr)
				}

				return
			}

			if code != exitUsage {
				t.Fatalf("exit %d, want %d (usage)\nstderr: %s", code, exitUsage, stderr)
			}

			assertContains(t, scenario.ref, stderr, "is a release alias")
		})
	}
}
