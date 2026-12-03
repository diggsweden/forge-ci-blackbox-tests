// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
// SPDX-License-Identifier: EUPL-1.2 OR GPL-3.0-or-later

//go:build blackbox

package blackbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPin_MovesConsumerPinsAndKeepsReleaseHistory(t *testing.T) {
	t.Parallel()

	const origin = "https://gitlab.example.invalid/example/forge-ci"
	upstream := initGitRepo(t, nil, func(repo string, git func(...string) error) {
		seedCommit(t, repo, git)
		mustGit(t, git, "tag", "v1.0.0")
		mustGit(t, git, "commit", "-qm", "next release", "--allow-empty", "--no-gpg-sign")
		mustGit(t, git, "tag", "v1.1.0")
		mustGit(t, git, "remote", "add", "origin", origin)
	})
	old := gitAt(t, upstream, "rev-parse", "v1.0.0")
	next := gitAt(t, upstream, "rev-parse", "v1.1.0")
	component := "include:\n  - component: 'gitlab.example.invalid/example/forge-ci/check@"
	project := "  - project: example/forge-ci\n    file: /templates/check.yml\n    ref: "
	files := []struct {
		path, before, after string
		tracked             bool
	}{
		{".gitlab-ci.yml", component + old + "' # v1.0.0\n" + project + old + "\n", component + next + "' # v1.1.0\n" + project + next + "\n", true},
		{"CHANGELOG.md", "Previously pinned " + old + "\n", "Previously pinned " + old + "\n", true},
		{"local-notes.txt", old + "\n", old + "\n", false},
	}
	consumer := initGitRepo(t, nil, func(repo string, git func(...string) error) {
		for _, file := range files {
			path := filepath.Join(repo, file.path)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(file.before), 0o644); err != nil {
				t.Fatal(err)
			}
			if file.tracked {
				mustGit(t, git, "add", "--", file.path)
			}
		}
		mustGit(t, git, "commit", "-qm", "seed consumer", "--no-gpg-sign")
	})

	stdout, stderr, code := run(t, runOpts{dir: consumer}, "pin", "--ref", "v1.1.0", upstream)
	if code != 0 {
		t.Fatalf("forge-ci pin exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	assertContains(t, "pin summary", stdout, old+" -> "+next+" (v1.1.0) in 1 file(s)")
	for _, file := range files {
		if got := readFile(t, filepath.Join(consumer, file.path)); got != file.after {
			t.Errorf("%s after pin = %q, want %q", file.path, got, file.after)
		}
	}
}
