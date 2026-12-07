// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
// SPDX-License-Identifier: EUPL-1.2 OR GPL-3.0-or-later

//go:build blackbox

// `container base-images {plan,fetch-inputs,build,publish}` run one base
// stage. The caller, never the plan, says which kind: --parent-base-json makes
// it a child stage of that verified parent, leaving the flag out a root stage,
// and an explicitly empty value is refused so an unset variable cannot turn a
// child into a root. These rows drive the real engine with hand-written plans;
// no registry, builder or network is reached.

package blackbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	baseStageRepository = "registry.example/build/bases"
	baseStageRunner     = `build-runs-on-linux-amd64=["builder"]`
)

// The fixture pins, as literals so they stay constants: a parent digest, an
// input id, a source revision and the parent's own input id.
const (
	baseStageParentRef = "registry.example/shared/parent@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	baseStageInputID   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	baseStageRevision  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	baseStageParent    = `{"ref":"` + baseStageParentRef + `","input_id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}`
)

// baseStagePlan is one amd64 image of the given kind. A child plan builds
// FROM the pinned parent as a registry input and records it as parent_base
// lineage, as the project's planner writes a child stage.
func baseStagePlan(t *testing.T, dir, kind string, child bool) string {
	t.Helper()

	image := map[string]any{
		"name": "root", "role": kind, "image-kind": kind, "flavor": "opaque", "base-input-id": baseStageInputID,
		"image-repository": baseStageRepository, "final-tag-name": baseStageInputID + "-opaque",
		"candidate-tag": "staging-" + baseStageInputID + "-opaque", "archs": "amd64", "scan": true,
	}
	build := map[string]any{
		"name": "root", "arch": "amd64", "platform": "linux/amd64", "container-file": "Containerfile", "context": ".",
		"target": "", "build-args": "", "image-repository": baseStageRepository,
		"final-tag-name": baseStageInputID + "-opaque", "candidate-tag": "staging-" + baseStageInputID + "-opaque",
	}

	if child {
		image["provenance-json"] = `{"parent_base":` + baseStageParent + `}`
		image["revision"], build["revision"] = baseStageRevision, baseStageRevision
		build["build-args"] = "PARENT_IMAGE=" + baseStageParentRef
		build["registry-inputs"] = map[string]string{"PARENT_IMAGE": baseStageParentRef}
	}

	body, err := json.Marshal(map[string]any{"images": []any{image}, "builds": []any{build}})
	if err != nil {
		t.Fatal(err)
	}

	name := kind + "-plan.json"
	if child {
		name = "child-" + name
	}

	if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
		t.Fatal(err)
	}

	return name
}

// baseStageDir is a working directory with the Containerfile a plan names.
func baseStageDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Containerfile"), []byte("FROM scratch\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	return dir
}

// runBaseStagePlan runs base-images plan for the plan file, writing
// plan-out.json, with the stage's parent flag as given.
func runBaseStagePlan(t *testing.T, dir, plan string, parent ...string) (string, int) {
	t.Helper()

	args := slices.Concat([]string{
		"--provider", "forgejo", "container", "base-images", "plan", "--image-plan", plan,
		"--image-repository", baseStageRepository, "--release-sha", strings.Repeat("c", 40),
		"--server-url", "https://source.example", "--repository", "org/app",
		"--output", "plan-out.json", "--runner-input", baseStageRunner,
	}, parent)

	_, stderr, code := run(t, runOpts{dir: dir}, args...)

	return stderr, code
}

// TestBaseStage_CallerChoosesTheKind pins that the stage's kind is the
// caller's assertion and the plan must agree with it: a root plan with a
// parent and a child plan without one are both refused as configuration
// (EX_CONFIG) before a plan is written, and the matching pairs are admitted.
func TestBaseStage_CallerChoosesTheKind(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		child  bool
		parent []string
		want   int
		reason string // the refusal names the kind mismatch, not another config error
	}{
		{"root plan without a parent is a root stage", false, nil, 0, ""},
		{"child plan on its own parent is a child stage", true, []string{"--parent-base-json", baseStageParent}, 0, ""},
		{"root plan given a parent is refused", false, []string{"--parent-base-json", baseStageParent}, exitConfig,
			"child base lineage must match the explicit parent projection"},
		{"child plan without a parent is refused", true, nil, exitConfig,
			"root base publication does not support prepared parents"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := baseStageDir(t)
			plan := baseStagePlan(t, dir, "base", tc.child)

			stderr, code := runBaseStagePlan(t, dir, plan, tc.parent...)
			if code != tc.want {
				t.Fatalf("exit %d, want %d\nstderr: %s", code, tc.want, stderr)
			}

			if tc.reason != "" {
				assertContains(t, "refusal reason", stderr, tc.reason)
			}

			if written := fileExists(filepath.Join(dir, "plan-out.json")); written != (tc.want == 0) {
				t.Errorf("plan output written = %t with exit %d", written, code)
			}
		})
	}
}

// TestBaseStage_EmptyParentIsAUsageError pins that an explicitly empty
// --parent-base-json is refused as usage (EX_USAGE) on every stage verb,
// so an empty variable never makes a child stage a root one.
func TestBaseStage_EmptyParentIsAUsageError(t *testing.T) {
	t.Parallel()

	job := []string{
		"--image-repository", baseStageRepository, "--release-sha", strings.Repeat("c", 40),
		"--server-url", "https://source.example", "--repository", "org/app", "--parent-base-json", "",
	}

	for verb, extra := range map[string][]string{
		"plan":         {"--output", "plan-out.json", "--runner-input", baseStageRunner},
		"fetch-inputs": {"--arch", "amd64", "--inputs-dir", "inputs"},
		"build":        {"--arch", "amd64", "--metadata-dir", "layouts", "--created", "2026-01-02T03:04:05Z"},
		"publish":      {"--output-dir", "payload", "--auth-file", "auth.json", "--layout-source", "amd64=layouts"},
	} {
		t.Run(verb, func(t *testing.T) {
			t.Parallel()

			dir := baseStageDir(t)
			plan := baseStagePlan(t, dir, "base", true)
			fakes := installFakeTools(t, "buildah")

			args := slices.Concat([]string{"--provider", "forgejo", "container", "base-images", verb, "--image-plan", plan}, job, extra)

			_, stderr, code := run(t, runOpts{dir: dir, env: map[string]string{"PATH": fakes + string(os.PathListSeparator) + suitePATH()}}, args...)
			if code != exitUsage {
				t.Fatalf("exit %d, want %d (EX_USAGE)\nstderr: %s", code, exitUsage, stderr)
			}

			assertContains(t, verb, stderr, "parent-base-json")

			if calls := fakeCalls(t, fakes); calls != "" {
				t.Errorf("a refused stage reached the builder:\n%s", calls)
			}

			for _, output := range []string{"plan-out.json", "inputs", "layouts", "payload"} {
				if fileExists(filepath.Join(dir, output)) {
					t.Errorf("a refused stage wrote %s", output)
				}
			}
		})
	}
}

// TestBaseStage_BuildRefusesAReleasePlan pins that the base build admits base
// images only: a plan of release images is a configuration error (EX_CONFIG)
// before any builder runs.
func TestBaseStage_BuildRefusesAReleasePlan(t *testing.T) {
	t.Parallel()

	dir := baseStageDir(t)
	plan := baseStagePlan(t, dir, "release", false)
	fakes := installFakeTools(t, "buildah")

	_, stderr, code := run(t, runOpts{dir: dir, env: map[string]string{"PATH": fakes + string(os.PathListSeparator) + suitePATH()}},
		"--provider", "forgejo", "container", "base-images", "build", "--image-plan", plan,
		"--image-repository", baseStageRepository, "--release-sha", strings.Repeat("c", 40),
		"--server-url", "https://source.example", "--repository", "org/app",
		"--arch", "amd64", "--metadata-dir", "layouts", "--created", "2026-01-02T03:04:05Z")
	if code != exitConfig {
		t.Fatalf("exit %d, want %d (EX_CONFIG)\nstderr: %s", code, exitConfig, stderr)
	}

	assertContains(t, "release plan", stderr, "base images only")

	if calls := fakeCalls(t, fakes); calls != "" {
		t.Errorf("a release plan reached the builder:\n%s", calls)
	}

	if fileExists(filepath.Join(dir, "layouts")) {
		t.Error("a refused build wrote layouts")
	}
}
