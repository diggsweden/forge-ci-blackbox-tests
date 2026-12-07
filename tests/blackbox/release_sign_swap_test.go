// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
// SPDX-License-Identifier: EUPL-1.2 OR GPL-3.0-or-later

//go:build blackbox

// Locks the swap policy through the real CLI. When /proc/swaps reports an
// active swap area, `release sign` reports it and signs by default; with
// --enforce swap-protection=true it MUST exit EX_CONFIG (78) without signing.
// That administrator setting is the only way past: no command flag waives it.
// The swap state is injected via FORGE_CI_PROC_SWAPS, which only the
// swapfixture engine reads (see swapFixtureEngine); a release build reads the
// kernel's /proc/swaps whatever the job's environment says.

package blackbox

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// procSwapsWith returns a path to a synthetic /proc/swaps body.
// header-only → no swap; one extra line → swap on.
func procSwapsWith(t *testing.T, swapOn bool) string {
	t.Helper()

	body := "Filename\tType\tSize\tUsed\tPriority\n"
	if swapOn {
		body += "/dev/sda2\tpartition\t2097148\t0\t-2\n"
	}

	path := filepath.Join(t.TempDir(), "swaps")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

// swapEnv is the signing environment plus a synthetic /proc/swaps reporting
// swap on or off — the one variable these tests actually vary.
func swapEnv(t *testing.T, key gpgKey, swapOn bool) map[string]string {
	t.Helper()

	env := key.signingEnv(t)
	env["FORGE_CI_PROC_SWAPS"] = procSwapsWith(t, swapOn)

	return env
}

// enforceSwap is the --enforce value that turns the report-only default into a
// refusal. --enforce is a global flag, read from the command line only, so it
// precedes the command.
const enforceSwap = "swap-protection=true"

// TestSwapPolicy_ActiveSwapIsReportedUnlessEnforced pins both administrator
// settings on a swap-enabled runner: the default warns and signs, enforcement
// refuses with EX_CONFIG (78), actionable guidance and no signature.
func TestSwapPolicy_ActiveSwapIsReportedUnlessEnforced(t *testing.T) {
	t.Parallel()

	requireTool(t, "gpg")

	for _, tc := range []struct {
		name   string
		global []string
		want   int
		stderr []string
	}{
		{"default signs and warns", nil, 0, []string{"::warning::", "enforce-swap-protection is false"}},
		{"explicitly off signs and warns", []string{"--enforce", "swap-protection=false"}, 0, []string{"::warning::", "enforce-swap-protection is false"}},
		{"enforced refuses", []string{"--enforce", enforceSwap}, exitConfig, []string{
			"swap is enabled",
			"swapoff",
			"hosted runner",
			"Sigstore",
			"KMS",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			key := bootstrapGPGKey(t)

			dir := t.TempDir()

			ra := filepath.Join(dir, "release-artifacts")
			if err := os.MkdirAll(ra, 0o755); err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(filepath.Join(ra, "app.tgz"), []byte("payload"), 0o600); err != nil {
				t.Fatal(err)
			}

			env := swapEnv(t, key, true)
			// The GHA output channel, so the warning is a workflow command.
			env["GITHUB_ACTIONS"] = "true"
			env["CI"] = "true"

			args := slices.Concat(tc.global, []string{"release", "sign", "--file", filepath.Join("release-artifacts", "app.tgz")})

			_, stderr, code := run(t, runOpts{dir: dir, env: env, engine: swapFixtureEngine(t)}, args...)
			if code != tc.want {
				t.Fatalf("exit %d, want %d\nstderr: %s", code, tc.want, stderr)
			}

			for _, want := range tc.stderr {
				assertContains(t, tc.name, stderr, want)
			}

			if signed := fileExists(filepath.Join(ra, "app.tgz.asc")); signed != (tc.want == 0) {
				t.Errorf("signature present = %t with exit %d", signed, code)
			}
		})
	}
}

// TestSwapPolicy_EnforcedSwapOffSigns verifies that enforcement is precisely
// scoped: it does not break signing on a swap-off runner.
func TestSwapPolicy_EnforcedSwapOffSigns(t *testing.T) {
	t.Parallel()

	requireTool(t, "gpg")
	key := bootstrapGPGKey(t)

	dir := t.TempDir()

	ra := filepath.Join(dir, "release-artifacts")
	if err := os.MkdirAll(ra, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(ra, "app.tgz"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, stderr, code := run(t, runOpts{
		dir:    dir,
		env:    swapEnv(t, key, false),
		engine: swapFixtureEngine(t),
	}, "--enforce", enforceSwap, "release", "sign", "--file", filepath.Join("release-artifacts", "app.tgz"))

	if code != 0 {
		t.Fatalf("expected exit 0 with swap off, got %d\nstderr: %s", code, stderr)
	}

	if !fileExists(filepath.Join(ra, "app.tgz.asc")) {
		t.Errorf("signature should have been created on swap-off host")
	}
}

// TestSwapPolicy_ReportOnlySwapFreeHostDoesNotWarn pins the other half of
// the report-only contract: the warning names an ACTIVE swap area, so on a
// host with no swap the default setting signs and stays quiet.
//
// Emitting that warning when the policy was satisfied on its own terms is
// how a loud warning becomes background noise, and its whole value is that
// seeing it means something.
func TestSwapPolicy_ReportOnlySwapFreeHostDoesNotWarn(t *testing.T) {
	t.Parallel()

	requireTool(t, "gpg")

	key := bootstrapGPGKey(t)

	dir := t.TempDir()

	ra := filepath.Join(dir, "release-artifacts")
	if err := os.MkdirAll(ra, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(ra, "app.tgz"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}

	env := swapEnv(t, key, false) // swap OFF
	env["GITHUB_ACTIONS"] = "true"
	env["CI"] = "true"

	_, stderr, code := run(t, runOpts{dir: dir, env: env, engine: swapFixtureEngine(t)},
		"release", "sign", "--file", filepath.Join("release-artifacts", "app.tgz"))
	if code != 0 {
		t.Fatalf("exit %d\nstderr: %s", code, stderr)
	}

	if strings.Contains(stderr, "::warning::") {
		t.Errorf("report-only signing warned on a swap-free host:\n%s", stderr)
	}

	if !fileExists(filepath.Join(ra, "app.tgz.asc")) {
		t.Error("signature should still have been produced")
	}
}

// TestSwapPolicy_NothingWaivesEnforcement pins that once the administrator's
// command line enforces swap protection, nothing else the job controls gets a
// swap-on runner past it: not a command flag (the removed --debug-allow-swap),
// not a second --enforce setting appended after the administrator's, not an
// environment variable shaped like a waiver (one named like the setting is
// refused, any other is ignored), and not the $FORGE_CI_PLAN file that feeds
// command flags. Each attempt fails and nothing is signed. Each
// command is given what it needs to sign, so the signature it would write is
// the one checked.
//
// $FORGE_CI_PROC_SWAPS, the swap-state injection these tests use, is read
// only by the swapfixture engine; TestSwapPolicy_ReleaseEngineReadsOnlyTheKernel
// pins that the engine under test ignores it.
func TestSwapPolicy_NothingWaivesEnforcement(t *testing.T) {
	t.Parallel()

	requireTool(t, "gpg")
	key := bootstrapGPGKey(t)

	commands := []struct {
		command   []string
		signature string // relative to the working directory
	}{
		{
			command:   []string{"release", "sign", "--file", filepath.Join("release-artifacts", "app.tgz")},
			signature: filepath.Join("release-artifacts", "app.tgz.asc"),
		},
		{
			command: []string{
				"release", "sbom-bundle", "--project-name", "app", "--tag", "v1.0.0",
				"--sign-artifacts",
			},
			signature: "app-1.0.0-sboms.tar.gz.asc",
		},
	}

	// allowEnv names variables a waiver could plausibly be read from, but that
	// are not named like the setting: the engine reads none of them.
	allowEnv := map[string]string{
		"FORGE_CI_ALLOW_SWAP":       "true",
		"FORGE_CI_DEBUG_ALLOW_SWAP": "true",
		"DEBUG_ALLOW_SWAP":          "true",
		"ALLOW_SWAP":                "true",
		"ENFORCE":                   "swap-protection=false",
		"FORGE_CI_ENFORCE":          "swap-protection=false",
	}

	for _, waiver := range []struct {
		name   string
		global []string          // after the administrator's --enforce
		extra  []string          // after the command
		env    map[string]string // added to the signing environment
		plan   bool              // write a $FORGE_CI_PLAN asking for the waiver
		want   int
		stderr string
	}{
		{name: "command flag", extra: []string{"--debug-allow-swap"}, want: exitUsage, stderr: "debug-allow-swap"},
		{name: "second enforce setting", global: []string{"--enforce", "swap-protection=false"}, want: exitUsage, stderr: "--enforce swap-protection given twice"},
		{name: "allow environment", env: allowEnv, want: exitConfig, stderr: "swap is enabled"},
		// A variable named like the setting, in any case and with any prefix,
		// is refused outright rather than silently ignored.
		{name: "setting environment", env: map[string]string{"ENFORCE_SWAP_PROTECTION": "false"}, want: exitUsage, stderr: "looks like the admin setting"},
		{name: "prefixed setting environment", env: map[string]string{"forge_ci_enforce_swap_protection": "false"}, want: exitUsage, stderr: "looks like the admin setting"},
		{name: "plan file", plan: true, want: exitConfig, stderr: "swap is enabled"},
	} {
		for _, tc := range commands {
			t.Run(waiver.name+"/"+tc.command[1], func(t *testing.T) {
				t.Parallel()

				dir := t.TempDir()

				ra := filepath.Join(dir, "release-artifacts")
				if err := os.MkdirAll(ra, 0o755); err != nil {
					t.Fatal(err)
				}

				// release sign takes the payload, sbom-bundle the build SBOM it
				// finds in the working directory.
				for path, body := range map[string]string{
					filepath.Join(ra, "app.tgz"):                   "payload",
					filepath.Join(dir, "app-1.0.0-sbom.spdx.json"): `{"spdxVersion":"SPDX-2.3","name":"app"}`,
				} {
					if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
						t.Fatal(err)
					}
				}

				env := swapEnv(t, key, true)
				maps.Copy(env, waiver.env)

				if waiver.plan {
					plan := filepath.Join(t.TempDir(), "plan.json")
					body := `{"` + strings.Join(tc.command[:2], " ") + `": {` +
						`"debug-allow-swap": "true", "enforce": "swap-protection=false", "enforce-swap-protection": "false"}}`
					if err := os.WriteFile(plan, []byte(body), 0o600); err != nil {
						t.Fatal(err)
					}
					env["FORGE_CI_PLAN"] = plan
				}

				args := slices.Concat([]string{"--enforce", enforceSwap}, waiver.global, tc.command, waiver.extra)

				_, stderr, code := run(t, runOpts{dir: dir, env: env, engine: swapFixtureEngine(t)}, args...)
				if code != waiver.want {
					t.Fatalf("exit %d, want %d\nstderr: %s", code, waiver.want, stderr)
				}

				assertContains(t, waiver.name, stderr, waiver.stderr)

				if fileExists(filepath.Join(dir, tc.signature)) {
					t.Errorf("a refused waiver must not sign anything, found %s", tc.signature)
				}
			})
		}
	}
}

// TestSwapPolicy_UnreadableSwapStateIsAFinding pins the third branch of the
// policy: when swap state cannot be read at all, swap cannot be shown to be
// off. Reported, signing proceeds with a Notice (on a restricted container or
// a non-Linux runner the indeterminacy is structural, nothing to fix);
// enforced, it refuses with EX_CONFIG, since enforcement asks for positive
// evidence that key pages stay off disk. A missing file represents a
// non-Linux or /proc-less runner.
func TestSwapPolicy_UnreadableSwapStateIsAFinding(t *testing.T) {
	t.Parallel()

	requireTool(t, "gpg")

	swaps := map[string]func(t *testing.T) string{
		"no such file": func(t *testing.T) string {
			t.Helper()

			return filepath.Join(t.TempDir(), "absent")
		},
		// A directory, not a mode-0000 file: root reads a 0000 file anyway.
		// Nobody can read a directory as a file.
		"unreadable path": func(t *testing.T) string {
			t.Helper()

			path := filepath.Join(t.TempDir(), "swaps")
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}

			return path
		},
	}

	for name, swapsPath := range swaps {
		for _, enforced := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/enforced=%t", name, enforced), func(t *testing.T) {
				t.Parallel()

				key := bootstrapGPGKey(t)

				dir := t.TempDir()

				ra := filepath.Join(dir, "release-artifacts")
				if err := os.MkdirAll(ra, 0o755); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(filepath.Join(ra, "app.tgz"), []byte("payload"), 0o600); err != nil {
					t.Fatal(err)
				}

				env := key.signingEnv(t)
				env["FORGE_CI_PROC_SWAPS"] = swapsPath(t)

				want := 0
				args := []string{"release", "sign", "--file", filepath.Join("release-artifacts", "app.tgz")}
				if enforced {
					want = exitConfig
					args = append([]string{"--enforce", enforceSwap}, args...)
				}

				_, stderr, code := run(t, runOpts{dir: dir, env: env, engine: swapFixtureEngine(t)}, args...)
				if code != want {
					t.Fatalf("indeterminate swap state: exit %d, want %d\nstderr: %s", code, want, stderr)
				}

				if signed := fileExists(filepath.Join(ra, "app.tgz.asc")); signed != !enforced {
					t.Errorf("signature present = %t with enforcement %t", signed, enforced)
				}

				assertContains(t, name, stderr, "swap state could not be determined")

				if !enforced && strings.Contains(stderr, "::warning::") {
					t.Errorf("the reported indeterminate state must be a Notice, not a Warning:\n%s", stderr)
				}
			})
		}
	}
}

// TestSwapPolicy_ReleaseEngineReadsOnlyTheKernel pins the other side of the
// swapfixture build: the engine under test ignores FORGE_CI_PROC_SWAPS, so a
// job cannot inject the answer. The injection claims the opposite of the
// host's own /proc/swaps, and the enforced outcome follows the host.
func TestSwapPolicy_ReleaseEngineReadsOnlyTheKernel(t *testing.T) {
	t.Parallel()

	requireTool(t, "gpg")

	if runtime.GOOS != "linux" {
		skipInOptionalProfilef(t, "swap policy reads Linux /proc/swaps; run on a native Linux host")
	}

	host, err := os.ReadFile("/proc/swaps")
	if err != nil {
		skipInOptionalProfilef(t, "the host's /proc/swaps is unreadable")
	}

	hostSwap := len(strings.Split(strings.TrimSpace(string(host)), "\n")) > 1

	key := bootstrapGPGKey(t)

	dir := t.TempDir()

	ra := filepath.Join(dir, "release-artifacts")
	if err := os.MkdirAll(ra, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(ra, "app.tgz"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}

	env := key.signingEnv(t)
	env["FORGE_CI_PROC_SWAPS"] = procSwapsWith(t, !hostSwap)

	_, stderr, code := run(t, runOpts{dir: dir, env: env},
		"--enforce", enforceSwap, "release", "sign", "--file", filepath.Join("release-artifacts", "app.tgz"))

	want := 0
	if hostSwap {
		want = exitConfig
	}

	if code != want {
		t.Fatalf("host swap %t, injected %t: exit %d, want %d\nstderr: %s", hostSwap, !hostSwap, code, want, stderr)
	}

	if hostSwap {
		assertContains(t, "the host's swap", stderr, "swap is enabled")
	}
}
