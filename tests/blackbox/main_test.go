// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
// SPDX-License-Identifier: EUPL-1.2 OR GPL-3.0-or-later

//go:build blackbox

// Package blackbox drives the compiled forge-ci binary as a
// black box. Each Test* function builds a per-scenario fixture (Go
// project, Maven multi-module, GPG keyring, …), invokes the binary
// via os/exec, and asserts on the externally-observable result:
// files produced, exit codes, JSON schemas, signatures verifiable
// by sha256sum / gpg / git verify-tag.
//
// Why a separate package + build tag:
//
//   - The forge-ci unit tests inside internal/... cover internal
//     contracts. They cannot catch failures that only surface when
//     real syft / mvn / gradle / cargo / gpg actually run.
//   - The build tag lets `go test ./...` ignore these during development
//     and opt in for the full suite.
//
// The tag is `blackbox`: this tier drives the built binary. The engine
// repository invokes this suite by that tag, so the name is an interface
// between two repositories rather than a local detail — changing it again
// means changing both, in that order.
//
// Host isolation:
//
//   - Every test seeds its own scratch dir + GIT_CONFIG_GLOBAL +
//     GIT_CONFIG_SYSTEM + GNUPGHOME so the developer's ~/.gitconfig
//     (e.g. gpg.format=ssh) cannot leak into a GPG test.
//
// Running:
//
//	FORGE_CI_TEST_SOURCE=/absolute/engine go test -tags=blackbox -count=1 ./tests/blackbox/...
//	FORGE_CI_TEST_BINARY=/absolute/forge-ci go test -tags=blackbox -count=1 -run TestGoBuild_Reproducible ./tests/blackbox/
//
// The swap-policy tests inject the runner's swap state, which only an engine
// built with the swapfixture tag reads. From a source checkout the suite
// builds that variant beside the engine under test; with an explicit binary,
// FORGE_CI_TEST_SWAP_BINARY names the matching swapfixture build.
package blackbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// binPath is the absolute path to the forge-ci binary built by TestMain.
// Tests use it via exec.CommandContext(binPath, ...).
var binPath string //nolint:gochecknoglobals // intentional: shared by every Test* via TestMain.

// engineSource is the checkout FORGE_CI_TEST_SOURCE named, and engineBuildDir
// the suite's scratch directory the engines are built into. engineSource is
// empty when an explicit FORGE_CI_TEST_BINARY is under test.
var engineSource, engineBuildDir string //nolint:gochecknoglobals // set once by TestMain.

// swapEngine is the engine built with the swapfixture tag, built on first use.
var swapEngine struct { //nolint:gochecknoglobals // one lazy build shared by the swap-policy tests.
	once sync.Once
	path string
	err  error
}

// suiteDir is the absolute path to the testsuite root (one level above
// tests/blackbox). Tests resolve fixtures relative to it.
var suiteDir string //nolint:gochecknoglobals // intentional: shared by every Test*.

var errStrictProfile = errors.New("invalid strict blackbox profile") //nolint:gochecknoglobals // Static preflight sentinel.

// suiteCtx ends when the suite is interrupted or terminated. The binaries
// under test run in process groups of their own (see killGroupOnCancel), out
// of reach of the terminal's Ctrl-C, so every invocation is cancelled from it
// and the suite, not the signal, stops them. TestMain releases the handler.
var suiteCtx, stopSignals = signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP) //nolint:gochecknoglobals // intentional: the suite's one root context.

// A compatible old engine must not accidentally validate the renamed checkout.
// Exercise the public executable identity for both an explicit source build and an
// explicit FORGE_CI_TEST_BINARY override, rather than trusting the executable's filename.
func TestBinaryIdentity_HelpNamesForgeCI(t *testing.T) {
	t.Parallel()

	stdout, stderr, code := run(t, runOpts{dir: t.TempDir()}, "--help")
	if code != 0 {
		t.Fatalf("engine help exited %d: %s", code, stderr)
	}

	_, nameSection, found := strings.Cut(stdout, "NAME:")
	fields := strings.Fields(nameSection)
	if !found || len(fields) == 0 || fields[0] != "forge-ci" {
		t.Fatalf("binary under test is not Forge CI: %s", stdout)
	}
}

// TestMain uses FORGE_CI_TEST_BINARY or builds FORGE_CI_TEST_SOURCE once for the
// whole package. The real work is in runSuite so its deferred
// temp-dir cleanup runs before os.Exit (which would skip it).
func TestMain(m *testing.M) {
	if code, ok := runFakeTool(); ok {
		os.Exit(code)
	}

	code := runSuite(m)

	// After the run, not during: the shortfall is a property of the whole
	// suite, so it belongs next to the verdict rather than scattered among
	// the tests that happened to skip. Stderr because it is a caveat on the
	// result, not part of it.
	reportMissingTools(os.Stderr)

	// Egress violations fail the run even when every test passed: a test
	// that survived a refused fetch by falling back somewhere else is
	// exactly the silent path the audit exists to expose.
	if violations := reportEgress(os.Stderr); violations != 0 && code == 0 {
		code = 3
	}

	os.Exit(code)
}

//nolint:nonamedreturns // a lock-release failure must turn a successful run into a failure.
func runSuite(m *testing.M) (code int) {
	defer stopSignals()
	// The first signal cancels the suite; a second one gets the default
	// behaviour back and ends the run at once.
	context.AfterFunc(suiteCtx, stopSignals)

	root := suiteCacheRoot()
	release, lockErr := acquireSuiteCacheLock(root)
	if lockErr != nil {
		fmt.Fprintf(os.Stderr, "blackbox cache: %v\n", lockErr)

		return 2
	}
	defer func() {
		// An interrupted run keeps its lock, as a killed one does: its
		// children were stopped mid-write, so the caches need a look first.
		if suiteCtx.Err() != nil {
			lock := filepath.Join(root, "forge-ci-blackbox.lock")
			fmt.Fprintf(os.Stderr, "blackbox: interrupted; the cache lock %s stays. To start clean: rmdir %s && just clean\n", lock, lock)
			if code == 0 {
				code = 1
			}

			return
		}

		if err := release(); err != nil {
			fmt.Fprintf(os.Stderr, "blackbox cache: release lock: %v\n", err)
			if code == 0 {
				code = 1
			}
		}
	}()
	// Fixtures are removed before the lock is released, including on the
	// explicit FORGE_CI_TEST_BINARY path. Persistent caches remain available to later runs.
	defer func() {
		if err := removeSuiteFixtures(); err != nil {
			fmt.Fprintf(os.Stderr, "blackbox fixtures: %v\n", err)
			if code == 0 {
				code = 1
			}
		}
	}()

	// Resolve the suite's own root independently of the engine location.
	_, here, _, _ := runtime.Caller(0) //nolint:dogsled // Caller returns (pc, file, line, ok); we need only file.
	suiteDir = filepath.Clean(filepath.Join(filepath.Dir(here), "..", ".."))

	if err := preflightProfile(); err != nil {
		fmt.Fprintf(os.Stderr, "blackbox preflight: %v\n", err)

		return 2
	}

	tmp, err := os.MkdirTemp("", "forge-ci-int-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "blackbox: %v\n", err)

		return 2
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	engineBuildDir = tmp
	binPath, err = selectEngine(os.Getenv, func(source string) (string, error) {
		engineSource = source

		return buildEngine(source, filepath.Join(tmp, "forge-ci"))
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "blackbox: %v\n", err)

		return 2
	}

	return m.Run()
}

// selectEngine returns the engine under test. An explicit FORGE_CI_TEST_BINARY
// ALWAYS wins over the selected checkout: compatibility gates point it at the
// exact candidate binary, and testing a fresh self-build instead would
// silently validate the wrong artifact. Otherwise build compiles the checkout
// FORGE_CI_TEST_SOURCE names; a failed build never falls back to another engine.
func selectEngine(getenv func(string) string, build func(source string) (string, error)) (string, error) {
	// Tests run the engine from fixture directories, so a relative path
	// would name a different file in each.
	if binary := getenv("FORGE_CI_TEST_BINARY"); binary != "" {
		if !filepath.IsAbs(binary) {
			return "", fmt.Errorf("FORGE_CI_TEST_BINARY %q must be an absolute path: %w", binary, os.ErrInvalid)
		}

		return binary, nil
	}

	source := getenv("FORGE_CI_TEST_SOURCE")
	if !filepath.IsAbs(source) {
		return "", fmt.Errorf("set FORGE_CI_TEST_BINARY to an engine executable or FORGE_CI_TEST_SOURCE to an absolute engine checkout path: %w", os.ErrInvalid)
	}
	if info, err := os.Stat(filepath.Join(source, "cmd", "forge-ci")); err != nil || !info.IsDir() {
		return "", fmt.Errorf("FORGE_CI_TEST_SOURCE %q must contain the cmd/forge-ci directory: %w", source, os.ErrInvalid)
	}

	return build(source)
}

// swapFixtureEngine returns the engine built with the swapfixture tag, the one
// build that reads its swap state from the file FORGE_CI_PROC_SWAPS names; a
// release build reads only the kernel's /proc/swaps. It is the engine under
// test in every other respect: the same checkout, or the
// FORGE_CI_TEST_SWAP_BINARY built from the same source as FORGE_CI_TEST_BINARY.
func swapFixtureEngine(t *testing.T) string {
	t.Helper()

	if runtime.GOOS != "linux" {
		skipInOptionalProfilef(t, "swap state is injectable only in the Linux swapfixture engine; run on a native Linux host")
	}

	if binary := os.Getenv("FORGE_CI_TEST_SWAP_BINARY"); binary != "" {
		if !filepath.IsAbs(binary) {
			t.Fatalf("FORGE_CI_TEST_SWAP_BINARY %q must be an absolute path", binary)
		}

		return binary
	}

	if engineSource == "" {
		skipInOptionalProfilef(t, "swap-state tests need the swapfixture engine: set FORGE_CI_TEST_SWAP_BINARY beside FORGE_CI_TEST_BINARY")
	}

	swapEngine.once.Do(func() {
		swapEngine.path, swapEngine.err = buildEngine(engineSource, filepath.Join(engineBuildDir, "forge-ci-swapfixture"), "swapfixture")
	})

	if swapEngine.err != nil {
		t.Fatalf("build the swapfixture engine: %v", swapEngine.err)
	}

	return swapEngine.path
}

// buildEngine compiles the forge-ci checkout at source into out, with the
// given build tags.
func buildEngine(source, out string, tags ...string) (string, error) {
	goBin := lookupTool("go")
	if goBin == "" {
		return "", fmt.Errorf("build forge-ci: go: %w", exec.ErrNotFound)
	}

	ctx, cancel := context.WithTimeout(suiteCtx, 5*time.Minute)
	defer cancel()

	args := []string{"build", "-o", out}
	if len(tags) > 0 {
		args = append(args, "-tags="+strings.Join(tags, ","))
	}

	cmd := exec.CommandContext(ctx, goBin, append(args, "./cmd/forge-ci")...) //nolint:gosec // resolved compiler and suite-chosen args.
	cmd.Dir = source
	cmd.Env = isolatedEnv(nil)
	cmd.Stderr = os.Stderr
	cmd.WaitDelay = 5 * time.Second

	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("build forge-ci exceeded 5m: %w", ctx.Err())
		}

		return "", fmt.Errorf("build forge-ci: %w", err)
	}

	return out, nil
}

// TestSelectEngine_PrefersBinaryAndBuildsOnlyAValidSource covers the
// selection rules without a compiler: the build is a recording stand-in.
func TestSelectEngine_PrefersBinaryAndBuildsOnlyAValidSource(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	checkout := filepath.Join(root, "renamed source")
	notDir := filepath.Join(root, "invalid")
	for _, dir := range []string{filepath.Join(checkout, "cmd", "forge-ci"), filepath.Join(notDir, "cmd")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(notDir, "cmd", "forge-ci"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, binary, source string
		buildErr             error
		want, wantErr        string
		wantBuilds           []string
	}{
		{name: "no selection", wantErr: "FORGE_CI_TEST_SOURCE"},
		{name: "relative source", source: "relative", wantErr: "FORGE_CI_TEST_SOURCE"},
		{name: "missing source", source: filepath.Join(root, "missing"), wantErr: "FORGE_CI_TEST_SOURCE"},
		{name: "command is not a directory", source: notDir, wantErr: "FORGE_CI_TEST_SOURCE"},
		{name: "relative binary", binary: "forge-ci", wantErr: "FORGE_CI_TEST_BINARY"},
		{name: "binary wins over an invalid source", binary: "/opt/prebuilt engine", source: "relative", want: "/opt/prebuilt engine"},
		{name: "source built once at its path", source: checkout, want: "built", wantBuilds: []string{checkout}},
		{name: "failed build has no fallback", source: checkout, buildErr: exec.ErrNotFound, wantErr: exec.ErrNotFound.Error(), wantBuilds: []string{checkout}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			env := map[string]string{"FORGE_CI_TEST_BINARY": tc.binary, "FORGE_CI_TEST_SOURCE": tc.source}
			var builds []string
			got, err := selectEngine(func(name string) string { return env[name] }, func(source string) (string, error) {
				builds = append(builds, source)
				if tc.buildErr != nil {
					return "", tc.buildErr
				}

				return "built", nil
			})
			if got != tc.want || (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("selectEngine = %q, %v; want %q, error containing %q", got, err, tc.want, tc.wantErr)
			}
			if !slices.Equal(builds, tc.wantBuilds) {
				t.Fatalf("builds = %q, want %q", builds, tc.wantBuilds)
			}
		})
	}
}

// The portable directory lock is also acquired by scripts/clean-cache.sh.
// Never reclaim an existing lock: an interrupted owner needs manual inspection.
func acquireSuiteCacheLock(root string) (func() error, error) {
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("cache root must be absolute: %q: %w", root, os.ErrInvalid)
	}
	lock := filepath.Join(root, "forge-ci-blackbox.lock")
	if err := os.Mkdir(lock, 0o700); err != nil {
		return nil, fmt.Errorf("suite or cleanup is active, or a prior run was interrupted (%w); "+
			"if no suite or cleanup is running, start clean: rmdir %s && just clean", err, lock)
	}

	return func() error { return os.Remove(lock) }, nil
}

func TestSuite_CacheLockSerializesOwners(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	release, err := acquireSuiteCacheLock(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, acquireErr := acquireSuiteCacheLock(root); !errors.Is(acquireErr, os.ErrExist) {
		t.Fatalf("second owner was admitted: %v", acquireErr)
	}
	if releaseErr := release(); releaseErr != nil {
		t.Fatal(releaseErr)
	}
	release, err = acquireSuiteCacheLock(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
}

func preflightProfile() error {
	return preflightProfileArgs(os.Args[1:])
}

// preflightProfileArgs refuses, before any row runs, a strict run that could
// pass without being the gate: a mistyped profile value, a test selection, or
// an egress audit that did not start. Inside the run, strict turns every skip
// for missing evidence into a failure (skipInOptionalProfilef).
func preflightProfileArgs(args []string) error {
	profile := strings.TrimSpace(os.Getenv(blackboxProfileEnv))
	switch profile {
	case "":
		return nil
	case strictProfileName:
	default:
		return fmt.Errorf("%w: %s must be empty or %q, got %q", errStrictProfile, blackboxProfileEnv, strictProfileName, profile)
	}
	if err := rejectStrictTestSelection(args); err != nil {
		return err
	}
	if err := requireEgressAudit(); err != nil {
		return fmt.Errorf("%w: %w", errStrictProfile, err)
	}

	return requireStrictHost(runtime.GOOS)
}

// requireStrictHost refuses the strict gate off Linux before forge-ci is built:
// its Buildah, /proc and native-container rows cannot produce evidence there.
func requireStrictHost(goos string) error {
	if goos != "linux" {
		return fmt.Errorf("%w: strict profile is the Linux compatibility gate and cannot run on %s; "+
			"run it on a native Linux host of the target architecture, or use `just test` for the local profile",
			errStrictProfile, goos)
	}

	return nil
}

func TestRequireStrictHost_RefusesNonLinux(t *testing.T) {
	t.Parallel()

	if err := requireStrictHost("linux"); err != nil {
		t.Fatalf("linux strict host refused: %v", err)
	}
	for _, goos := range []string{"darwin", "freebsd", "windows"} {
		err := requireStrictHost(goos)
		if !errors.Is(err, errStrictProfile) || !strings.Contains(err.Error(), "native Linux host") {
			t.Errorf("strict host %s = %v, want the actionable Linux-host refusal", goos, err)
		}
	}
}

// TestStrictProfile_RejectsAnUnrecognisedProfileValue pins the switch that
// turns strict enforcement on, in all three of its states.
//
// The dangerous one is the middle: an unrecognised value must be an ERROR, not
// a silent fall-through to "no profile". CI sets this variable to opt in to the
// whole strict contract — no skips, the egress audit and the
// no-test-selection rule — so a typo that quietly
// disabled all of it would leave a green run that proved none of the things the
// run exists to prove, and nothing in the output would say so.
//
// The empty case is equally load-bearing in the other direction: a local `go
// test` must NOT be forced through the strict contract, or the suite becomes
// unrunnable off a CI runner.
func TestStrictProfile_RejectsAnUnrecognisedProfileValue(t *testing.T) {
	for _, tc := range []struct {
		name    string
		value   string
		wantErr bool
	}{
		{"unset means no enforcement", "", false},

		// Near misses. Each is a plausible typo, and each must fail loudly
		// rather than silently opting out.
		{"wrong case", "Strict", true},
		{"truncated", "stric", true},
		{"padded with a stray character", "strict1", true},
		{"an unrelated word", "off", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(blackboxProfileEnv, tc.value)

			// No selection flags, and a refused value returns before the
			// egress audit: this isolates the profile-value decision.
			err := preflightProfileArgs(nil)

			if !tc.wantErr {
				if err != nil {
					t.Errorf("profile %q must not enforce anything, got: %v", tc.value, err)
				}

				return
			}

			if err == nil {
				t.Fatalf("profile %q was accepted; a mistyped profile silently disables the whole strict contract", tc.value)
			}

			// The message has to name the value it will accept, or an operator
			// staring at a typo has nothing to compare against.
			if !strings.Contains(err.Error(), strictProfileName) {
				t.Errorf("refusal does not name the accepted value %q: %v", strictProfileName, err)
			}
		})
	}
}

func rejectStrictTestSelection(args []string) error {
	selectionFlags := map[string]struct{}{
		"bench": {},
		"fuzz":  {},
		"list":  {},
		"run":   {},
		"short": {},
		"skip":  {},
	}

	for i, arg := range args {
		name, value, hasValue := strings.Cut(arg, "=")
		name = strings.TrimLeft(name, "-")
		name = strings.TrimPrefix(name, "test.")
		if !hasValue && i+1 < len(args) {
			value = args[i+1]
		}
		// -count=0 runs no test at all, which passes like an empty selection.
		if _, selected := selectionFlags[name]; selected || name == "count" && value == "0" {
			return fmt.Errorf("%w: strict profile forbids test-selection flag %q; run the complete package", errStrictProfile, arg)
		}
	}

	return nil
}

// TestRejectStrictTestSelection_CatchesAllFlagForms drives the strict
// preflight itself, so it pins both the flag parser and that the preflight
// consults it: a filtered strict run must never pass as the gate.
func TestRejectStrictTestSelection_CatchesAllFlagForms(t *testing.T) {
	t.Setenv(blackboxProfileEnv, strictProfileName)

	for _, arg := range []string{
		"-run=TestOne",
		"-test.run=TestOne",
		"-skip=Slow",
		"-test.skip=Slow",
		"-list=Test",
		"-bench=.",
		"-fuzz=FuzzInput",
		"-short",
		"-test.count=0",
		"-count=0",
	} {
		err := preflightProfileArgs([]string{arg})
		if !errors.Is(err, errStrictProfile) || !strings.Contains(err.Error(), "forbids test-selection flag") {
			t.Errorf("strict preflight of %q = %v, want the selection refusal", arg, err)
		}
	}

	if err := preflightProfileArgs([]string{"-test.count", "0"}); !errors.Is(err, errStrictProfile) {
		t.Errorf("strict preflight of a separate count 0 = %v, want the selection refusal", err)
	}

	if err := rejectStrictTestSelection([]string{"-test.v", "-test.count=1", "-test.timeout=60m"}); err != nil {
		t.Fatalf("non-selecting test flags rejected: %v", err)
	}
}
