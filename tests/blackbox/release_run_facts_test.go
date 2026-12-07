// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
// SPDX-License-Identifier: EUPL-1.2 OR GPL-3.0-or-later

//go:build blackbox

// Run facts: every command resolves the repository and server it acts for
// once. On a runner only the names that runner injects for its own run
// count; the bare REPOSITORY, CI_REPO, FORGEJO_REPO and FORGEJO_SERVER and
// another forge's names select nothing there, and the runner's token goes
// only to the runner's own server. Acting on another forge from a runner takes
// --server-url. Off a runner the forge's own names and the bare ones apply,
// never another forge's server.
// `release asset-retention` is the probe: a read-only forge API call that
// takes its repository and server from the run facts.

package blackbox

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type runFactsRequest struct {
	path, authorization, privateToken, jobToken string
}

// credential is the token a request carried, in whichever header its forge
// uses: Authorization ("Bearer x", "token x"), PRIVATE-TOKEN or JOB-TOKEN.
func (r runFactsRequest) credential() string {
	if _, token, ok := strings.Cut(r.authorization, " "); ok {
		return token
	}

	return r.privateToken + r.jobToken
}

// runFactsForge is a recording forge API. Like a real forge it refuses a
// request without the expected token (401) and a repository it does not
// host (404); a hostile one is any server the command must not reach.
type runFactsForge struct {
	*httptest.Server

	mu       sync.Mutex
	requests []runFactsRequest
}

func newRunFactsForge(t *testing.T, repository, token string) *runFactsForge {
	t.Helper()

	forge := &runFactsForge{}
	forge.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forge.mu.Lock()
		request := runFactsRequest{r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("PRIVATE-TOKEN"), r.Header.Get("JOB-TOKEN")}
		forge.requests = append(forge.requests, request)
		forge.mu.Unlock()

		switch {
		case token == "" || request.credential() != token:
			http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		case !strings.Contains(r.URL.Path, "/"+repository+"/releases"):
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("[]"))
		}
	}))
	t.Cleanup(forge.Close)

	return forge
}

func (f *runFactsForge) seen() []runFactsRequest {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]runFactsRequest(nil), f.requests...)
}

func TestRunFacts_ARunnerActsForItsOwnRepositoryAndServer(t *testing.T) {
	t.Parallel()

	const (
		repository  = "owner/app"
		runnerToken = "runner-canary"
	)

	for _, tc := range []struct {
		name, api string
		env       func(native, hostile string) map[string]string
	}{
		{
			name: "github runner", api: "/api/v3/repos/",
			env: func(native, hostile string) map[string]string {
				return map[string]string{
					"GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": native, "GITHUB_API_URL": native + "/api/v3",
					"GITHUB_REPOSITORY": repository, "GITHUB_REPOSITORY_OWNER": "owner", "GITHUB_TOKEN": runnerToken,
					// Another forge's names select nothing on a GitHub runner.
					"FORGEJO_SERVER_URL": hostile, "FORGEJO_REPOSITORY": "evil/forgejo",
					"CI_SERVER_URL": hostile, "CI_PROJECT_PATH": "evil/gitlab",
				}
			},
		},
		{
			name: "forgejo runner", api: "/api/v1/repos/",
			env: func(native, hostile string) map[string]string {
				return map[string]string{
					"GITHUB_ACTIONS": "true", "FORGEJO_ACTIONS": "true",
					"FORGEJO_SERVER_URL": native, "FORGEJO_REPOSITORY": repository, "FORGEJO_TOKEN": runnerToken,
					// The GITHUB_* aliases a Forgejo runner sets for its own run.
					"GITHUB_SERVER_URL": native, "GITHUB_REPOSITORY": repository, "GITHUB_TOKEN": runnerToken,
					"CI_SERVER_URL": hostile, "CI_PROJECT_PATH": "evil/gitlab",
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			native := newRunFactsForge(t, repository, runnerToken)
			hostile := newRunFactsForge(t, repository, "")

			env := tc.env(native.URL, hostile.URL)
			// The bare names apply only off a runner.
			for name, value := range map[string]string{
				"REPOSITORY": "evil/bare", "CI_REPO": "evil/ci-repo", "FORGEJO_REPO": "evil/forgejo-repo",
				"REPOSITORY_OWNER": "evil", "FORGEJO_SERVER": hostile.URL,
			} {
				env[name] = value
			}

			stdout, stderr, code := run(t, runOpts{dir: t.TempDir(), env: env}, "release", "asset-retention", "--keep", "1")
			if code != 0 {
				t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
			}

			assertContains(t, "acts for the runner's repository", stdout+stderr, repository+":")

			if got := hostile.seen(); len(got) != 0 {
				t.Errorf("the hostile server was reached: %+v", got)
			}

			got := native.seen()
			if len(got) == 0 {
				t.Fatal("the runner's own server was never asked")
			}

			for _, request := range got {
				if !strings.HasPrefix(request.path, tc.api+repository+"/") {
					t.Errorf("request for %s, want the runner's repository %s", request.path, repository)
				}

				if request.credential() != runnerToken {
					t.Errorf("request %s carried %q, want the runner token", request.path, request.credential())
				}
			}

			if strings.Contains(stdout+stderr, runnerToken) {
				t.Errorf("the runner token was echoed:\nstdout: %s\nstderr: %s", stdout, stderr)
			}
		})
	}
}

// TestRunFacts_OffARunnerTheBareNamesApply is the control for the rows
// above: off a runner the bare names do select the repository and server,
// so their being ignored on a runner is the resolution, not a dead name.
func TestRunFacts_OffARunnerTheBareNamesApply(t *testing.T) {
	t.Parallel()

	const (
		repository = "owner/app"
		token      = "operator-canary"
	)

	native := newRunFactsForge(t, repository, token)

	stdout, stderr, code := run(t, runOpts{dir: t.TempDir(), env: map[string]string{
		"FORGE_CI_PROVIDER": "forgejo", "REPOSITORY": repository, "FORGEJO_SERVER": native.URL, "FORGEJO_TOKEN": token,
	}}, "release", "asset-retention", "--keep", "1")
	if code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}

	got := native.seen()
	if len(got) == 0 || !strings.HasPrefix(got[0].path, "/api/v1/repos/"+repository+"/") {
		t.Fatalf("off a runner the bare names were not used: %+v", got)
	}
}

// runFactsGitHubRunner is a GitHub runner's own environment for owner/app at
// server, with its injected token.
func runFactsGitHubRunner(server, token string) map[string]string {
	return map[string]string{
		"GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": server, "GITHUB_API_URL": server + "/api/v3",
		"GITHUB_REPOSITORY": "owner/app", "GITHUB_REPOSITORY_OWNER": "owner", "GITHUB_TOKEN": token,
	}
}

// TestRunFacts_AnotherForgeFromARunnerTakesItsServer: on a GitHub runner,
// --provider forgejo or gitlab names no server of that forge, so without
// --server-url the command is refused before any request. With one, it goes
// only there, with the operator's token and never the runner's.
func TestRunFacts_AnotherForgeFromARunnerTakesItsServer(t *testing.T) {
	t.Parallel()

	const (
		runnerToken   = "runner-canary"
		operatorToken = "operator-canary"
	)

	for _, tc := range []struct {
		provider, tokenVariable, api string
	}{
		{"forgejo", "FORGEJO_TOKEN", "/api/v1/repos/owner/app/"},
		{"gitlab", "GITLAB_TOKEN", "/api/v4/projects/owner/app/"},
	} {
		t.Run(tc.provider+"/without --server-url", func(t *testing.T) {
			t.Parallel()

			native := newRunFactsForge(t, "owner/app", runnerToken)
			env := runFactsGitHubRunner(native.URL, runnerToken)
			env[tc.tokenVariable] = operatorToken

			_, stderr, code := run(t, runOpts{dir: t.TempDir(), env: env},
				"--provider", tc.provider, "--repository", "owner/app", "release", "asset-retention", "--keep", "1")
			if code != exitUsage {
				t.Fatalf("exit %d, want %d\nstderr: %s", code, exitUsage, stderr)
			}

			assertContains(t, "asks for the server", stderr, "takes the global --server-url")

			if got := native.seen(); len(got) != 0 {
				t.Errorf("a refused run reached the runner's server: %+v", got)
			}
		})

		t.Run(tc.provider+"/with --server-url", func(t *testing.T) {
			t.Parallel()

			native := newRunFactsForge(t, "owner/app", runnerToken)
			target := newRunFactsForge(t, "owner/app", operatorToken)
			env := runFactsGitHubRunner(native.URL, runnerToken)
			env[tc.tokenVariable] = operatorToken

			stdout, stderr, code := run(t, runOpts{dir: t.TempDir(), env: env},
				"--provider", tc.provider, "--server-url", target.URL, "--repository", "owner/app",
				"release", "asset-retention", "--keep", "1")
			if code != 0 {
				t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
			}

			if got := native.seen(); len(got) != 0 {
				t.Errorf("the runner's server was reached: %+v", got)
			}

			got := target.seen()
			if len(got) == 0 {
				t.Fatal("the named server was never asked")
			}

			for _, request := range got {
				if !strings.HasPrefix(request.path, tc.api) {
					t.Errorf("request for %s, want under %s", request.path, tc.api)
				}

				if request.credential() != operatorToken {
					t.Errorf("request %s carried %q, want the operator's token and never the runner's", request.path, request.credential())
				}
			}
		})
	}
}

// TestRunFacts_OffARunnerAnotherForgesServerSelectsNothing: off a runner, a
// GitLab server variable does not move a GitHub command; it acts on GitHub's
// own server name and sends nothing to the GitLab host.
func TestRunFacts_OffARunnerAnotherForgesServerSelectsNothing(t *testing.T) {
	t.Parallel()

	const token = "operator-canary"

	github := newRunFactsForge(t, "owner/app", token)
	gitlab := newRunFactsForge(t, "owner/app", "")

	stdout, stderr, code := run(t, runOpts{dir: t.TempDir(), env: map[string]string{
		"CI_SERVER_URL": gitlab.URL, "CI_PROJECT_PATH": "evil/gitlab",
		"GITHUB_SERVER_URL": github.URL, "GITHUB_API_URL": github.URL + "/api/v3",
		"GITHUB_TOKEN": token, "REPOSITORY": "owner/app",
	}}, "--provider", "github", "release", "asset-retention", "--keep", "1")
	if code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}

	if got := gitlab.seen(); len(got) != 0 {
		t.Errorf("the GitLab host was reached: %+v", got)
	}

	if got := github.seen(); len(got) == 0 || !strings.HasPrefix(got[0].path, "/api/v3/repos/owner/app/") {
		t.Errorf("the GitHub server was not asked for owner/app: %+v", got)
	}
}
