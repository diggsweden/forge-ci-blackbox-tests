// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
// SPDX-License-Identifier: EUPL-1.2 OR GPL-3.0-or-later

//go:build blackbox

package blackbox

import (
	"fmt"
	"testing"
)

// A native API must receive the job token for identity verification. Return a
// job with no project so even the positive routing control cannot publish.
func TestGitLabForgePackages_JobTokenStaysAtIssuer(t *testing.T) {
	t.Parallel()
	for _, same := range []bool{false, true} {
		t.Run(fmt.Sprintf("same-server=%t", same), func(t *testing.T) {
			requests := make(chan checkoutMetadataRequest, 4)
			native := checkoutMetadataServer(t, "issuer", requests)
			foreign := checkoutMetadataServer(t, "foreign", requests)
			api := foreign.URL
			if same {
				api = native.URL
			}
			env := map[string]string{"GITLAB_CI": "true", "CI_SERVER_URL": native.URL, "CI_API_V4_URL": api + "/api/v4", "CI_PROJECT_ID": "42", "CI_PROJECT_PATH": "org/app", "CI_JOB_TOKEN": "job-canary", "PATH": t.TempDir()}
			_, stderr, code := run(t, runOpts{dir: t.TempDir(), env: env}, "--provider", "gitlab", "--runner", "local", "publish", "forge-packages", "deploy", "--project-type", "npm")
			if !same {
				if code != exitConfig || len(requests) != 0 {
					t.Fatalf("foreign API: exit=%d requests=%d: %s", code, len(requests), stderr)
				}

				return
			}
			if code != exitDataErr || len(requests) != 1 {
				t.Fatalf("issuer job check: exit=%d requests=%d: %s", code, len(requests), stderr)
			}
			if got := <-requests; got != (checkoutMetadataRequest{server: "issuer", uri: "/api/v4/job", jobToken: "job-canary"}) {
				t.Fatalf("unexpected job request: %+v", got)
			}
		})
	}
}
