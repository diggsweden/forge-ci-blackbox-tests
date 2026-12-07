// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
// SPDX-License-Identifier: EUPL-1.2 OR GPL-3.0-or-later

//go:build blackbox

package blackbox

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"
)

func repositoryFlowJSON(t *testing.T, opts runOpts, args ...string) map[string]string {
	t.Helper()

	stdout, stderr, code := run(t, opts, append([]string{"--runner", "local", "--format", "json"}, args...)...)
	if code != 0 {
		t.Fatalf("%v: exit=%d stderr=%s", args, code, stderr)
	}

	var result map[string]string
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("JSON output %q: %v", stdout, err)
	}

	return result
}

func repositoryFlowContext(forge, repository, namespace string) map[string]string {
	values := map[string]string{"CONTAINER_NAME": "Worker"}
	if forge == "gitlab" {
		values["GITLAB_CI"], values["CI_SERVER_URL"] = "true", "https://forge.invalid"
		values["CI_PROJECT_PATH"], values["CI_PROJECT_NAMESPACE"] = repository, namespace
		values["CI_PROJECT_URL"] = "https://forge.invalid/" + repository
		values["CI_COMMIT_SHA"], values["CI_COMMIT_REF_NAME"] = strings.Repeat("b", 40), "main"
		values["CI_COMMIT_BRANCH"], values["CI_PIPELINE_SOURCE"] = "main", "push"

		return values
	}

	prefix := "GITHUB_"
	values["GITHUB_ACTIONS"] = "true"
	if forge == "forgejo" {
		prefix = "FORGEJO_"
		values["FORGEJO_ACTIONS"] = "true"
		values["GITHUB_REPOSITORY"], values["GITHUB_REPOSITORY_OWNER"] = "Wrong/Alias", "Wrong"
	}
	values[prefix+"REPOSITORY"], values[prefix+"REPOSITORY_OWNER"] = repository, namespace
	values[prefix+"SERVER_URL"] = "https://forge.invalid"
	values[prefix+"SHA"], values[prefix+"REF_NAME"] = strings.Repeat("b", 40), "main"
	values[prefix+"REF_TYPE"], values[prefix+"EVENT_NAME"] = "branch", "push"

	return values
}

func TestFlow_RepositoryContextThroughNamespace(t *testing.T) {
	t.Parallel()

	// foreign is the refusal under another owner: a rule failure, or a
	// configuration error where the mapping cannot sit under that owner.
	for _, tc := range []struct {
		forge, repository, namespace, imagePath, mapping string
		foreign                                          int
	}{
		{"github", "MixedOrg/My.Repo", "MixedOrg", "mixedorg/my.repo/worker", "", exitValidation},
		{"forgejo", "MixedOrg/App__Tools--CLI", "MixedOrg", "mixedorg/app__tools--cli/worker", "", exitValidation},
		{"gitlab", "Group/Sub-Group/My_Repo.v2", "Group/Sub-Group", "group/sub-group/my_repo.v2/worker", "", exitValidation},
		{"github", "MixedOrg/.github", "MixedOrg", "mixedorg/github-config", "mixedorg/github-config", exitConfig},
	} {
		t.Run(tc.forge+"/"+tc.repository, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(registry.New())
			defer server.Close()

			host := server.Listener.Addr().String()
			opts := runOpts{dir: t.TempDir(), env: repositoryFlowContext(tc.forge, tc.repository, tc.namespace)}
			args := []string{"container", "ref", "resolve", "--registry", host}
			if tc.mapping != "" {
				args = append(args, "--image-name", host+"/"+tc.mapping)
			}
			image := repositoryFlowJSON(t, opts, args...)["name"]
			if image != host+"/"+tc.imagePath {
				t.Fatalf("image=%q, want %s/%s", image, host, tc.imagePath)
			}

			// The image is accepted under its own owner and refused under a
			// foreign one, on the registry it is pushed to.
			for owner, want := range map[string]int{tc.namespace: 0, "ForeignOrg": tc.foreign} {
				args = []string{"container", "validate", "namespace", "--image-name", image,
					"--repository", tc.repository, "--registry", host, "--required-namespace", owner}
				if tc.mapping != "" {
					args = append(args, "--expected-image-repository", host+"/"+tc.mapping)
				}
				if _, stderr, code := run(t, opts, args...); code != want {
					t.Fatalf("namespace %s: exit=%d, want %d; stderr=%s", owner, code, want, stderr)
				}
			}
		})
	}
}
