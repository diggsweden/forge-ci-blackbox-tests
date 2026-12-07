// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
// SPDX-License-Identifier: EUPL-1.2 OR GPL-3.0-or-later

//go:build blackbox

package blackbox

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// TestArtifactDownloadContext_RefusesBuildOutputWithoutContent assembles an
// image context from a Maven producer upload served by a fake GitHub artifact
// API. A truncated upload, an empty JAR beside its POM, must stop the image
// before it is built around nothing.
func TestArtifactDownloadContext_RefusesBuildOutputWithoutContent(t *testing.T) {
	t.Parallel()

	for _, scenario := range []struct {
		name    string
		jar     string
		refused bool
	}{
		{name: "jar with content", jar: "jar bytes"},
		{name: "empty jar", refused: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()

			upload := zipOf(t, map[string]string{"pom.xml": "<project/>", "target/app.jar": scenario.jar})
			server := fakeGitHubArtifacts(t, "server-maven-build-artifacts", upload)
			work := t.TempDir()
			context, outputs := filepath.Join(work, "context"), filepath.Join(work, "github-output")

			_, stderr, code := run(t, runOpts{dir: work, env: map[string]string{
				"FORGE_CI_PROVIDER": "github",
				"GITHUB_ACTIONS":    "true",
				"GITHUB_OUTPUT":     outputs,
				"GITHUB_SERVER_URL": server.URL,
				"GITHUB_API_URL":    server.URL + "/api/v3",
				"GITHUB_TOKEN":      "synthetic-artifact-token",
				"GITHUB_REPOSITORY": "owner/app",
				"GITHUB_RUN_ID":     "1",
			}}, "artifact", "download",
				"--context-inputs-json", `[{"name":"server-maven-build-artifacts","type":"maven","directory":"java/server"}]`,
				"--dir", context)

			if !scenario.refused {
				if code != 0 {
					t.Fatalf("exit %d\nstderr: %s", code, stderr)
				}

				written, err := os.ReadFile(outputs)
				if err != nil {
					t.Fatalf("read step outputs: %v", err)
				}

				assertContains(t, "jar with content", string(written), "context-digest=")

				return
			}

			if code != exitValidation {
				t.Fatalf("exit %d, want %d (validation)\nstderr: %s", code, exitValidation, stderr)
			}

			assertContains(t, "empty jar", stderr, "server-maven-build-artifacts")

			// The destination may exist, but nothing is installed in it.
			if entries, err := os.ReadDir(context); err == nil && len(entries) > 0 {
				t.Errorf("a refused producer installed an image context: %v", entries)
			}
		})
	}
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()

	var body bytes.Buffer

	archive := zip.NewWriter(&body)
	for name, content := range files {
		entry, err := archive.Create(name)
		if err != nil {
			t.Fatal(err)
		}

		if _, err = entry.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}

	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}

	return body.Bytes()
}

// fakeGitHubArtifacts serves one run artifact the way GitHub does: listed on
// the run, then an absolute redirect to the archive.
func fakeGitHubArtifacts(t *testing.T, name string, archive []byte) *httptest.Server {
	t.Helper()

	var server *httptest.Server

	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v3/repos/owner/app/actions/runs/1/artifacts":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 1,
				"artifacts":   []map[string]any{{"id": 7, "name": name}},
			})
		case "/api/v3/repos/owner/app/actions/artifacts/7/zip":
			http.Redirect(w, r, server.URL+"/blob/7.zip", http.StatusFound)
		case "/blob/7.zip":
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	return server
}
