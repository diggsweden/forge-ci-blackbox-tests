// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
// SPDX-License-Identifier: EUPL-1.2 OR GPL-3.0-or-later

//go:build blackbox

package blackbox

import (
	"archive/tar"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
)

type privateInputRegistry struct {
	server *httptest.Server
	repo   string
	reads  atomic.Int32
	writes atomic.Int32
	denied atomic.Bool
}

func newPrivateInputRegistry(t *testing.T) *privateInputRegistry {
	t.Helper()
	fixture := &privateInputRegistry{}
	store := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	fixture.server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		user, password, _ := request.BasicAuth()
		if user != "selected" || password != "fixture" {
			response.Header().Set("WWW-Authenticate", `Basic realm="fixture"`)
			response.WriteHeader(http.StatusUnauthorized)

			return
		}
		if fixture.denied.Load() {
			response.WriteHeader(http.StatusForbidden)

			return
		}
		if request.Method == http.MethodGet || request.Method == http.MethodHead {
			fixture.reads.Add(1)
		} else {
			fixture.writes.Add(1)
		}
		store.ServeHTTP(response, request)
	}))
	t.Cleanup(fixture.server.Close)
	fixture.repo = strings.TrimPrefix(fixture.server.URL, "http://") + "/owner/base"

	return fixture
}

func (fixture *privateInputRegistry) authFile(t *testing.T, password string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth.json")
	body := fmt.Sprintf(`{"auths":{%q:{"username":"selected","password":%q}}}`, strings.Split(fixture.repo, "/")[0], password)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func (fixture *privateInputRegistry) seed(t *testing.T, tag, revision string) string {
	t.Helper()
	image, err := mutate.ConfigFile(empty.Image, &v1.ConfigFile{
		OS: "linux", Architecture: runtime.GOARCH,
		Config: v1.Config{Labels: map[string]string{"org.opencontainers.image.revision": revision, "org.example.input": "reviewed"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = crane.Push(image, fixture.repo+":"+tag, crane.WithContext(t.Context()), crane.Insecure,
		crane.WithAuth(&authn.Basic{Username: "selected", Password: "fixture"})); err != nil {
		t.Fatal(err)
	}
	digest, err := image.Digest()
	if err != nil {
		t.Fatal(err)
	}

	return fixture.repo + "@" + digest.String()
}

// preparedPlan writes the plan `release-images plan` admits for one native
// image on a digest-pinned private parent, and returns the arguments that bind
// the fetch and build jobs to it.
func preparedPlan(t *testing.T, dir string, fixture *privateInputRegistry, parent string) []string {
	t.Helper()

	body, err := json.Marshal(map[string]any{
		"images": []map[string]any{{
			"name": "base", "image-repository": fixture.repo, "candidate-tag": "staging-v1.2.3",
			"final-tag-name": "v1.2.3", "archs": runtime.GOARCH,
		}},
		"builds": []map[string]any{{
			"name": "base", "arch": runtime.GOARCH, "platform": "linux/" + runtime.GOARCH,
			"container-file": "Containerfile", "context": ".", "image-repository": fixture.repo,
			"candidate-tag": "staging-v1.2.3", "final-tag-name": "v1.2.3",
			"build-args": "BASE_IMAGE=" + parent, "registry-inputs": map[string]string{"BASE_IMAGE": parent},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, stderr, code := run(t, runOpts{dir: dir}, "container", "release-images", "plan",
		"--image-plan-json", string(body), "--image-repository", fixture.repo, "--release-tag", "v1.2.3",
		"--registry-username", "selected", "--output", "plan.json"); code != 0 {
		t.Fatalf("plan: exit=%d %s", code, stderr)
	}

	return []string{
		"--plan", "plan.json", "--arch", runtime.GOARCH, "--image-repository", fixture.repo,
		"--release-tag", "v1.2.3", "--release-sha", strings.Repeat("a", 40),
		"--server-url", "https://forge.example", "--repository", "owner/app", "--inputs-dir", "inputs",
	}
}

func fetchInputsArgs(planArgs []string, extra ...string) []string {
	return slices.Concat([]string{"container", "release-images", "fetch-inputs"}, planArgs, extra)
}

// Fetch real authenticated OCI bytes, then close the registry. The planned build
// must succeed from them without credentials. Changed bindings or bytes must
// fail before staging output, never fall back to the registry.
func TestPreparedInputs_OfflineBuildAndTamperRefusal(t *testing.T) {
	fixture := newPrivateInputRegistry(t)
	parent := fixture.seed(t, "parent", strings.Repeat("a", 40))
	auth := fixture.authFile(t, "fixture")
	root := t.TempDir()
	planArgs := preparedPlan(t, root, fixture, parent)
	writes := fixture.writes.Load()
	if _, stderr, code := run(t, runOpts{dir: root}, fetchInputsArgs(planArgs, "--auth-file", auth)...); code != 0 {
		t.Fatalf("fetch: exit=%d %s", code, stderr)
	}
	if fixture.writes.Load() != writes {
		t.Fatal("input fetch mutated the registry")
	}
	fixture.server.Close()

	if err := os.Mkdir(filepath.Join(root, "source"), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		"Containerfile": "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\nCOPY payload /payload\n",
		"payload":       "offline-parent-build\n",
	} {
		if err := os.WriteFile(filepath.Join(root, "source", path), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := slices.Concat([]string{"container", "release-images", "build"}, planArgs, []string{
		"--created", "2026-11-06T00:00:00Z", "--source-dir", "source", "--metadata-dir", "staged",
	})
	arch := "base-arch-" + runtime.GOARCH
	metadata := func(dir string) string {
		return filepath.Join(dir, "staged", arch, "base-"+runtime.GOARCH+".json")
	}

	for _, mode := range []string{"source", "platform", "parent", "manifest", "blob"} {
		t.Run(mode, func(t *testing.T) {
			dir := copyTree(t, root)
			inputs := filepath.Join(dir, "inputs", arch)
			switch mode {
			case "source", "platform", "parent":
				path := filepath.Join(inputs, "inputs.json")
				var record map[string]any
				if err := json.Unmarshal([]byte(readFile(t, path)), &record); err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "source":
					record["sourceSHA"] = strings.Repeat("b", 40)
				case "platform":
					record["arch"] = "foreign"
				case "parent":
					record["parents"] = map[string]string{"BASE_IMAGE": fixture.repo + "@sha256:" + strings.Repeat("b", 64)}
				}
				body, err := json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(path, body, 0o600); err != nil {
					t.Fatal(err)
				}
			case "manifest":
				if err := os.WriteFile(filepath.Join(inputs, "BASE_IMAGE", "forge-ci-source-manifest.json"), []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "blob":
				paths, err := filepath.Glob(filepath.Join(inputs, "BASE_IMAGE", "blobs", "sha256", "*"))
				if err != nil || len(paths) == 0 {
					t.Fatal("missing OCI blobs", err)
				}
				if err = os.WriteFile(paths[0], []byte("tampered"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, stderr, code := run(t, runOpts{dir: dir}, args...)
			if code != exitValidation || fileExists(metadata(dir)) {
				t.Fatalf("accepted tampered %s: exit=%d %s", mode, code, stderr)
			}
		})
	}

	// The real native builder, with the registry gone, from the untouched inputs.
	t.Run("verified", func(t *testing.T) {
		requireTool(t, "buildah")
		env := map[string]string{"CONTAINERS_STORAGE_CONF": buildahStorageConf(t)}
		if _, stderr, code := run(t, runOpts{dir: root, env: env}, args...); code != 0 || !fileExists(metadata(root)) {
			t.Fatalf("offline build: exit=%d %s", code, stderr)
		}
		if got := layoutFile(t, filepath.Join(root, "staged", arch, "layout"), "payload"); got != "offline-parent-build\n" {
			t.Fatalf("offline output payload = %q", got)
		}
	})
}

// fetch-inputs is the one step holding a registry credential. It must use the
// selected one only, never rescue a refusal with a valid ambient credential,
// and record no inputs for a parent it could not fetch.
func TestPreparedInputs_FetchUsesOnlyTheSelectedCredential(t *testing.T) {
	fixture := newPrivateInputRegistry(t)
	parent := fixture.seed(t, "parent", strings.Repeat("a", 40))
	valid := fixture.authFile(t, "fixture")
	invalid := fixture.authFile(t, "wrong")
	ambient := filepath.Dir(valid)
	if err := os.WriteFile(filepath.Join(ambient, "config.json"), []byte(readFile(t, valid)), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"DOCKER_CONFIG": ambient, "REGISTRY_AUTH_FILE": valid}
	writes := fixture.writes.Load()
	for _, tc := range []struct {
		name, parent, auth string
		denied             bool
		want               int
	}{
		{name: "verified", parent: parent, auth: valid},
		{name: "bad-auth", parent: parent, auth: invalid, want: exitNoPerm},
		{name: "missing-auth", parent: parent, auth: filepath.Join(ambient, "missing.json"), want: exitNoInput},
		{name: "no-ambient-credential", parent: parent, want: exitNoPerm},
		{name: "absent", parent: fixture.repo + "@sha256:" + strings.Repeat("0", 64), auth: valid, want: exitNoInput},
		{name: "denied", parent: parent, auth: valid, denied: true, want: exitNoPerm},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			fixture.denied.Store(false)
			planArgs := preparedPlan(t, dir, fixture, tc.parent)
			fixture.denied.Store(tc.denied)
			args := fetchInputsArgs(planArgs)
			if tc.auth != "" {
				args = append(args, "--auth-file", tc.auth)
			}
			_, stderr, code := run(t, runOpts{dir: dir, env: env}, args...)
			record := filepath.Join(dir, "inputs", "base-arch-"+runtime.GOARCH, "inputs.json")
			if code != tc.want || fileExists(record) != (tc.want == 0) {
				t.Fatalf("fetch %s: exit=%d want=%d record=%t %s", tc.name, code, tc.want, fileExists(record), stderr)
			}
		})
	}
	if fixture.writes.Load() != writes {
		t.Fatal("input fetch mutated the registry")
	}
}

// layoutFile reads one file from the flattened filesystem of the single image
// in an OCI layout directory.
func layoutFile(t *testing.T, dir, name string) string {
	t.Helper()

	index, err := layout.ImageIndexFromPath(dir)
	if err != nil {
		t.Fatalf("read layout %s: %v", dir, err)
	}

	manifest, err := index.IndexManifest()
	if err != nil || len(manifest.Manifests) != 1 {
		t.Fatalf("layout %s: want one image, got %v (%v)", dir, manifest, err)
	}

	img, err := index.Image(manifest.Manifests[0].Digest)
	if err != nil {
		t.Fatal(err)
	}

	flat := mutate.Extract(img)
	defer func() { _ = flat.Close() }()

	files := tar.NewReader(flat)
	for {
		header, err := files.Next()
		if err != nil {
			t.Fatalf("layout %s has no %s: %v", dir, name, err)
		}

		// Layers spell the same file "payload", "./payload" or "/payload".
		if path.Clean("/"+header.Name) == "/"+name {
			body, err := io.ReadAll(files)
			if err != nil {
				t.Fatal(err)
			}

			return string(body)
		}
	}
}
