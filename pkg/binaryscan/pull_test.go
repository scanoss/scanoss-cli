// SPDX-License-Identifier: MIT
/*
 * Copyright (c) 2026, SCANOSS
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

package binaryscan

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// startRegistry serves an empty in-process registry and returns its host:port. Loopback
// registries are reached over plain HTTP. DOCKER_CONFIG points at an empty directory, so the
// default keychain holds no credentials: every pull is anonymous unless a test says otherwise.
func startRegistry(t *testing.T, wrap func(http.Handler) http.Handler) string {
	t.Helper()
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	var h http.Handler = registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	if wrap != nil {
		h = wrap(h)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

// layer is one gzip tar layer holding the files; a nil value is a whiteout entry.
func layer(t *testing.T, files map[string][]byte) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, data := range files {
		hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(data)), Typeflag: tar.TypeReg}
		if data == nil {
			hdr = &tar.Header{Name: filepath.ToSlash(filepath.Join(filepath.Dir(name), ".wh."+filepath.Base(name))), Mode: 0o644, Typeflag: tar.TypeReg}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil })
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// image builds an image for the platform from the layers, base first.
func image(t *testing.T, platform string, layers ...v1.Layer) v1.Image {
	t.Helper()
	img, err := mutate.AppendLayers(empty.Image, layers...)
	if err != nil {
		t.Fatal(err)
	}
	p, err := v1.ParsePlatform(platform)
	if err != nil {
		t.Fatal(err)
	}
	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cf.OS, cf.Architecture, cf.Variant = p.OS, p.Architecture, p.Variant
	img, err = mutate.ConfigFile(img, cf)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func push(t *testing.T, ref string, img v1.Image, opts ...remote.Option) v1.Hash {
	t.Helper()
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(r, img, opts...); err != nil {
		t.Fatal(err)
	}
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// pushIndex pushes a multi-platform index of the images, keyed by platform.
func pushIndex(t *testing.T, ref string, images map[string]v1.Image) {
	t.Helper()
	var idx v1.ImageIndex = empty.Index
	for platform, img := range images {
		p, err := v1.ParsePlatform(platform)
		if err != nil {
			t.Fatal(err)
		}
		idx = mutate.AppendManifests(idx, mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: p}})
	}
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(r, idx); err != nil {
		t.Fatal(err)
	}
}

func ids(col *Collection) []string {
	out := []string{}
	for _, a := range col.Artifacts {
		out = append(out, a.ID)
	}
	return out
}

func wantIDs(t *testing.T, col *Collection, want ...string) {
	t.Helper()
	if got := ids(col); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("artifacts = %v, want %v", got, want)
	}
}

// The final filesystem of a pulled image is scanned as a tarball's is: layers in order,
// whiteouts applied, non-ELF files skipped.
func TestCollectInputPullsByTagAndDigest(t *testing.T) {
	tiny := tinyELF(t)
	host := startRegistry(t, nil)
	img := image(t, "linux/amd64",
		layer(t, map[string][]byte{"usr/bin/tiny": tiny, "usr/bin/gone": tiny, "etc/os-release": []byte("ID=test\n")}),
		layer(t, map[string][]byte{"usr/bin/gone": nil, "usr/local/bin/tiny2": tiny}),
	)
	digest := push(t, host+"/team/app:1.0", img)

	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)

	for _, tc := range []struct{ input, label string }{
		{host + "/team/app:1.0", "app:1.0"},
		{host + "/team/app@" + digest.String(), "app@" + digest.String()},
		{"docker://" + host + "/team/app:1.0", "app:1.0"},
		{"oci://" + host + "/team/app@" + digest.String(), "app@" + digest.String()},
	} {
		t.Run(tc.input, func(t *testing.T) {
			col, label, err := CollectInput(context.Background(), tc.input, PullOptions{})
			if err != nil {
				t.Fatal(err)
			}
			wantIDs(t, col, "usr/bin/tiny", "usr/local/bin/tiny2")
			if col.Skipped != 1 {
				t.Fatalf("skipped = %d, want 1 (etc/os-release)", col.Skipped)
			}
			if label != tc.label {
				t.Fatalf("label = %q, want %q", label, tc.label)
			}
			if len(col.Artifacts[0].Codesig) == 0 {
				t.Fatal("no hashes from the pulled file")
			}
		})
	}
	left, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

func TestCollectInputPicksThePlatformOfAnIndex(t *testing.T) {
	tiny := tinyELF(t)
	host := startRegistry(t, nil)
	pushIndex(t, host+"/multi:1", map[string]v1.Image{
		"linux/amd64": image(t, "linux/amd64", layer(t, map[string][]byte{"bin/amd64": tiny})),
		"linux/arm64": image(t, "linux/arm64", layer(t, map[string][]byte{"bin/arm64": tiny})),
	})

	col, _, err := CollectInput(context.Background(), host+"/multi:1", PullOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wantIDs(t, col, "bin/amd64")

	arm, err := ParsePlatform("linux/arm64")
	if err != nil {
		t.Fatal(err)
	}
	col, _, err = CollectInput(context.Background(), host+"/multi:1", PullOptions{Platform: arm})
	if err != nil {
		t.Fatal(err)
	}
	wantIDs(t, col, "bin/arm64")
}

func TestCollectInputIndexWithoutThePlatformListsWhatItHas(t *testing.T) {
	tiny := tinyELF(t)
	host := startRegistry(t, nil)
	pushIndex(t, host+"/noamd:1", map[string]v1.Image{
		"linux/arm64": image(t, "linux/arm64", layer(t, map[string][]byte{"bin/a": tiny})),
		"linux/s390x": image(t, "linux/s390x", layer(t, map[string][]byte{"bin/s": tiny})),
	})
	_, _, err := CollectInput(context.Background(), host+"/noamd:1", PullOptions{})
	if err == nil {
		t.Fatal("pulled an index that has no linux/amd64 image")
	}
	for _, want := range []string{"no linux/amd64 image", "linux/arm64", "linux/s390x"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not say %q", err, want)
		}
	}
}

// A path that is missing and a reference that does not pull give one error naming both; a
// string that is neither keeps the plain missing-file error.
func TestCollectInputMissingPathAndFailedPull(t *testing.T) {
	host := startRegistry(t, nil)
	_, _, err := CollectInput(context.Background(), host+"/typo:1", PullOptions{})
	if err == nil {
		t.Fatal("missing input accepted")
	}
	for _, want := range []string{host + "/typo:1", "not a file or directory", "pulling it as an image failed"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not say %q", err, want)
		}
	}

	_, _, err = CollectInput(context.Background(), filepath.Join(t.TempDir(), "Not A Reference"), PullOptions{Transport: forbidden(t)})
	if err == nil || strings.Contains(err.Error(), "pulling") || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("error = %v, want only the missing-file error", err)
	}

	_, _, err = CollectInput(context.Background(), "docker://Not A Reference", PullOptions{Transport: forbidden(t)})
	if err == nil || strings.Contains(err.Error(), "not a file") {
		t.Fatalf("error = %v, want the reference parse error", err)
	}
}

// forbidden is a transport that fails the test on any request.
func forbidden(t *testing.T) http.RoundTripper {
	return roundTripper(func(r *http.Request) (*http.Response, error) {
		t.Errorf("unexpected registry request: %s %s", r.Method, r.URL)
		return nil, io.ErrUnexpectedEOF
	})
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// redirectTo sends every request to the in-process registry at host, whatever registry the
// reference names, and counts the requests.
func redirectTo(host string, n *atomic.Int32) http.RoundTripper {
	return roundTripper(func(r *http.Request) (*http.Response, error) {
		n.Add(1)
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host, r.Host = "http", host, host
		return http.DefaultTransport.RoundTrip(r)
	})
}

// A local path wins over an image of the same name, which is pulled only once the path is
// gone. The name needs a tag to be pulled, and no Windows path can hold the ':' of one.
func TestCollectInputLocalPathWins(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a path cannot hold ':' on Windows, so no local path shares an image reference's name")
	}
	tiny := tinyELF(t)
	host := startRegistry(t, nil)
	push(t, host+"/library/busybox:1.36", image(t, "linux/amd64", layer(t, map[string][]byte{"bin/busybox": tiny})))

	t.Chdir(t.TempDir())
	if err := os.WriteFile("busybox:1.36", tiny, 0o644); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	opts := PullOptions{Transport: redirectTo(host, &requests)}

	col, label, err := CollectInput(context.Background(), "busybox:1.36", opts)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs(t, col, "busybox:1.36")
	if requests.Load() != 0 {
		t.Fatalf("label = %q, registry requests = %d; want the local file and no request", label, requests.Load())
	}

	if err := os.Remove("busybox:1.36"); err != nil {
		t.Fatal(err)
	}
	col, label, err = CollectInput(context.Background(), "busybox:1.36", opts)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs(t, col, "bin/busybox")
	if label != "busybox:1.36" || requests.Load() == 0 {
		t.Fatalf("label = %q, registry requests = %d; want the pulled image", label, requests.Load())
	}
}

// A missing path without a tag, digest or prefix is not pulled, whatever it looks like: a
// missing build output must not become a pull of someone's image, nor a DNS lookup of a
// directory name.
func TestCollectInputDoesNotPullAPath(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, input := range []string{"build/server", "busybox", "myapp.tar", "ghcr.io/owner/app", "dist.linux/server", "release-1.2/bin/app"} {
		_, _, err := CollectInput(context.Background(), input, PullOptions{Transport: forbidden(t)})
		if err == nil || !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "docker://"+input) {
			t.Fatalf("%s: error = %v, want the missing-path error with the docker:// hint", input, err)
		}
	}
	for _, input := range []string{"./build/server", "../out/server", "./out/app:1", filepath.Join(t.TempDir(), "missing")} {
		_, _, err := CollectInput(context.Background(), input, PullOptions{Transport: forbidden(t)})
		if err == nil || !errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), "docker://") {
			t.Fatalf("%s: error = %v, want only the missing-path error", input, err)
		}
	}
	// A path that cannot be stat'ed for another reason than its absence is not pulled either:
	// build is a file, so build/app:1 fails with ENOTDIR.
	if runtime.GOOS != "windows" {
		if err := os.WriteFile("build", nil, 0o644); err != nil {
			t.Fatal(err)
		}
		_, _, err := CollectInput(context.Background(), "build/app:1", PullOptions{Transport: forbidden(t)})
		if err == nil || strings.Contains(err.Error(), "pulling") {
			t.Fatalf("build/app:1: error = %v, want the stat error alone", err)
		}
	}
	for _, input := range []string{"busybox:1.36", "busybox@sha256:" + strings.Repeat("0", 64), "ghcr.io/owner/app:1", "localhost:5000/app:latest"} {
		if _, explicit, qualified, err := parseImageRef(input); err != nil || explicit || !qualified {
			t.Errorf("%s: explicit=%v qualified=%v err=%v, want a qualified reference", input, explicit, qualified, err)
		}
	}
}

// A registry that accepts the request and never answers fails the pull at its deadline.
func TestPullTimesOut(t *testing.T) {
	release := make(chan struct{})
	host := startRegistry(t, func(http.Handler) http.Handler {
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release })
	})
	defer close(release)
	_, _, err := CollectInput(context.Background(), host+"/stalled:1", PullOptions{Timeout: 200 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "not finished within 200ms") {
		t.Fatalf("error = %v, want the pull deadline", err)
	}
}

type staticKeychain struct{ user, pass string }

func (k staticKeychain) Resolve(authn.Resource) (authn.Authenticator, error) {
	return authn.FromConfig(authn.AuthConfig{Username: k.user, Password: k.pass}), nil
}

// Credentials come from the keychain and reach the registry; a rejected one never appears in
// the error.
func TestCollectInputRegistryCredentials(t *testing.T) {
	const user, pass = "reader", "s3cret-registry-token"
	host := startRegistry(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if u, p, ok := r.BasicAuth(); !ok || u != user || p != pass {
				w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	auth := remote.WithAuth(&authn.Basic{Username: user, Password: pass})
	push(t, host+"/private:1", image(t, "linux/amd64", layer(t, map[string][]byte{"bin/tiny": tinyELF(t)})), auth)

	col, _, err := CollectInput(context.Background(), host+"/private:1", PullOptions{Keychain: staticKeychain{user, pass}})
	if err != nil {
		t.Fatal(err)
	}
	wantIDs(t, col, "bin/tiny")

	const wrong = "wrong-token-value"
	_, _, err = CollectInput(context.Background(), host+"/private:1", PullOptions{Keychain: staticKeychain{user, wrong}})
	if err == nil {
		t.Fatal("pulled with a wrong password")
	}
	if strings.Contains(err.Error(), wrong) || strings.Contains(err.Error(), pass) {
		t.Fatalf("error leaks a credential: %v", err)
	}
	// Anonymous: the default keychain is empty here.
	if _, _, err = CollectInput(context.Background(), host+"/private:1", PullOptions{}); err == nil {
		t.Fatal("pulled a private image anonymously")
	}
}

func TestPullRefusesOversizeAndUnreadableLayers(t *testing.T) {
	host := startRegistry(t, nil)
	push(t, host+"/big:1", image(t, "linux/amd64", layer(t, map[string][]byte{"bin/tiny": tinyELF(t)})))
	old := maxPullBytes
	maxPullBytes = 10
	t.Cleanup(func() { maxPullBytes = old })
	_, _, err := CollectInput(context.Background(), host+"/big:1", PullOptions{})
	if err == nil || !strings.Contains(err.Error(), "more than the 10") {
		t.Fatalf("error = %v, want the size bound", err)
	}
	maxPullBytes = old

	zl, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		_ = tw.Close()
		return io.NopCloser(&buf), nil
	}, tarball.WithCompression("zstd"), tarball.WithMediaType(types.OCILayerZStd))
	if err != nil {
		t.Fatal(err)
	}
	push(t, host+"/zstd:1", image(t, "linux/amd64", zl))
	_, _, err = CollectInput(context.Background(), host+"/zstd:1", PullOptions{})
	if err == nil || !strings.Contains(err.Error(), "does not read") {
		t.Fatalf("error = %v, want the unreadable layer named", err)
	}
}

func TestParsePlatform(t *testing.T) {
	for _, ok := range []string{"linux/amd64", "linux/arm64", "linux/arm/v7"} {
		if _, err := ParsePlatform(ok); err != nil {
			t.Errorf("ParsePlatform(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "linux", "/amd64"} {
		if _, err := ParsePlatform(bad); err == nil {
			t.Errorf("ParsePlatform(%q) accepted", bad)
		}
	}
}
