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
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/scanoss/binscan/container"

	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

// DefaultPlatform is the platform pulled from a multi-platform image: the one whose code
// binary scan signs.
const DefaultPlatform = "linux/amd64"

// MaxPullBytes bounds the compressed layers of an image pulled from a registry. The pulled
// image is applied in memory, as an image tarball is, so a larger one is refused before any
// layer is downloaded.
const MaxPullBytes int64 = 4 << 30

// maxPullBytes is MaxPullBytes; tests lower it.
var maxPullBytes = MaxPullBytes

// DefaultPullTimeout bounds a whole pull, every layer included.
const DefaultPullTimeout = time.Hour

// responseHeaderTimeout bounds the wait for the registry's answer to one request, so a
// registry or proxy that accepts a connection and then stalls fails the pull early.
const responseHeaderTimeout = time.Minute

// imagePrefixes mark an argument as an image reference explicitly.
var imagePrefixes = []string{"docker://", "oci://"}

// PullOptions say how an image reference is pulled from its registry.
type PullOptions struct {
	// Platform is the image picked from a multi-platform index; the zero value is
	// DefaultPlatform.
	Platform v1.Platform
	// Transport carries the registry requests (proxy and TLS settings); nil is Go's default
	// transport, which honours HTTP_PROXY, HTTPS_PROXY and NO_PROXY.
	Transport http.RoundTripper
	// NewTransport, when Transport is nil, builds the transport once a pull starts, so that
	// settings only a pull needs (a CA file) are not read for a local input.
	NewTransport func() (http.RoundTripper, error)
	// Keychain gives the registry credentials; nil is authn.DefaultKeychain, the user's
	// Docker config and credential helpers.
	Keychain authn.Keychain
	// Timeout bounds the whole pull; zero is DefaultPullTimeout, a negative value none.
	Timeout time.Duration
	// OnPull, when set, is called with the reference and platform before a pull starts.
	OnPull func(ref, platform string)
}

// ParsePlatform reads a platform written os/arch[/variant], such as linux/amd64 or
// linux/arm/v7.
func ParsePlatform(s string) (v1.Platform, error) {
	p, err := v1.ParsePlatform(s)
	if err != nil {
		return v1.Platform{}, fmt.Errorf("binaryscan: platform %q: %w", s, err)
	}
	if p.OS == "" || p.Architecture == "" {
		return v1.Platform{}, fmt.Errorf("binaryscan: platform %q: want os/arch[/variant], such as %s", s, DefaultPlatform)
	}
	return *p, nil
}

// CollectInput reads the input as Collect does when it names an existing file or directory.
// Otherwise, when it is plainly an image reference, the image is pulled from its registry for
// opts.Platform and the files of its final filesystem are read, as those of an image tarball
// are. Plainly an image is: a docker:// or oci:// prefix, or a tag or digest
// (nginx:1.27, ghcr.io/owner/image:tag, nginx@sha256:...). Anything else is a path and is
// never pulled (build/server, ./build/server, dist.linux/server, an absolute path): a missing
// build output must not turn into a pull of a stranger's image, nor send the path to DNS or a
// registry.
// label is what the input is reported under: the base name of a local path, the repository
// and tag or digest of an image.
func CollectInput(ctx context.Context, input string, opts PullOptions) (col *Collection, label string, err error) {
	_, statErr := os.Stat(input)
	if statErr == nil {
		col, err = Collect(input)
		return col, localName(input), err
	}
	ref, explicit, qualified, parseErr := parseImageRef(input)
	missing := notExist(statErr)
	switch {
	case parseErr != nil && explicit:
		return nil, "", fmt.Errorf("binaryscan: %s: %w", input, parseErr)
	case parseErr != nil, !explicit && !missing:
		// A path that exists but cannot be read (EACCES, ENOTDIR) is not an image either.
		return nil, "", fmt.Errorf("binaryscan: %w", statErr)
	case !explicit && !qualified:
		if !pathLike(input) {
			return nil, "", fmt.Errorf("binaryscan: %w (to scan an image, give its tag or digest, or write docker://%s)", statErr, input)
		}
		return nil, "", fmt.Errorf("binaryscan: %w", statErr)
	}
	col, err = pull(ctx, ref, opts)
	if err != nil {
		if explicit {
			return nil, "", fmt.Errorf("binaryscan: %w", err)
		}
		return nil, "", fmt.Errorf("binaryscan: %s: not a file or directory, and pulling it as an image failed: %w", input, err)
	}
	return col, imageName(ref), nil
}

// notExist reports whether a stat error means no such path. On Windows the ':' of a tag or
// digest can also make the name invalid, which says the same.
func notExist(err error) bool {
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	var errno syscall.Errno
	return runtime.GOOS == "windows" && errors.As(err, &errno) && errno == errorInvalidName
}

// errorInvalidName is Windows' ERROR_INVALID_NAME.
const errorInvalidName = 123

// parseImageRef parses input as an image reference, after an optional docker:// or oci://
// prefix. explicit reports the prefix; qualified, that the input carries a tag or digest and is
// not written as a path, which a file path is not.
func parseImageRef(input string) (ref name.Reference, explicit, qualified bool, err error) {
	s := input
	for _, p := range imagePrefixes {
		if rest, ok := strings.CutPrefix(s, p); ok {
			s, explicit = rest, true
			break
		}
	}
	ref, err = name.ParseReference(s)
	return ref, explicit, err == nil && qualifiedRef(s), err
}

// qualifiedRef reports whether s carries a tag or digest (a ':' or '@' in its last component)
// and is not written as a path. A registry host alone does not qualify, since a directory can
// be named like one (dist.linux/server).
func qualifiedRef(s string) bool {
	return !pathLike(s) && strings.ContainsAny(s[strings.LastIndex(s, "/")+1:], ":@")
}

// pathLike reports whether s is written as a file path: relative to . or .., absolute, or
// with a backslash.
func pathLike(s string) bool {
	return strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "/") ||
		strings.Contains(s, `\`) || filepath.IsAbs(s)
}

// localName is the base name of the absolute path.
func localName(input string) string {
	if abs, err := filepath.Abs(input); err == nil {
		return filepath.Base(abs)
	}
	return input
}

// imageName is the last element of the repository and the tag or digest: "nginx:1.27".
func imageName(ref name.Reference) string {
	repo := path.Base(ref.Context().RepositoryStr())
	if _, ok := ref.(name.Digest); ok {
		return repo + "@" + ref.Identifier()
	}
	return repo + ":" + ref.Identifier()
}

// Pull downloads the image ref names for opts.Platform and reads the files of its final
// filesystem. The layers go through a temporary image tarball under os.TempDir, removed
// before Pull returns, and are applied the same way an image tarball's are: in order,
// whiteouts included. Only the registry is contacted.
func Pull(ctx context.Context, ref name.Reference, opts PullOptions) (*Collection, error) {
	col, err := pull(ctx, ref, opts)
	if err != nil {
		return nil, fmt.Errorf("binaryscan: %w", err)
	}
	return col, nil
}

func pull(ctx context.Context, ref name.Reference, opts PullOptions) (*Collection, error) {
	want := opts.Platform
	if want.OS == "" && want.Architecture == "" {
		p, err := ParsePlatform(DefaultPlatform)
		if err != nil {
			return nil, err
		}
		want = p
	}
	if opts.OnPull != nil {
		opts.OnPull(ref.Name(), want.String())
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultPullTimeout
	}
	parent := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	// failed names the cause of err: the caller's cancellation, the pull's deadline, or err.
	failed := func(err error) error {
		switch {
		case parent.Err() != nil:
			return parent.Err()
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			return fmt.Errorf("pull %s: not finished within %s", ref.Name(), timeout)
		}
		return fmt.Errorf("pull %s: %w", ref.Name(), err)
	}
	img, err := fetchImage(ctx, ref, want, opts)
	if err != nil {
		return nil, failed(err)
	}
	if err := checkLayers(img); err != nil {
		return nil, fmt.Errorf("pull %s: %w", ref.Name(), err)
	}
	tmp, err := os.CreateTemp("", "scanoss-binary-scan-*.tar")
	if err != nil {
		return nil, fmt.Errorf("pull %s: %w", ref.Name(), err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	err = tarball.Write(ref, img, tmp)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, failed(err)
	}
	image, err := container.Read(tmp.Name())
	if err != nil {
		return nil, fmt.Errorf("read image %s: %w", ref.Name(), err)
	}
	c := &Collection{}
	c.addImage(image)
	sort.Slice(c.Artifacts, func(i, j int) bool { return c.Artifacts[i].ID < c.Artifacts[j].ID })
	return c, nil
}

// fetchImage resolves ref to one image: the one for want when ref names a multi-platform
// index, ref itself otherwise.
func fetchImage(ctx context.Context, ref name.Reference, want v1.Platform, opts PullOptions) (v1.Image, error) {
	keychain := opts.Keychain
	if keychain == nil {
		keychain = authn.DefaultKeychain
	}
	ropts := []remote.Option{
		remote.WithContext(ctx),
		remote.WithAuthFromKeychain(keychain),
		remote.WithUserAgent(scanoss.UserAgent("")),
	}
	transport := opts.Transport
	if transport == nil && opts.NewTransport != nil {
		t, err := opts.NewTransport()
		if err != nil {
			return nil, err
		}
		transport = t
	}
	ropts = append(ropts, remote.WithTransport(withResponseHeaderTimeout(transport)))
	desc, err := remote.Get(ref, ropts...)
	if err != nil {
		return nil, err
	}
	if !desc.MediaType.IsIndex() {
		img, err := desc.Image()
		if err != nil {
			return nil, err
		}
		if cf, err := img.ConfigFile(); err == nil && cf.Architecture != "" {
			have := v1.Platform{OS: cf.OS, Architecture: cf.Architecture, Variant: cf.Variant}
			if !have.Satisfies(want) {
				slog.Warn("the image is built for another platform; it is scanned as it is", "image", ref.Name(), "platform", have.String(), "requested", want.String())
			}
		}
		return img, nil
	}
	idx, err := desc.ImageIndex()
	if err != nil {
		return nil, err
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	var have []string
	for _, m := range im.Manifests {
		if m.Platform == nil || !m.MediaType.IsImage() {
			continue
		}
		if m.Platform.Satisfies(want) {
			return idx.Image(m.Digest)
		}
		// Attestation manifests are listed as unknown/unknown; they are not a platform.
		if p := m.Platform.String(); p != "unknown/unknown" {
			have = append(have, p)
		}
	}
	if len(have) == 0 {
		return nil, fmt.Errorf("the image index has no %s image", want)
	}
	return nil, fmt.Errorf("the image index has no %s image; it has %s", want, strings.Join(have, ", "))
}

// withResponseHeaderTimeout returns t, or remote's default transport when t is nil, with a
// response header timeout when it is an *http.Transport that has none.
func withResponseHeaderTimeout(t http.RoundTripper) http.RoundTripper {
	if t == nil {
		t = remote.DefaultTransport
	}
	if ht, ok := t.(*http.Transport); ok && ht.ResponseHeaderTimeout == 0 {
		ht = ht.Clone()
		ht.ResponseHeaderTimeout = responseHeaderTimeout
		return ht
	}
	return t
}

// checkLayers refuses, before any download, an image whose layers the image tarball reader
// cannot apply or whose compressed size is over maxPullBytes.
func checkLayers(img v1.Image) error {
	layers, err := img.Layers()
	if err != nil {
		return err
	}
	var total int64
	for i, l := range layers {
		mt, err := l.MediaType()
		if err != nil {
			return err
		}
		switch mt {
		case types.DockerLayer, types.DockerUncompressedLayer, types.OCILayer, types.OCIUncompressedLayer:
		default:
			return fmt.Errorf("layer %d has media type %s, which binary scan does not read (gzip or uncompressed tar layers only)", i, mt)
		}
		size, err := l.Size()
		if err != nil {
			return err
		}
		total += size
	}
	if total > maxPullBytes {
		return fmt.Errorf("the image layers hold %d bytes compressed, more than the %d a pull reads", total, maxPullBytes)
	}
	return nil
}
