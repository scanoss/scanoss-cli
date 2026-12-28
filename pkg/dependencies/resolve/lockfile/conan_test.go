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

package lockfile

import (
	"testing"

	"github.com/scanoss/scanoss.go/pkg/dependencies/resolve"
)

func TestConanLockGolden(t *testing.T) { runGolden(t, "conan") }

func FuzzConanLock(f *testing.F) { fuzzFormat(f, "conan") }

func TestConanLockSupported(t *testing.T) {
	if !Supported("sub/conan.lock") {
		t.Error("conan.lock is not supported")
	}
	if m, ok := ManifestFor("conan.lock"); !ok || m != "conanfile.txt" {
		t.Errorf("ManifestFor(conan.lock) = %q, %v; want conanfile.txt: it says which packages are direct", m, ok)
	}
}

// TestConanLockInputs checks the parts of a Conan lock graph the golden files do not
// spell out: what a v2 lock says without its conanfile.txt, and a v1 root that is a
// conanfile.py.
func TestConanLockInputs(t *testing.T) {
	v2 := []byte(`{"version":"0.5","requires":["zlib/1.3.1#r%1"],"build_requires":["cmake/3.28.1#r%1"]}`)
	tests := []struct {
		name     string
		in       Input
		status   resolve.Status
		reason   resolve.Reason
		devKnown bool
		direct   int
		dev      int
	}{
		{
			name:   "no manifest: nothing is direct and dev is unknown",
			in:     Input{Path: "conan.lock", Lockfile: v2},
			status: resolve.StatusPartial, reason: resolve.ReasonManifestMissing,
		},
		{
			name:   "a conanfile.txt makes tools dev and declared packages direct",
			in:     Input{Path: "conan.lock", Lockfile: v2, Manifest: []byte("[requires]\nzlib/1.3.1\n[tool_requires]\ncmake/3.28.1\n")},
			status: resolve.StatusPartial, reason: resolve.ReasonEdgesUnknown, devKnown: true, direct: 2, dev: 1,
		},
		{
			name:   "an empty lockfile",
			in:     Input{Path: "conan.lock", Lockfile: []byte(`{"version":"0.5"}`), Manifest: []byte{}},
			status: resolve.StatusPartial, reason: resolve.ReasonEdgesUnknown, devKnown: true,
		},
		{
			name:   "not json is unknown",
			in:     Input{Path: "conan.lock", Lockfile: []byte("{")},
			status: resolve.StatusUnknown, reason: resolve.ReasonMalformed,
		},
		{
			name:   "a list that is not a list is unknown",
			in:     Input{Path: "conan.lock", Lockfile: []byte(`{"requires": 3}`), Manifest: []byte{}},
			status: resolve.StatusUnknown, reason: resolve.ReasonMalformed,
		},
		{
			name:   "a v2 entry that is not a reference is invalid, and the rest is kept",
			in:     Input{Path: "conan.lock", Lockfile: []byte(`{"requires": ["zlib", "fmt/10.2.1", 3]}`), Manifest: []byte{}},
			status: resolve.StatusPartial, reason: resolve.ReasonInvalidEntry, devKnown: true,
		},
		{
			name:   "a v1 node whose reference is not name/version is invalid",
			in:     Input{Path: "conan.lock", Lockfile: []byte(`{"graph_lock":{"nodes":{"0":{"requires":["1","2"]},"1":{"ref":"bad"},"2":{"ref":"zlib/1.3.1"}}}}`)},
			status: resolve.StatusPartial, reason: resolve.ReasonInvalidEntry, devKnown: true, direct: 1,
		},
		{
			name:   "a v1 lock with no nodes is complete",
			in:     Input{Path: "conan.lock", Lockfile: []byte(`{"graph_lock":{"nodes":{}}}`)},
			status: resolve.StatusComplete, devKnown: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := parseChecked(t, tt.in, DefaultLimits())
			r := g.Roots[0]
			if r.Manifest != "conanfile.txt" || r.Ecosystem != resolve.EcosystemConan {
				t.Errorf("root = %q (%s), want conanfile.txt (conan)", r.Manifest, r.Ecosystem)
			}
			if r.Status != tt.status || r.Reason != tt.reason {
				t.Errorf("got %s/%s, want %s/%s", r.Status, r.Reason, tt.status, tt.reason)
			}
			if r.DevKnown != tt.devKnown {
				t.Errorf("DevKnown = %v, want %v", r.DevKnown, tt.devKnown)
			}
			direct, dev := 0, 0
			for _, m := range r.Members {
				if m.Direct {
					direct++
				}
				if m.Dev {
					dev++
				}
			}
			if direct != tt.direct || dev != tt.dev {
				t.Errorf("direct = %d, dev = %d; want %d, %d", direct, dev, tt.direct, tt.dev)
			}
		})
	}
}
