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
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/scanoss/scanoss.go/pkg/dependencies/parsers"
	"github.com/scanoss/scanoss.go/pkg/dependencies/resolve"
	"github.com/scanoss/scanoss.go/pkg/dependencies/resolve/internal/build"
)

// conanMembers names the root after the conanfile.py beside a conan.lock when
// there is no conanfile.txt, so that the lockfile covers it. It is not read.
func conanMembers(fsys fs.FS, dir string, manifest []byte, _ int64, _ int) map[string][]byte {
	if manifest != nil {
		return nil
	}
	if info, err := fs.Stat(fsys, path.Join(dir, "conanfile.py")); err != nil || info.IsDir() {
		return nil
	}
	return map[string][]byte{"conanfile.py": nil}
}

// parseConanLock reads a conan.lock, Conan 2 or Conan 1.
//
// A Conan 1 lock is a graph_lock of numbered nodes with the ids of the nodes
// each one requires and build-requires, so it gives edges. The nodes nothing
// requires are the project (a conanfile.txt has no reference); what they
// require is direct, and what they build-require is dev.
//
// A Conan 2 lock is flat lists (requires, build_requires, python_requires) of
// references with a recipe revision and no edges. The python_requires are
// recipe code a conanfile.py imports, not packages of the build, and are left
// out. The
// conanfile.txt beside it says which packages are direct, and which of those
// are tool or test requirements, so dev. Without it nothing is direct. When
// only a conanfile.py is beside it, the root stands for that file, which is not
// read, and the root is partial for it. A tool's own dependencies are in
// build_requires with no edge to the tool, so they are unattributed members and
// count as runtime, like any member no direct dependency reaches.
func parseConanLock(b *build.Builder, data, manifest []byte, members map[string][]byte) {
	b.NameRoot(members)
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		b.Flag(resolve.ReasonMalformed, err.Error())
		return
	}
	if raw, ok := doc["graph_lock"]; ok {
		parseConanLockV1(b, raw)
		return
	}
	parseConanLockV2(b, doc, manifest, len(members) > 0)
}

type conanNode struct {
	Ref           string   `json:"ref"`
	Requires      []string `json:"requires"`
	BuildRequires []string `json:"build_requires"`
}

func parseConanLockV1(b *build.Builder, raw json.RawMessage) {
	var graph struct {
		Nodes map[string]conanNode `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &graph); err != nil {
		b.Flag(resolve.ReasonMalformed, "graph_lock: "+err.Error())
		return
	}
	keys := make([]string, 0, len(graph.Nodes))
	referenced := map[string]bool{}
	for key, n := range graph.Nodes {
		keys = append(keys, key)
		for _, dep := range slices.Concat(n.Requires, n.BuildRequires) {
			referenced[dep] = true
		}
	}
	slices.SortFunc(keys, func(x, y string) int {
		a, errA := strconv.Atoi(x)
		c, errC := strconv.Atoi(y)
		if errA != nil || errC != nil {
			return strings.Compare(x, y)
		}
		return a - c
	})

	ids := map[string]resolve.NodeID{}
	for _, key := range keys {
		n := graph.Nodes[key]
		if !referenced[key] || n.Ref == "" { // the project itself
			continue
		}
		name, version, ok := parsers.ParseConanReference(n.Ref)
		if !ok {
			b.Flag(resolve.ReasonInvalidEntry, fmt.Sprintf("node %s: %q is not name/version", key, n.Ref))
			continue
		}
		if id, ok := b.Node("", name, version); ok {
			ids[key] = id
		}
	}
	for _, key := range keys {
		from, ok := ids[key]
		if !ok {
			continue
		}
		n := graph.Nodes[key]
		for _, dep := range slices.Concat(n.Requires, n.BuildRequires) {
			switch to, ok := ids[dep]; {
			case ok:
				b.Edge(from, to)
			case graph.Nodes[dep].Ref != "":
				// The node is there, but was not kept: its reference was invalid or a limit was hit.
			default:
				b.FlagNode(from, resolve.ReasonUnresolvedDependency, fmt.Sprintf("node %s requires node %s, which has no reference", key, dep))
			}
		}
	}

	r := b.Root("")
	r.DevKnown = true
	for _, key := range keys {
		if referenced[key] {
			continue
		}
		n := graph.Nodes[key]
		for dev, deps := range [][]string{n.Requires, n.BuildRequires} {
			for _, dep := range deps {
				if id, ok := ids[dep]; ok {
					r.Declare(id, dev == 1)
				} else if _, exists := graph.Nodes[dep]; !exists {
					r.Flag(resolve.ReasonUnresolvedDependency, fmt.Sprintf("the project requires node %s, which graph_lock does not have", dep))
				}
			}
		}
	}
}

func parseConanLockV2(b *build.Builder, doc map[string]json.RawMessage, manifest []byte, pyManifest bool) {
	// A tool locks its own version of a package beside the project's, so a name is looked
	// up in the list its section of the conanfile.txt belongs to: tool and build
	// requirements in build_requires, the rest in requires.
	byName := map[string]map[string][]resolve.NodeID{"requires": {}, "build_requires": {}}
	for _, section := range []string{"requires", "build_requires"} {
		raw, ok := doc[section]
		if !ok {
			continue
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(raw, &entries); err != nil {
			b.Flag(resolve.ReasonMalformed, fmt.Sprintf("%s: %v", section, err))
			return
		}
		for _, entry := range entries {
			// An entry is "ref", or ["ref", {package ids}] when the lock also pins binaries.
			var text string
			if json.Unmarshal(entry, &text) != nil {
				var pair []json.RawMessage
				if json.Unmarshal(entry, &pair) != nil || len(pair) == 0 || json.Unmarshal(pair[0], &text) != nil {
					b.Flag(resolve.ReasonInvalidEntry, fmt.Sprintf("%s has an entry that is not a reference", section))
					continue
				}
			}
			name, version, ok := parsers.ParseConanReference(text)
			if !ok {
				b.Flag(resolve.ReasonInvalidEntry, fmt.Sprintf("%s: %q is not name/version", section, text))
				continue
			}
			if id, ok := b.Node("", name, version); ok && !slices.Contains(byName[section][name], id) {
				byName[section][name] = append(byName[section][name], id)
			}
		}
	}
	b.Flag(resolve.ReasonEdgesUnknown, "conan.lock records no edges")

	r := b.Root("")
	if manifest == nil {
		detail := "conanfile.txt not found"
		if pyManifest {
			detail = "conanfile.py is Python code and is not read, so the packages it declares are unknown"
		}
		r.Flag(resolve.ReasonManifestMissing, detail)
		return
	}
	r.DevKnown = true
	declared, err := parsers.ParseConanfileTxt(manifest, "conanfile.txt")
	if err != nil {
		r.Flag(resolve.ReasonManifestMalformed, err.Error())
		return
	}
	// A name is dev when every declaration of it on the same side is a tool, build or test
	// requirement; test requirements are locked beside the runtime ones.
	type key struct{ list, name string }
	dev := map[key]bool{}
	var order []key
	for _, p := range declared.Purls {
		k := key{"requires", conanPurlName(p.Purl)}
		if p.Scope == "tool_requires" || p.Scope == "build_requires" {
			k.list = "build_requires"
		}
		prev, seen := dev[k]
		if !seen {
			order = append(order, k)
		}
		dev[k] = p.Dev && (!seen || prev)
	}
	for _, k := range order {
		ids := byName[k.list][k.name]
		if len(ids) == 0 {
			r.Flag(resolve.ReasonUnresolvedDependency, fmt.Sprintf("conanfile.txt requires %s, which conan.lock does not lock in %s", k.name, k.list))
			continue
		}
		for _, id := range ids {
			r.Declare(id, dev[k])
		}
	}
}

// conanPurlName returns the package name of a pkg:conan purl.
func conanPurlName(purl string) string {
	name := strings.TrimPrefix(purl, "pkg:conan/")
	if i := strings.IndexAny(name, "@?"); i >= 0 {
		name = name[:i]
	}
	return name
}
