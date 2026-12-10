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

package vulnreach

import (
	"cmp"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"

	scanossapi "github.com/scanoss/scanoss.api-sdk"

	"github.com/scanoss/scanoss.go/pkg/sbom"
	"github.com/scanoss/scanoss.go/pkg/sbom/scansource"
)

// Match kinds of a scanned file, as the scan reports them.
const (
	MatchFile    = "file"
	MatchSnippet = "snippet"
)

// Reasons a matched component is not an instance.
const (
	// FlagSnippetOnly: only snippets of the component were found, a partial or modified copy
	// whose source cannot stand for the component.
	FlagSnippetOnly = "snippet_only_match"
	// FlagNoVersion: the scan gave no version, so no advisory can be matched to it.
	FlagNoVersion = "no_version"
)

// Instance is one copy of a component in the project tree, found by the scan: the files of
// purl@version under Root. A component vendored twice, or at two versions, is two instances.
type Instance struct {
	Purl    string
	Version string
	// Root is the directory of the project, slash-separated and relative to the scanned root,
	// that holds the copy: the project path of a matched file minus its path inside the
	// component. "." when the copy is the project itself.
	Root  string
	Files []InstanceFile
	// MatchKinds are the kinds of match among Files, sorted: "file", and "snippet" when some
	// files of the copy were modified.
	MatchKinds []string
}

// InstanceFile is a project file the scan attributes to an instance.
type InstanceFile struct {
	Path      string // in the project, as the scan reported it
	OssPath   string // the matched file inside the component
	MatchType string // file | snippet
}

// FlaggedComponent is a component the scan matched that is not an instance, and why.
type FlaggedComponent struct {
	Purl    string
	Version string
	Reason  string
	Files   []InstanceFile
}

// ScanInventory is what the scan results say about the components copied into the project.
type ScanInventory struct {
	Instances []Instance
	Flagged   []FlaggedComponent
	// NoMatchOrder: the scan result records no file's candidate order (a raw inventory written
	// before match_index existed), so every candidate of a file was taken as where it came from,
	// and forks or mirrors of a copy may be listed as copies of their own.
	NoMatchOrder bool
	// Advisories are the advisory ids the scan results list for each copy, by "purl@version"
	// (a raw inventory carries them; a v3 result does not).
	Advisories map[string][]string
}

// ReadScanResults parses a SCANOSS scan result into an inventory. It reads the v3 scan result
// (`{files, components}` keyed by url_hash), the scan envelope that wraps it (`{result: ...}`)
// and the CLI's raw inventory (`scan --format raw`). An empty object is an empty inventory: a
// scan that sent no file to SCANOSS (every file cached, or the OSS scan skipped) stores `{}`.
func ReadScanResults(data []byte) (sbom.Inventory, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return sbom.Inventory{}, fmt.Errorf("scan results: %w", err)
	}
	if fields != nil && len(fields) == 0 {
		return sbom.Inventory{}, nil
	}
	var probe struct {
		SchemaVersion string          `json:"schema_version"`
		Result        json.RawMessage `json:"result"`
		Files         json.RawMessage `json:"files"`
		Components    json.RawMessage `json:"components"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return sbom.Inventory{}, fmt.Errorf("scan results: %w", err)
	}
	switch {
	case probe.SchemaVersion != "":
		return sbom.ParseRaw(data)
	case probe.Result != nil:
		var env scanossapi.ScanEnvelope
		if err := json.Unmarshal(data, &env); err != nil {
			return sbom.Inventory{}, fmt.Errorf("scan results: %w", err)
		}
		if env.Result == nil {
			return sbom.Inventory{}, fmt.Errorf("scan results: the scan envelope carries no result (status %q)", env.Status)
		}
		return scansource.Inventory(env.Result), nil
	case probe.Files != nil:
		var res scanossapi.ScanResult
		if err := json.Unmarshal(data, &res); err != nil {
			return sbom.Inventory{}, fmt.Errorf("scan results: %w", err)
		}
		return scansource.Inventory(&res), nil
	case probe.Components != nil:
		return sbom.ParseRaw(data)
	}
	return sbom.Inventory{}, fmt.Errorf("scan results: not a SCANOSS scan result (no files, result or schema_version)")
}

// InstancesOf groups the matches of a scan into component instances. Only a file's primary
// match counts: the candidates after it are forks, mirrors and projects that redistribute the
// same file, not where it came from. A copy needs at least one whole-file match; a component
// seen only in snippets is flagged instead.
func InstancesOf(inv sbom.Inventory) ScanInventory {
	var out ScanInventory
	out.NoMatchOrder = lacksMatchOrder(inv)
	type key struct{ purl, version, root string }
	groups := map[key][]InstanceFile{}
	for _, c := range inv.Components {
		for _, e := range c.Evidence {
			if e.MatchType != MatchFile && e.MatchType != MatchSnippet {
				continue
			}
			if !e.IsPrimary() && !out.NoMatchOrder {
				continue
			}
			f := InstanceFile{Path: e.Path, OssPath: e.OssFilePath, MatchType: e.MatchType}
			k := key{c.Purl, c.Version, instanceRoot(e.Path, e.OssFilePath)}
			groups[k] = append(groups[k], f)
		}
	}

	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	// Outer roots first, so a file whose own root is nested in another copy of the same
	// component at the same version (a file moved within it, or matched under another path)
	// folds into that copy instead of making one of its own. The project root holds no copy
	// this way: a top-level file of the release, or one whose layout does not line up, would
	// otherwise fold every copy of that version, wherever it is vendored, into one.
	slices.SortFunc(keys, func(a, b key) int {
		return cmp.Or(cmp.Compare(a.purl, b.purl), cmp.Compare(a.version, b.version),
			cmp.Compare(depth(a.root), depth(b.root)), cmp.Compare(a.root, b.root))
	})
	var roots []key
	merged := map[key][]InstanceFile{}
	for _, k := range keys {
		into := k
		for _, r := range roots {
			if r.purl == k.purl && r.version == k.version && r.root != "." && within(k.root, r.root) {
				into = r
				break
			}
		}
		if into == k {
			roots = append(roots, k)
		}
		merged[into] = append(merged[into], groups[k]...)
	}

	for _, k := range roots {
		files := merged[k]
		slices.SortFunc(files, func(a, b InstanceFile) int {
			return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.MatchType, b.MatchType))
		})
		files = slices.Compact(files)
		kinds := matchKinds(files)
		switch {
		case !slices.Contains(kinds, MatchFile):
			out.Flagged = append(out.Flagged, FlaggedComponent{Purl: k.purl, Version: k.version, Reason: FlagSnippetOnly, Files: files})
		case k.version == "":
			out.Flagged = append(out.Flagged, FlaggedComponent{Purl: k.purl, Reason: FlagNoVersion, Files: files})
		default:
			out.Instances = append(out.Instances, Instance{Purl: k.purl, Version: k.version, Root: k.root, Files: files, MatchKinds: kinds})
		}
	}
	out.Advisories = advisoriesOf(inv.Vulnerabilities, out.Instances)
	return out
}

// advisoriesOf are the advisories vulns list for each instance, by "purl@version". A versionless
// purl in an advisory names every version of the package.
func advisoriesOf(vulns []sbom.Vulnerability, instances []Instance) map[string][]string {
	var out map[string][]string
	for _, in := range instances {
		key := canonicalPurl(in.Purl) + "@" + in.Version
		for _, v := range vulns {
			if v.ID == "" || slices.Contains(out[key], v.ID) {
				continue
			}
			for _, p := range v.Purls {
				purl, version, _ := strings.Cut(p, "@")
				if canonicalPurl(purl) == canonicalPurl(in.Purl) && (version == "" || version == in.Version) {
					if out == nil {
						out = map[string][]string{}
					}
					out[key] = append(out[key], v.ID)
					break
				}
			}
		}
		slices.Sort(out[key])
	}
	return out
}

// instanceRoot is the directory of the project the component's copy starts at: the project path
// minus the path inside the component, when the one ends with the other. A file copied under
// another name or layout gives its own directory.
func instanceRoot(projectPath, ossPath string) string {
	p := path.Clean(strings.TrimPrefix(strings.ReplaceAll(projectPath, "\\", "/"), "./"))
	o := path.Clean(strings.Trim(ossPath, "/"))
	if ossPath != "" && (p == o || strings.HasSuffix(p, "/"+o)) {
		return path.Clean("./" + strings.TrimSuffix(strings.TrimSuffix(p, o), "/"))
	}
	return path.Dir(p)
}

// within reports whether dir is root or a directory below it; root is not ".".
func within(dir, root string) bool {
	return dir == root || strings.HasPrefix(dir, root+"/")
}

// lacksMatchOrder reports whether the scan matched files without recording where each match stood
// among its file's candidates. A v3 result always records it; a raw inventory from before
// match_index does not.
func lacksMatchOrder(inv sbom.Inventory) bool {
	matched := false
	for _, c := range inv.Components {
		for _, e := range c.Evidence {
			if e.MatchType != MatchFile && e.MatchType != MatchSnippet {
				continue
			}
			if e.MatchIndex != nil {
				return false
			}
			matched = true
		}
	}
	return matched
}

func depth(dir string) int {
	if dir == "." {
		return 0
	}
	return strings.Count(dir, "/") + 1
}

func matchKinds(files []InstanceFile) []string {
	var kinds []string
	for _, f := range files {
		if !slices.Contains(kinds, f.MatchType) {
			kinds = append(kinds, f.MatchType)
		}
	}
	slices.Sort(kinds)
	return kinds
}
