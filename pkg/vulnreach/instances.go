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
	"maps"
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
	// Unattributed are the C and C++ files that look vendored (other projects ship them under
	// another path) but whose only attribution is the project itself: no candidate of the file
	// names the component it was copied from, so no advisory of that component is checked.
	Unattributed []UnattributedFile
}

// UnattributedFile is a file that looks vendored and that the scan attributes only to the
// project that holds it (Host).
type UnattributedFile struct {
	Path string
	Host string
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
	for _, f := range attributeFiles(fileCandidates(inv), out.NoMatchOrder) {
		if f.unattributed != "" {
			out.Unattributed = append(out.Unattributed, UnattributedFile{Path: f.path, Host: f.unattributed})
		}
		for _, c := range f.from {
			root := cmp.Or(f.root, instanceRoot(f.path, c.ossPath))
			groups[key{c.purl, c.version, root}] = append(groups[key{c.purl, c.version, root}], InstanceFile{Path: f.path, OssPath: c.ossPath, MatchType: c.matchType})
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

// fileMatch is one component a scanned file matched, where it stood among the file's candidates
// (-1 when the scan recorded no order).
type fileMatch struct {
	purl, version, ossPath, matchType string
	index                             int
}

// scannedFile is a matched file of the project and its candidates, in the order the scan ranked
// them.
type scannedFile struct {
	path       string
	candidates []fileMatch
}

// fileCandidates regroups the scan's evidence by file: the inventory lists it by component.
func fileCandidates(inv sbom.Inventory) []scannedFile {
	byPath := map[string]*scannedFile{}
	var files []*scannedFile
	for _, c := range inv.Components {
		for _, e := range c.Evidence {
			if e.MatchType != MatchFile && e.MatchType != MatchSnippet {
				continue
			}
			f := byPath[e.Path]
			if f == nil {
				f = &scannedFile{path: e.Path}
				byPath[e.Path] = f
				files = append(files, f)
			}
			index := -1
			if e.MatchIndex != nil {
				index = *e.MatchIndex
			}
			f.candidates = append(f.candidates, fileMatch{purl: c.Purl, version: c.Version, ossPath: e.OssFilePath, matchType: e.MatchType, index: index})
		}
	}
	out := make([]scannedFile, 0, len(files))
	for _, f := range files {
		// Evidence without a position goes last: it never displaces a ranked match.
		slices.SortStableFunc(f.candidates, func(a, b fileMatch) int { return cmp.Compare(uint(a.index), uint(b.index)) })
		out = append(out, *f)
	}
	return out
}

// attributedFile is a scanned file and the candidates it was copied from. Root, when set, is the
// copy's directory, decided for the whole copy rather than from the file's own match.
type attributedFile struct {
	path         string
	from         []fileMatch
	root         string
	unattributed string // the host project, for a file that looks vendored and has no copy
}

// attributeFiles decides where each file was copied from: its primary match, or every candidate
// when the scan recorded no order. The project's own repository (the host: the component that is
// the primary match of the most files at the same path in the project and in it) is also the
// primary match of the files it vendors, when the KB holds the public repository: such a file is
// attributed to the later candidate that names the copy (see vendorScore), unless the host itself
// names the file. The files attributed that way under one directory are one copy, of the
// component most of them name, at the version most of them have, when a component names one of
// them or they are several (minLayoutCopy); any other file of the host in that directory joins
// it. A file of the host that looks vendored (another project ships it under another path) and
// that no copy holds is returned unattributed.
func attributeFiles(files []scannedFile, noOrder bool) []attributedFile {
	out := make([]attributedFile, 0, len(files))
	if noOrder {
		for _, f := range files {
			out = append(out, attributedFile{path: f.path, from: f.candidates})
		}
		return out
	}
	rootedHere := map[string]int{}
	for _, f := range files {
		if len(f.candidates) > 0 && f.candidates[0].index == 0 && instanceRoot(f.path, f.candidates[0].ossPath) == "." {
			rootedHere[canonicalPurl(f.candidates[0].purl)]++
		}
	}
	host := ""
	for _, p := range slices.Sorted(maps.Keys(rootedHere)) {
		if host == "" || rootedHere[p] > rootedHere[host] {
			host = p
		}
	}
	type vendored struct {
		at        int // in out
		c         fileMatch
		score     int
		elsewhere bool // another project ships the file under another path
	}
	byRoot := map[string][]vendored{}
	type orphan struct {
		at       int  // in out
		vendored bool // another project ships the file under another path
	}
	var orphans []orphan // files of a host below the project root that no candidate attributes
	for _, f := range files {
		if len(f.candidates) == 0 || f.candidates[0].index != 0 {
			continue
		}
		primary := f.candidates[0]
		out = append(out, attributedFile{path: f.path, from: []fileMatch{primary}})
		if canonicalPurl(primary.purl) != host || path.Dir(cleanScanPath(f.path)) == "." || vendorScore(f.path, primary) >= 2 {
			continue
		}
		best, bestScore, elsewhere := fileMatch{}, 0, false
		for _, c := range f.candidates[1:] {
			if canonicalPurl(c.purl) == canonicalPurl(primary.purl) {
				continue
			}
			if cleanScanPath(c.ossPath) != cleanScanPath(f.path) {
				elsewhere = true
			}
			if score := vendorScore(f.path, c); score > bestScore {
				best, bestScore = c, score
			}
		}
		if bestScore > 0 {
			root := instanceRoot(f.path, best.ossPath)
			byRoot[root] = append(byRoot[root], vendored{at: len(out) - 1, c: best, score: bestScore, elsewhere: elsewhere})
			continue
		}
		orphans = append(orphans, orphan{at: len(out) - 1, vendored: elsewhere && isNativeSource(f.path)})
	}

	for root, files := range byRoot {
		// A copy is named by its component, or laid out under the same directory over several
		// files: one file one directory shallower in another project is too weak.
		if len(files) < minLayoutCopy && !slices.ContainsFunc(files, func(v vendored) bool { return v.score >= 2 }) {
			for _, v := range files {
				orphans = append(orphans, orphan{at: v.at, vendored: v.elsewhere && isNativeSource(out[v.at].path)})
			}
			delete(byRoot, root)
		}
	}
	roots := slices.Sorted(maps.Keys(byRoot))
	for _, root := range roots {
		files := byRoot[root]
		// The component most of the copy names, then the version most of its files have.
		type tally struct{ score, files int }
		purls := map[string]tally{}
		for _, v := range files {
			t := purls[v.c.purl]
			purls[v.c.purl] = tally{t.score + v.score, t.files + 1}
		}
		winner := ""
		for _, p := range slices.Sorted(maps.Keys(purls)) {
			if t, w := purls[p], purls[winner]; winner == "" || t.score > w.score || (t.score == w.score && t.files > w.files) {
				winner = p
			}
		}
		versions := map[string]int{}
		for _, v := range files {
			if v.c.purl == winner {
				versions[v.c.version]++
			}
		}
		version := ""
		for _, v := range slices.Sorted(maps.Keys(versions)) {
			if version == "" || versions[v] > versions[version] {
				version = v
			}
		}
		for _, v := range files {
			c := v.c
			if c.purl != winner || c.version != version {
				c = fileMatch{purl: winner, version: version, ossPath: "", matchType: c.matchType, index: c.index}
			}
			out[v.at].from, out[v.at].root = []fileMatch{c}, root
		}
	}
	for _, o := range orphans {
		// The deepest copy found above that holds the file takes it: a file of the copy the
		// KB knows only from the host (and its forks).
		i, holder := o.at, ""
		for _, root := range roots {
			if root != "." && within(path.Dir(cleanScanPath(out[i].path)), root) && len(root) > len(holder) {
				holder = root
			}
		}
		if holder == "" {
			if o.vendored {
				out[i].unattributed = out[i].from[0].purl
			}
			continue
		}
		c := out[byRoot[holder][0].at].from[0]
		out[i].from = []fileMatch{{purl: c.purl, version: c.version, matchType: out[i].from[0].matchType, index: out[i].from[0].index}}
		out[i].root = holder
	}
	return out
}

// minLayoutCopy is how many files a copy no candidate names must hold: the layout alone (a file
// at its path in the component, under a directory of the project) shows a copy only over several
// files.
const minLayoutCopy = 3

// vendorScore is how well a later candidate of a file names the component the file was copied
// from, 0 when it does not: 2 when the component's name or vendor is a directory of the file
// (ext/cpp-httplib-0.12.6 for yhirose/cpp-httplib, ext/nlohmann for nlohmann/json) or its stem
// (argparse.hpp for p-ranav/argparse), plus 1 when the file sits at its path in the component
// under a directory of the project (web/src/net.c from src/net.c), so the copy's root is not the
// project root. Only pkg:github components are copies the native group analyzes.
func vendorScore(file string, c fileMatch) int {
	if purlType(c.purl) != "github" {
		return 0
	}
	score := 0
	if root := instanceRoot(file, c.ossPath); root != "." && c.ossPath != "" && strings.HasSuffix(cleanScanPath(file), "/"+cleanScanPath(c.ossPath)) {
		score++
	}
	vendor, name := purlVendorName(c.purl)
	p := strings.ToLower(cleanScanPath(file))
	parts := strings.Split(p, "/")
	stem := strings.TrimSuffix(parts[len(parts)-1], path.Ext(p))
	names := func(seg string) bool {
		for _, n := range []string{name, vendor} {
			if n == "" || genericDirs[n] {
				continue
			}
			if seg == n || strings.HasPrefix(seg, n+"-") || strings.HasPrefix(seg, n+"_") || strings.HasPrefix(seg, n+".") {
				return true
			}
		}
		return false
	}
	if slices.ContainsFunc(parts[:len(parts)-1], names) || (name != "" && stem == name) {
		score += 2
	}
	return score
}

// genericDirs are directory names too common to say which component a file came from.
var genericDirs = map[string]bool{
	"src": true, "lib": true, "libs": true, "include": true, "common": true, "core": true, "ext": true,
	"external": true, "vendor": true, "third_party": true, "thirdparty": true, "deps": true,
	"contrib": true, "util": true, "utils": true, "source": true,
}

// purlVendorName are the namespace and name of a purl, lowercased.
func purlVendorName(purl string) (vendor, name string) {
	rest := strings.TrimPrefix(canonicalPurl(purl), "pkg:")
	parts := strings.Split(rest, "/")
	if len(parts) < 2 {
		return "", ""
	}
	name = strings.ToLower(parts[len(parts)-1])
	if len(parts) > 2 {
		vendor = strings.ToLower(parts[len(parts)-2])
	}
	return vendor, name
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
