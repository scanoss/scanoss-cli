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

package parsers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ErrConanfilePyNotSupported is returned for a conanfile.py. It is Python code
// that declares its requirements at run time (conditions, loops, helper
// functions), so reading it would mean either guessing from its text or running
// it, and this package does neither. Returning an error, rather than an empty
// result, keeps a project whose only Conan file is a conanfile.py from looking
// like one that declares no dependencies: callers see the file in the failed map
// of DependencyParser.ParseFiles. Run "conan lock create ." and commit the
// conan.lock, which this package reads.
var ErrConanfilePyNotSupported = errors.New("conanfile.py is Python code and is not read; " +
	"commit a conan.lock (conan lock create .) or declare the requirements in a conanfile.txt")

// conanIdent is what Conan accepts in a package name, a version, a user and a
// channel.
var conanIdent = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_+.\-]*$`)

// conanSectionHeader matches "[requires]", "[tool_requires]" and so on.
var conanSectionHeader = regexp.MustCompile(`^\[([a-z_]{2,50})\]`)

// conanRef is a Conan reference, name/version@user/channel#rrev%timestamp,
// where everything after the version is optional.
type conanRef struct {
	name    string
	version string // exact version; empty when the reference is a version range
	rng     string // the range without its brackets, e.g. ">=1.0 <2"
	user    string
	channel string
}

// parseConanRef reads a reference as written in a conanfile.txt requirement or
// a conan.lock entry. Everything from the first "#" is dropped: the recipe
// revision and the lockfile timestamp pin a build of the recipe, not a version,
// and in a conanfile.txt the same character starts a comment. A reference that is
// not name/version is not one (ok is false).
func parseConanRef(s string) (conanRef, bool) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '#'); i >= 0 { // recipe revision (and %timestamp after it)
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	left, right, _ := strings.Cut(s, "@")
	name, version, ok := strings.Cut(left, "/")
	if !ok || !conanIdent.MatchString(name) {
		return conanRef{}, false
	}

	ref := conanRef{name: name}
	if strings.HasPrefix(version, "[") && strings.HasSuffix(version, "]") {
		ref.rng = strings.TrimSpace(version[1 : len(version)-1])
		if ref.rng == "" {
			return conanRef{}, false
		}
	} else if conanIdent.MatchString(version) {
		ref.version = version
	} else {
		return conanRef{}, false
	}

	// "@" alone, "@_/_" and a missing "@user/channel" all mean no user or channel.
	if right != "" {
		user, channel, _ := strings.Cut(right, "/")
		for _, part := range []*string{&user, &channel} {
			if *part == "_" {
				*part = ""
			}
			if *part != "" && !conanIdent.MatchString(*part) {
				return conanRef{}, false
			}
		}
		ref.user, ref.channel = user, channel
	}
	return ref, true
}

// ParseConanReference reads a Conan reference with an exact version, as it
// appears in a conan.lock, and returns the package name and version. The user,
// the channel, the recipe revision and the timestamp are not part of either. A
// reference with a version range, or one that is not name/version, is not ok.
func ParseConanReference(s string) (name, version string, ok bool) {
	ref, ok := parseConanRef(s)
	if !ok || ref.version == "" {
		return "", "", false
	}
	return ref.name, ref.version, true
}

// purl builds the Package URL of the reference following the purl spec for the
// conan type: pkg:conan/name@version, with the user and the channel as
// qualifiers (the spec names them "user" and "channel", and qualifiers are
// sorted by key). A version range is not a version, so it gives a purl without
// one; the range goes in LocalPurl.Requirement. The recipe revision is left out:
// it names a build of the version, and the purl of the version is what the
// SCANOSS services resolve.
func (r conanRef) purl() string {
	var b strings.Builder
	b.WriteString("pkg:conan/")
	b.WriteString(r.name)
	if r.version != "" {
		b.WriteString("@")
		b.WriteString(r.version)
	}
	sep := "?"
	if r.channel != "" {
		b.WriteString(sep + "channel=" + url.QueryEscape(r.channel))
		sep = "&"
	}
	if r.user != "" {
		b.WriteString(sep + "user=" + url.QueryEscape(r.user))
	}
	return b.String()
}

// requirement is the version specifier of the entry: the exact version, or the
// range.
func (r conanRef) requirement() string {
	if r.version != "" {
		return r.version
	}
	return r.rng
}

// conanScopeDev says which requirement scopes only serve to build or test the
// project, which its users never install: Conan's tool (build) requirements,
// its test requirements and the recipe helpers a conanfile.py imports.
var conanScopeDev = map[string]bool{
	"tool_requires":   true,
	"build_requires":  true,
	"test_requires":   true,
	"python_requires": true,
}

// conanSeen drops the entries of one file that repeat a purl in the same scope.
type conanSeen map[string]bool

func (s conanSeen) first(purl, scope string) bool {
	key := scope + "\x00" + purl
	if s[key] {
		return false
	}
	s[key] = true
	return true
}

// ParseConanfileTxt parses a conanfile.txt. It reads the [requires],
// [tool_requires], [build_requires] (Conan 1 spelling) and [test_requires]
// sections and ignores the others ([generators], [options], [layout],
// [imports]). Tool and test requirements are Dev. A line that is not a
// reference is skipped, so one bad line does not hide the rest.
//
// An exact reference gives a purl with its version. A version range, such as
// poco/[>=1.0 <2], is a requirement and not a version: the purl has none and
// the range is the Requirement.
func ParseConanfileTxt(fileContent []byte, filePath string) (*LocalDependency, error) {
	result := &LocalDependency{
		File:     filePath,
		FileType: GetFileType(filepath.Base(filePath)),
		Purls:    []LocalPurl{},
	}
	fileContent = bytes.TrimPrefix(fileContent, []byte("\xef\xbb\xbf"))
	seen := conanSeen{}
	section := ""

	for i, raw := range strings.Split(string(fileContent), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = ""
			if m := conanSectionHeader.FindStringSubmatch(line); m != nil {
				section = m[1]
			}
			continue
		}
		switch section {
		case "requires", "tool_requires", "build_requires", "test_requires":
		default:
			continue
		}
		ref, ok := parseConanRef(line)
		if !ok {
			continue
		}
		purl := ref.purl()
		if !seen.first(purl+"\x00"+ref.rng, section) {
			continue
		}
		result.Purls = append(result.Purls, LocalPurl{
			Purl:         purl,
			Requirement:  ref.requirement(),
			Scope:        section,
			Dev:          conanScopeDev[section],
			Line:         i + 1,
			DeclaredText: line,
		})
	}
	return result, nil
}

// conanLockSections are the lists of a conan.lock (Conan 2) that hold
// packages, in the order the lockfile writes them. "config_requires" and
// "overrides" are left out: the first locks configuration packages (profiles
// and settings, not code) and the second repeats references already in the
// lists.
var conanLockSections = []string{"requires", "build_requires", "python_requires"}

// conanLocator finds the line of a string in the JSON text, moving forward so
// the same reference listed in two sections gets two lines.
type conanLocator struct {
	content []byte
	cursor  int
}

func (l *conanLocator) seek(key string) {
	if i := bytes.Index(l.content, []byte(strconv.Quote(key))); i >= 0 {
		l.cursor = i
	}
}

// line returns the line and text of the next occurrence of s as a JSON
// string, or 0 and "" if it cannot be found.
func (l *conanLocator) line(s string) (int, string) {
	needle := []byte(strconv.Quote(s))
	i := bytes.Index(l.content[l.cursor:], needle)
	if i < 0 {
		i = bytes.Index(l.content, needle)
		if i < 0 {
			return 0, ""
		}
		l.cursor = i + len(needle)
		return offsetToLine(l.content, i), lineTextAt(l.content, i)
	}
	i += l.cursor
	l.cursor = i + len(needle)
	return offsetToLine(l.content, i), lineTextAt(l.content, i)
}

// ParseConanLock parses a conan.lock of Conan 2 (a "requires", "build_requires"
// and "python_requires" list of references with their recipe revision and
// timestamp) or of Conan 1 (a "graph_lock" of numbered nodes). The versions in
// a lockfile are exact and win over the ranges of the conanfile.
//
// Build and python requirements are Dev. A Conan 2 lockfile is a flat list: it
// does not say which packages the conanfile declares or how they depend on
// each other. A Conan 1 lockfile records both, so there a package only a tool
// requirement reaches is Dev even when it is not listed under "build_requires".
// Invalid JSON, or a list that is not a list, is an error.
func ParseConanLock(fileContent []byte, filePath string) (*LocalDependency, error) {
	result := &LocalDependency{
		File:     filePath,
		FileType: GetFileType(filepath.Base(filePath)),
		Purls:    []LocalPurl{},
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimPrefix(fileContent, []byte("\xef\xbb\xbf")), &doc); err != nil {
		return nil, fmt.Errorf("conan.lock is not valid JSON: %w", err)
	}
	loc := &conanLocator{content: fileContent}
	seen := conanSeen{}

	if raw, ok := doc["graph_lock"]; ok {
		if err := parseConanLockV1(raw, loc, seen, result); err != nil {
			return nil, err
		}
		return result, nil
	}

	for _, section := range conanLockSections {
		raw, ok := doc[section]
		if !ok {
			continue
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, fmt.Errorf("conan.lock %q is not a list: %w", section, err)
		}
		loc.seek(section)
		for _, entry := range entries {
			// An entry is "ref", or ["ref", {package ids}] when the lock also pins binaries.
			var ref string
			if err := json.Unmarshal(entry, &ref); err != nil {
				var pair []json.RawMessage
				if json.Unmarshal(entry, &pair) != nil || len(pair) == 0 || json.Unmarshal(pair[0], &ref) != nil {
					continue
				}
			}
			addConanLockEntry(result, loc, seen, ref, section, conanScopeDev[section])
		}
	}
	return result, nil
}

func addConanLockEntry(result *LocalDependency, loc *conanLocator, seen conanSeen, text, scope string, dev bool) {
	ref, ok := parseConanRef(text)
	if !ok {
		return
	}
	purl := ref.purl()
	line, declared := loc.line(text)
	if !seen.first(purl+"\x00"+ref.rng, scope) {
		return
	}
	result.Purls = append(result.Purls, LocalPurl{
		Purl:         purl,
		Requirement:  ref.requirement(),
		Scope:        scope,
		Dev:          dev,
		Line:         line,
		DeclaredText: declared,
	})
}

// conanNodeV1 is one node of a Conan 1 graph lock. Requires and BuildRequires
// hold the ids of the nodes it depends on.
type conanNodeV1 struct {
	Ref           string   `json:"ref"`
	Requires      []string `json:"requires"`
	BuildRequires []string `json:"build_requires"`
}

func parseConanLockV1(raw json.RawMessage, loc *conanLocator, seen conanSeen, result *LocalDependency) error {
	var graph struct {
		Nodes map[string]conanNodeV1 `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &graph); err != nil {
		return fmt.Errorf("conan.lock graph_lock is not valid: %w", err)
	}

	ids := make([]string, 0, len(graph.Nodes))
	referenced := map[string]bool{}
	for id, n := range graph.Nodes {
		ids = append(ids, id)
		for _, dep := range n.Requires {
			referenced[dep] = true
		}
		for _, dep := range n.BuildRequires {
			referenced[dep] = true
		}
	}
	// The file lists the nodes by number.
	sort.Slice(ids, func(i, j int) bool {
		a, errA := strconv.Atoi(ids[i])
		b, errB := strconv.Atoi(ids[j])
		if errA != nil || errB != nil {
			return ids[i] < ids[j]
		}
		return a < b
	})

	// A runtime package is one the project reaches through "requires" edges
	// alone; a package that needs a build_requires edge on the way is a tool.
	runtime := map[string]bool{}
	var queue []string
	for _, id := range ids {
		if !referenced[id] { // the project's own node: nothing depends on it
			runtime[id] = true
			queue = append(queue, id)
		}
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, dep := range graph.Nodes[id].Requires {
			if _, ok := graph.Nodes[dep]; ok && !runtime[dep] {
				runtime[dep] = true
				queue = append(queue, dep)
			}
		}
	}

	loc.seek("nodes")
	for _, id := range ids {
		n := graph.Nodes[id]
		if n.Ref == "" || !referenced[id] { // the project itself, not a dependency
			continue
		}
		scope, dev := "requires", false
		if !runtime[id] {
			scope, dev = "build_requires", true
		}
		addConanLockEntry(result, loc, seen, n.Ref, scope, dev)
	}
	return nil
}

// ParseConanfilePy always fails with ErrConanfilePyNotSupported: a
// conanfile.py is code, which this package does not run or guess at.
func ParseConanfilePy(_ []byte, _ string) (*LocalDependency, error) {
	return nil, ErrConanfilePyNotSupported
}

// ParseConan is the main entry point for parsing Conan files.
func ParseConan(fileContent []byte, filePath string) (*LocalDependency, error) {
	switch filepath.Base(filePath) {
	case "conanfile.txt":
		return ParseConanfileTxt(fileContent, filePath)
	case "conan.lock":
		return ParseConanLock(fileContent, filePath)
	case "conanfile.py":
		return ParseConanfilePy(fileContent, filePath)
	default:
		return &LocalDependency{
			File:  filePath,
			Purls: []LocalPurl{},
		}, nil
	}
}
