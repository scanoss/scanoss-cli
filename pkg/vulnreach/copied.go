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
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/scanoss/reach/codeform"
	"go.yaml.in/yaml/v3"
)

// CopiedState says whether code copied into the project has the flaw of an advisory or its fix.
type CopiedState string

// The states of copied code. An advisory that could not be compared has none: the report leaves it
// out, and that is no answer about it.
const (
	// CopiedVulnerable: the copied functions are the ones from before the fix, in at least one of the
	// copies the project has.
	CopiedVulnerable CopiedState = "vulnerable"
	// CopiedFixed: every copied function the fix changed has the fix.
	CopiedFixed CopiedState = "fixed"
	// CopiedPartlyFixed: some copied functions have the fix and some do not.
	CopiedPartlyFixed CopiedState = "partly_fixed"
	// CopiedUndecided: a function of the fix is there, but it is clearly neither version.
	CopiedUndecided CopiedState = "undecided"
	// CopiedNotFound: every copied file was compared, and none has a function the fix changed.
	CopiedNotFound CopiedState = "not_found"
)

var copiedStates = map[codeform.State]CopiedState{
	codeform.Old:       CopiedVulnerable,
	codeform.New:       CopiedFixed,
	codeform.Mixed:     CopiedPartlyFixed,
	codeform.Undecided: CopiedUndecided,
	codeform.Absent:    CopiedNotFound,
}

// CopiedCode is the answer for one advisory of code found only in snippets: its functions, as the
// project has them, compared with the ones the fix changed.
type CopiedCode struct {
	// Purl and Version are the component the scan attributes the copied files to.
	Purl    string `json:"purl"`
	Version string `json:"version,omitempty"`
	// OriginPurl is the component the advisory is about, when it is not Purl: Purl carries a copy of
	// its code. State is then always CopiedVulnerable.
	OriginPurl string   `json:"origin_purl,omitempty"`
	Advisory   string   `json:"advisory"`
	Aliases    []string `json:"aliases,omitempty"`
	// Severity and Summary are the card's.
	Severity   string      `json:"severity,omitempty"`
	Summary    string      `json:"summary,omitempty"`
	State      CopiedState `json:"state"`
	FixCommits []string    `json:"fix_commits"`
	// Functions are those of every copy, so a fixed one may be beside the vulnerable one. It is empty
	// when State is CopiedNotFound.
	Functions []CopiedFunction `json:"functions"`
	// Reachability says whether the project runs the functions that have the flaw; nil when none
	// has it. See TraceCopied.
	Reachability *CopiedReach `json:"reachability,omitempty"`
}

// CopiedFunction is a function of the fix found in a file of the project.
type CopiedFunction struct {
	// Function is its name in the component, and Local in the project when it was renamed.
	Function  string      `json:"function"`
	Local     string      `json:"local_function,omitempty"`
	State     CopiedState `json:"state"`
	File      string      `json:"file"`
	StartLine int         `json:"start_line"`
	EndLine   int         `json:"end_line"`
}

// maxCopiedFile bounds a project file read for its functions.
const maxCopiedFile = 8 << 20

// copiedFrom is a component found only in snippets, with its files in the project.
type copiedFrom struct {
	purl, version string
	repo          string // see repositoryOf; "" when the purl names none
	files         []string
	// unread is set when a matched file cannot be compared: it may hold the functions the others do
	// not have.
	unread    bool
	functions []fileFunction
	named     map[string][]fileFunction
}

type fileFunction struct {
	file string
	codeform.Function
}

// JudgeCopied compares the files of the components flagged as snippet_only_match with the forms
// kept beside the cards of origin. The scan's version is not read: a snippet does not say which
// release it came from, which is why the code itself has to. Rulesets without forms give nothing.
//
// A component may carry code of another one, so its files are compared with the fixes of every
// project too, and what has the flaw of another project is reported with its OriginPurl.
func JudgeCopied(root string, flagged []FlaggedComponent, origin CardsOrigin) ([]CopiedCode, error) {
	components := copiedComponents(flagged)
	if len(components) == 0 {
		return nil, nil
	}
	var own, carried []CopiedCode
	read := false
	err := eachForms(origin.path, func(path string, f codeform.File) error {
		if !read {
			read = true
			if err := readCopied(root, components); err != nil {
				return err
			}
		}
		repos := repositoriesOf(f.FixCommits)
		var ownHere, carriedHere []CopiedCode
		for _, c := range components {
			if slices.Contains(repos, c.repo) {
				if found, ok := c.judge(f); ok {
					ownHere = append(ownHere, found)
				}
			} else if found, ok := c.judgeCarried(f); ok {
				carriedHere = append(carriedHere, found)
			}
		}
		if len(ownHere)+len(carriedHere) == 0 {
			return nil
		}
		severity, summary := cardWords(path, f.ID)
		for _, list := range [][]CopiedCode{ownHere, carriedHere} {
			for i := range list {
				list[i].Severity, list[i].Summary = severity, summary
			}
		}
		own, carried = append(own, ownHere...), append(carried, carriedHere...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	// The project that made the fix is named before one that only took it, such as a mirror.
	slices.SortStableFunc(carried, func(a, b CopiedCode) int { return cmp.Compare(b.fixedAtOrigin(), a.fixedAtOrigin()) })
	out := own
	for _, c := range carried {
		// One flaw is one answer: the one of the component it is about, then the first origin.
		if !slices.ContainsFunc(out, func(have CopiedCode) bool { return have.answers(c) }) {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b CopiedCode) int {
		return cmp.Or(cmp.Compare(a.Purl, b.Purl), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Advisory, b.Advisory))
	})
	return out, nil
}

// copiedComponents are the flagged components with a file that can be compared.
func copiedComponents(flagged []FlaggedComponent) []*copiedFrom {
	var out []*copiedFrom
	for _, f := range flagged {
		if f.Reason != FlagSnippetOnly {
			continue
		}
		at := slices.IndexFunc(out, func(c *copiedFrom) bool { return c.purl == f.Purl && c.version == f.Version })
		if at < 0 {
			at = len(out)
			out = append(out, &copiedFrom{purl: f.Purl, version: f.Version, repo: repositoryOf(f.Purl)})
		}
		c := out[at]
		for _, file := range f.Files {
			switch p := cleanScanPath(file.Path); {
			case !codeform.Supported(p):
				c.unread = true
			case !slices.Contains(c.files, p):
				c.files = append(c.files, p)
			}
		}
	}
	return slices.DeleteFunc(out, func(c *copiedFrom) bool { return len(c.files) == 0 })
}

// readCopied parses the files of the components, each once.
func readCopied(root string, components []*copiedFrom) error {
	project, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer func() { _ = project.Close() }()
	parsed, failed := map[string][]codeform.Function{}, map[string]bool{}
	for _, c := range components {
		c.named = map[string][]fileFunction{}
		for _, file := range c.files {
			if _, ok := parsed[file]; !ok {
				fns, err := readFunctions(project, file)
				if err != nil {
					slog.Warn("copied code not compared", "file", file, "reason", err)
				}
				parsed[file], failed[file] = fns, err != nil
			}
			c.unread = c.unread || failed[file]
			for _, fn := range parsed[file] {
				ff := fileFunction{file, fn}
				c.functions = append(c.functions, ff)
				c.named[fn.Name] = append(c.named[fn.Name], ff)
			}
		}
	}
	return nil
}

// judge compares the component with a fix of its own project. ok is false when there is no answer.
func (c *copiedFrom) judge(f codeform.File) (CopiedCode, bool) {
	found, state := c.compare(f, func(codeform.Form) []fileFunction { return c.functions })
	return found, state != codeform.Absent || !c.unread
}

// minCarried is the size, in runs of tokens, from which a function can say that the code comes from
// another project: a shorter one, such as a conversion or a getter, is written the same in many.
const minCarried = 30

// judgeCarried compares the component with a fix of another project. Only the flaw is an answer,
// and only in functions that kept their name: across projects, code that is merely alike is common.
func (c *copiedFrom) judgeCarried(f codeform.File) (CopiedCode, bool) {
	found, state := c.compare(f, func(form codeform.Form) []fileFunction {
		if vendored(form.File) || form.Common.Count+form.Gone.Count < minCarried {
			return nil
		}
		return c.named[form.Function]
	})
	found.OriginPurl = f.Purl
	return found, state == codeform.Old
}

// compare judges every form of f against the functions candidates gives for it, file by file. A
// project may hold several copies of the code: one with the flaw is the answer, whatever the others have.
func (c *copiedFrom) compare(f codeform.File, candidates func(codeform.Form) []fileFunction) (CopiedCode, codeform.State) {
	found := CopiedCode{Purl: c.purl, Version: c.version, Advisory: f.ID, Aliases: f.Aliases, FixCommits: f.FixCommits, Functions: []CopiedFunction{}}
	var all []codeform.State
	copies := map[string][]codeform.State{}
	several := false
	for _, form := range f.Forms {
		in, seen := candidates(form), map[string]bool{}
		for len(in) > 0 {
			file, n := in[0].file, 0
			var fns []codeform.Function
			for ; n < len(in) && in[n].file == file; n++ {
				fns = append(fns, in[n].Function)
			}
			in = in[n:]
			m := codeform.Judge(form, fns)
			if m.State == codeform.Absent {
				continue
			}
			at := copyOf(file, f.Forms)
			seen[at] = true
			all, copies[at] = append(all, m.State), append(copies[at], m.State)
			fn := CopiedFunction{Function: form.Function, State: copiedStates[m.State], File: file, StartLine: m.StartLine, EndLine: m.EndLine}
			if m.Function != form.Function {
				fn.Local = m.Function
			}
			found.Functions = append(found.Functions, fn)
		}
		several = several || len(seen) > 1
	}
	state := codeform.Combine(all)
	// Files that share no function may be parts of one copy moved to other directories.
	if several {
		for _, states := range copies {
			if codeform.Combine(states) == codeform.Old {
				state = codeform.Old
			}
		}
	}
	found.State = copiedStates[state]
	return found, state
}

// copyOf names the copy of the fixed project a file belongs to: the directory its files hang from and
// the directories of the fix that directory stands for, so that "a/head.c" and "a/src/head.c" are two
// copies of "src/head.c". It is the file itself when its path ends like none of the fix.
func copyOf(file string, forms []codeform.Form) string {
	parts, longest, standsFor := strings.Split(file, "/"), 0, ""
	for _, form := range forms {
		of, n := strings.Split(form.File, "/"), 0
		for n < min(len(parts), len(of)) && parts[len(parts)-1-n] == of[len(of)-1-n] {
			n++
		}
		if n > longest {
			longest, standsFor = n, strings.Join(of[:len(of)-n], "/")
		}
	}
	if longest == 0 {
		return file
	}
	return strings.Join(parts[:len(parts)-longest], "/") + "/:" + standsFor
}

// answers reports whether c already says what the carried o would: the flaw is the same one, by id
// or alias, and either it is of the same component or c has the files o found it in.
func (c CopiedCode) answers(o CopiedCode) bool {
	ids := append([]string{o.Advisory}, o.Aliases...)
	if !slices.Contains(ids, c.Advisory) && !slices.ContainsFunc(c.Aliases, func(a string) bool { return slices.Contains(ids, a) }) {
		return false
	}
	if c.Purl == o.Purl && c.Version == o.Version {
		return true
	}
	return c.OriginPurl == "" && !slices.ContainsFunc(o.Functions, func(fn CopiedFunction) bool {
		return fn.State == CopiedVulnerable && !slices.ContainsFunc(c.Functions, func(have CopiedFunction) bool { return have.File == fn.File })
	})
}

// fixedAtOrigin is 1 when a commit of the fix is in the repository of OriginPurl, else 0.
func (c CopiedCode) fixedAtOrigin() int {
	if slices.Contains(repositoriesOf(c.FixCommits), repositoryOf(c.OriginPurl)) {
		return 1
	}
	return 0
}

// repositoriesOf are the repositories of fix commits, "owner/repo" in lower case.
func repositoriesOf(commits []string) []string {
	var repos []string
	for _, ref := range commits {
		repo, _, _ := strings.Cut(strings.ToLower(ref), "@")
		if !slices.Contains(repos, repo) {
			repos = append(repos, repo)
		}
	}
	return repos
}

// vendoredDirs are the usual names of the directory a project keeps other projects' code in.
var vendoredDirs = map[string]bool{
	"3rdparty": true, "3rd_party": true, "3rd-party": true, "third_party": true, "third-party": true, "thirdparty": true,
	"vendor": true, "vendored": true, "_vendor": true, "_vendored": true, "deps": true, "external": true, "externals": true, "extern": true,
	"extlib": true, "extlibs": true, "contrib": true, "bundled": true, "submodules": true,
}

// vendored reports whether the file of a fix is itself a copy of another project's code: the
// advisory is then about the project that carries it, not about the code.
func vendored(file string) bool {
	dirs := strings.Split(strings.ToLower(file), "/")
	return slices.ContainsFunc(dirs[:len(dirs)-1], func(d string) bool { return vendoredDirs[d] })
}

// cardWords are the severity and the message of the card a forms file belongs to, or "" when the
// card does not say.
func cardWords(formsPath, advisory string) (severity, summary string) {
	data, err := os.ReadFile(strings.TrimSuffix(formsPath, codeform.Ext) + ".cards") //nolint:gosec // a file of the ruleset
	if err != nil {
		return "", ""
	}
	var card struct {
		Rules map[string]struct {
			Severity string `yaml:"severity"`
			Message  string `yaml:"message"`
		} `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &card); err != nil {
		return "", ""
	}
	rule := card.Rules["vuln."+advisory]
	return rule.Severity, rule.Message
}

// repositoryOf is the GitHub repository a purl names, "owner/repo" in lower case, or "". Forms name
// their repository by the fix commits, so pkg:github and pkg:golang purls of one project meet.
func repositoryOf(purl string) string {
	rest := strings.ToLower(canonicalPurl(purl))
	for _, prefix := range []string{"pkg:github/", "pkg:golang/github.com/"} {
		if after, ok := strings.CutPrefix(rest, prefix); ok {
			if parts := strings.Split(after, "/"); len(parts) >= 2 {
				return parts[0] + "/" + parts[1]
			}
		}
	}
	return ""
}

// readFunctions parses one file of the project. project keeps a scan result from naming a file
// outside it, by its path or through a link.
func readFunctions(project *os.Root, file string) ([]codeform.Function, error) {
	f, err := project.Open(filepath.FromSlash(file))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	src, err := io.ReadAll(io.LimitReader(f, maxCopiedFile+1))
	if err != nil {
		return nil, err
	}
	if len(src) > maxCopiedFile {
		return nil, fmt.Errorf("larger than %d bytes", maxCopiedFile)
	}
	return codeform.Functions(file, src)
}

// eachForms calls fn with every stored forms file of the ruleset in dir that has forms. The ones
// that do not read are skipped with one warning: a newer ruleset may use a format or a language
// this release cannot.
func eachForms(dir string, fn func(path string, f codeform.File) error) error {
	unread := 0
	var first error
	defer func() {
		if unread > 0 {
			slog.Warn("forms of fixes not read; a newer release may read them", "files", unread, "first", first)
		}
	}()
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(p) != codeform.Ext {
			return nil
		}
		data, err := os.ReadFile(p) //nolint:gosec // a file of the ruleset
		if err != nil {
			return err
		}
		f, err := codeform.ReadFile(data)
		if err != nil {
			if unread++; first == nil {
				first = fmt.Errorf("%s: %w", filepath.Base(p), err)
			}
			return nil
		}
		if len(f.Forms) > 0 {
			return fn(p, f)
		}
		return nil
	})
}
