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
)

// CopiedState says whether code copied into the project has the flaw of an advisory or its fix.
type CopiedState string

// The states of copied code. An advisory that could not be compared has none: the report leaves it
// out, and that is no answer about it.
const (
	// CopiedVulnerable: the copied functions are the ones from before the fix.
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

// CopiedCode is the answer for one advisory of a component found only in snippets: its functions,
// as the project has them, compared with the ones its fix changed.
type CopiedCode struct {
	Purl       string      `json:"purl"`
	Version    string      `json:"version,omitempty"`
	Advisory   string      `json:"advisory"`
	Aliases    []string    `json:"aliases,omitempty"`
	State      CopiedState `json:"state"`
	FixCommits []string    `json:"fix_commits"`
	// Functions is empty when State is CopiedNotFound.
	Functions []CopiedFunction `json:"functions"`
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

// JudgeCopied compares the files of the components flagged as snippet_only_match with the forms
// kept beside the cards of origin. The scan's version is not read: a snippet does not say which
// release it came from, which is why the code itself has to. Rulesets without forms give nothing.
func JudgeCopied(root string, flagged []FlaggedComponent, origin CardsOrigin) ([]CopiedCode, error) {
	type copied struct {
		purl, version string
		files         []string
		// unread is set when a matched file cannot be compared: it may hold the functions the
		// others do not have.
		unread bool
	}
	byRepo := map[string][]*copied{}
	for _, f := range flagged {
		repo := repositoryOf(f.Purl)
		if f.Reason != FlagSnippetOnly || repo == "" {
			continue
		}
		at := slices.IndexFunc(byRepo[repo], func(c *copied) bool { return c.purl == f.Purl && c.version == f.Version })
		if at < 0 {
			at = len(byRepo[repo])
			byRepo[repo] = append(byRepo[repo], &copied{purl: f.Purl, version: f.Version})
		}
		c := byRepo[repo][at]
		for _, file := range f.Files {
			switch p := cleanScanPath(file.Path); {
			case !codeform.Supported(p):
				c.unread = true
			case !slices.Contains(c.files, p):
				c.files = append(c.files, p)
			}
		}
	}
	for repo, cs := range byRepo {
		if !slices.ContainsFunc(cs, func(c *copied) bool { return len(c.files) > 0 }) {
			delete(byRepo, repo)
		}
	}
	if len(byRepo) == 0 {
		return nil, nil
	}

	project, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = project.Close() }()
	functions, failed := map[string][]codeform.Function{}, map[string]bool{}
	// functionsOf reads a file the first time a fix is compared with it. ok is false for one that
	// cannot be compared.
	functionsOf := func(file string) (fns []codeform.Function, ok bool) {
		if _, read := functions[file]; !read {
			fns, err := readFunctions(project, file)
			if err != nil {
				slog.Warn("copied code not compared", "file", file, "reason", err)
			}
			functions[file], failed[file] = fns, err != nil
		}
		return functions[file], !failed[file]
	}

	var out []CopiedCode
	err = eachForms(origin.path, func(f codeform.File) {
		var repos []string
		for _, ref := range f.FixCommits {
			repo, _, _ := strings.Cut(strings.ToLower(ref), "@")
			if !slices.Contains(repos, repo) {
				repos = append(repos, repo)
			}
		}
		for _, repo := range repos {
			for _, c := range byRepo[repo] {
				found := CopiedCode{Purl: c.purl, Version: c.version, Advisory: f.ID, Aliases: f.Aliases, FixCommits: f.FixCommits, Functions: []CopiedFunction{}}
				var states []codeform.State
				for _, form := range f.Forms {
					for _, file := range c.files {
						fns, ok := functionsOf(file)
						c.unread = c.unread || !ok
						m := codeform.Judge(form, fns)
						if m.State == codeform.Absent {
							continue
						}
						states = append(states, m.State)
						fn := CopiedFunction{Function: form.Function, State: copiedStates[m.State], File: file, StartLine: m.StartLine, EndLine: m.EndLine}
						if m.Function != form.Function {
							fn.Local = m.Function
						}
						found.Functions = append(found.Functions, fn)
					}
				}
				if len(states) == 0 && c.unread {
					continue
				}
				found.State = copiedStates[codeform.Combine(states)]
				out = append(out, found)
			}
		}
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b CopiedCode) int {
		return cmp.Or(cmp.Compare(a.Purl, b.Purl), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Advisory, b.Advisory))
	})
	return out, nil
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

// eachForms calls fn with every stored forms file of the ruleset in dir that has forms. One that
// does not read is skipped with a warning: a newer ruleset may use a format this release cannot.
func eachForms(dir string, fn func(codeform.File)) error {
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
			slog.Warn("forms of a fix not read", "file", filepath.Base(p), "reason", err)
			return nil
		}
		if len(f.Forms) > 0 {
			fn(f)
		}
		return nil
	})
}
