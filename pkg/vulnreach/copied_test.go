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
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/scanoss/reach/codeform"
)

const (
	unsafeCopy = `#include "own.h"
int read_header(struct reader *r, const char *buf, int len) {
	int size = decode_size(buf);
	char *out = alloc(r, HEADER_MAX);
	copy_bytes(out, buf + 4, size);
	r->header = out;
	r->length = size;
	return finish(r, out, size);
}
`
	fixedCopy = `#include "own.h"
int read_header(struct reader *r, const char *buf, int len) {
	int size = decode_size(buf);
	if (size < 0 || size > HEADER_MAX || size > len - 4) {
		set_error(r, "bad header size");
		return -1;
	}
	char *out = alloc(r, size + 1);
	copy_bytes(out, buf + 4, size);
	r->header = out;
	r->length = size;
	return finish(r, out, size);
}
`
)

// formsRuleset is a ruleset directory with the forms of one fix, of acme/reader.
func formsRuleset(t *testing.T) CardsOrigin {
	t.Helper()
	forms, err := codeform.Compile("src/reader.c", []byte(unsafeCopy), []byte(fixedCopy))
	if err != nil || len(forms) != 1 {
		t.Fatalf("compile: %d forms, %v", len(forms), err)
	}
	data, err := json.Marshal(codeform.File{Format: codeform.Format, ID: "CVE-2099-0001", Purl: "pkg:github/acme/reader",
		Aliases: []string{"GHSA-aaaa-bbbb-cccc"}, FixCommits: []string{"Acme/reader@" + strings.Repeat("a", 40)}, Forms: forms})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	put(t, filepath.Join(dir, "cards/c/github/acme/reader/CVE-2099-0001.forms"), string(data))
	put(t, filepath.Join(dir, "cards/c/github/acme/reader/CVE-2099-0002.forms"), `{"format":"scanoss-forms/99"}`)
	return CardsOrigin{path: dir}
}

func snippetOf(purl string, files ...string) FlaggedComponent {
	f := FlaggedComponent{Purl: purl, Version: "1.0", Reason: FlagSnippetOnly}
	for _, p := range files {
		f.Files = append(f.Files, InstanceFile{Path: p, MatchType: MatchSnippet})
	}
	return f
}

func TestJudgeCopied(t *testing.T) {
	origin := formsRuleset(t)
	root := t.TempDir()
	put(t, filepath.Join(root, "vulnerable.c"), unsafeCopy)
	put(t, filepath.Join(root, "renamed.c"), strings.ReplaceAll(unsafeCopy, "read_header", "own_read"))
	put(t, filepath.Join(root, "fixed.c"), fixedCopy)
	put(t, filepath.Join(root, "other.c"), "int add(int a, int b) { int c = a + b; log_value(c); return c; }\n")
	put(t, filepath.Join(root, "empty.h"), "#define HEADER_MAX 64\n")
	const purl = "pkg:github/acme/reader"

	for name, tc := range map[string]struct {
		flagged FlaggedComponent
		want    CopiedState // "" when the report says nothing
	}{
		"the flaw":                      {snippetOf(purl, "vulnerable.c"), CopiedVulnerable},
		"the fix":                       {snippetOf(purl, "fixed.c"), CopiedFixed},
		"a copy of each":                {snippetOf(purl, "fixed.c", "vulnerable.c"), CopiedPartlyFixed},
		"the Go purl of the project":    {snippetOf("pkg:golang/github.com/acme/reader/v2", "vulnerable.c"), CopiedVulnerable},
		"another function":              {snippetOf(purl, "other.c"), CopiedNotFound},
		"another function and the flaw": {snippetOf(purl, "other.c", "vulnerable.c"), CopiedVulnerable},
		"another function and a file that is not there":    {snippetOf(purl, "other.c", "gone.c"), ""},
		"another function and a language it does not read": {snippetOf(purl, "other.c", "tool.py"), ""},
		"another function and a file without functions":    {snippetOf(purl, "other.c", "empty.h"), CopiedNotFound},
		"the flaw and a file that is not there":            {snippetOf(purl, "vulnerable.c", "gone.c"), CopiedVulnerable},
		"a file outside the project":                       {snippetOf(purl, "../vulnerable.c"), ""},
		"a file that is not there":                         {snippetOf(purl, "gone.c"), ""},
		"a component matched by files":                     {FlaggedComponent{Purl: purl, Reason: FlagNoVersion, Files: []InstanceFile{{Path: "vulnerable.c", MatchType: MatchFile}}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := JudgeCopied(root, []FlaggedComponent{tc.flagged}, origin)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("got %+v, want nothing", got)
				}
				return
			}
			if len(got) != 1 || got[0].State != tc.want || got[0].Advisory != "CVE-2099-0001" || got[0].Purl != tc.flagged.Purl {
				t.Fatalf("got %+v, want one %s", got, tc.want)
			}
		})
	}

	got, err := JudgeCopied(root, []FlaggedComponent{snippetOf(purl, "renamed.c")}, origin)
	if err != nil || len(got) != 1 {
		t.Fatalf("renamed copy: %+v, %v", got, err)
	}
	if f := got[0].Functions[0]; f.Function != "read_header" || f.Local != "own_read" || f.File != "renamed.c" || f.StartLine != 2 || f.EndLine != 9 {
		t.Errorf("function of the renamed copy: %+v", f)
	}

	// A link inside the project does not lead the read out of it.
	outside := t.TempDir()
	put(t, filepath.Join(outside, "secret.c"), unsafeCopy)
	if err := os.Symlink(filepath.Join(outside, "secret.c"), filepath.Join(root, "link.c")); err == nil {
		if got, err := JudgeCopied(root, []FlaggedComponent{snippetOf(purl, "link.c")}, origin); err != nil || len(got) != 0 {
			t.Errorf("link out of the project: %+v, %v", got, err)
		}
	}
}

// A component may carry another project's code: its flaw is reported with the project it comes from.
func TestJudgeCopiedCarried(t *testing.T) {
	origin := formsRuleset(t)
	put(t, filepath.Join(origin.path, "cards/c/github/acme/reader/CVE-2099-0001.cards"),
		"format: scanoss-cards/3\nrules:\n  vuln.CVE-2099-0001:\n    severity: HIGH\n    message: 'acme/reader: a long header overflows.'\n")
	forms, err := codeform.Compile("deps/reader/reader.c", []byte(unsafeCopy), []byte(fixedCopy))
	if err != nil {
		t.Fatal(err)
	}
	// The advisory of a project that carries reader itself, and one more of the same flaw.
	for _, f := range []codeform.File{
		{ID: "OSV-2099-1", Purl: "pkg:github/acme/bundle", FixCommits: []string{"acme/bundle@" + strings.Repeat("b", 40)}, Forms: forms},
		{ID: "CVE-2099-0001", Purl: "pkg:github/acme/amirror", FixCommits: []string{"acme/upstream@" + strings.Repeat("c", 40)}, Forms: []codeform.Form{withFile(forms[0], "reader.c")}},
	} {
		f.Format = codeform.Format
		data, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(origin.path, "cards/c", strings.TrimPrefix(f.Purl, "pkg:"), f.ID+codeform.Ext), string(data))
	}
	root := t.TempDir()
	put(t, filepath.Join(root, "vulnerable.c"), unsafeCopy)
	put(t, filepath.Join(root, "fixed.c"), fixedCopy)
	put(t, filepath.Join(root, "renamed.c"), strings.ReplaceAll(unsafeCopy, "read_header", "own_read"))
	const writer, reader = "pkg:github/acme/writer", "pkg:github/acme/reader"

	for name, tc := range map[string]struct {
		flagged []FlaggedComponent
		want    []string // purl of each answer that has an origin
	}{
		"the flaw":                              {[]FlaggedComponent{snippetOf(writer, "vulnerable.c")}, []string{writer}},
		"a component outside GitHub":            {[]FlaggedComponent{snippetOf("pkg:npm/writer", "vulnerable.c")}, []string{"pkg:npm/writer"}},
		"the fix":                               {[]FlaggedComponent{snippetOf(writer, "fixed.c")}, nil},
		"the flaw in one copy and not in other": {[]FlaggedComponent{snippetOf(writer, "fixed.c", "vulnerable.c")}, nil},
		"a renamed function":                    {[]FlaggedComponent{snippetOf(writer, "renamed.c")}, nil},
		"a file the project itself answers for": {[]FlaggedComponent{snippetOf(writer, "vulnerable.c"), snippetOf(reader, "vulnerable.c")}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			all, err := JudgeCopied(root, tc.flagged, origin)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, c := range all {
				if c.OriginPurl == "" {
					continue
				}
				got = append(got, c.Purl)
				if c.OriginPurl != reader || c.Advisory != "CVE-2099-0001" || c.State != CopiedVulnerable || c.Severity != "HIGH" || c.Summary != "acme/reader: a long header overflows." {
					t.Errorf("answer %+v", c)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func withFile(f codeform.Form, file string) codeform.Form {
	f.File = file
	return f
}

// The comparison is no verdict: it is in the JSON and the table, and never fails a run.
func TestCopiedCodeInReport(t *testing.T) {
	report := &Report{CopiedCode: []CopiedCode{{Purl: "pkg:github/acme/reader", Advisory: "CVE-2099-0001", State: CopiedVulnerable,
		Functions: []CopiedFunction{{Function: "read_header", State: CopiedVulnerable, File: "a.c", StartLine: 2, EndLine: 9}}}}}
	table, err := Render(report, FormatTable, "p")
	if err != nil || !strings.Contains(table, "github/acme/reader  CVE-2099-0001: has the vulnerable code (read_header at a.c:2)") {
		t.Errorf("table: %v\n%s", err, table)
	}
	report.CopiedCode = append(report.CopiedCode, CopiedCode{Purl: "pkg:github/acme/reader", Advisory: "CVE-2099-0002", State: CopiedNotFound},
		CopiedCode{Purl: "pkg:github/acme/reader", Advisory: "CVE-2099-0003", State: CopiedNotFound})
	table, err = Render(report, FormatTable, "p")
	if err != nil || !strings.Contains(table, "github/acme/reader  2 more: the functions the fix changed were not found") || strings.Contains(table, "CVE-2099-0002") {
		t.Errorf("table: %v\n%s", err, table)
	}
	report.CopiedCode[0].OriginPurl = "pkg:github/acme/lexer"
	if table, err = Render(report, FormatTable, "p"); err != nil || !strings.Contains(table, "has the vulnerable code of github/acme/lexer (read_header") {
		t.Errorf("table: %v\n%s", err, table)
	}
	out, err := Render(report, FormatJSON, "p")
	if err != nil || !strings.Contains(out, `"copied_code"`) || !strings.Contains(out, `"state": "vulnerable"`) {
		t.Errorf("json: %v\n%s", err, out)
	}
	if n := FailOnUnknown.Count(report); n != 0 {
		t.Errorf("--fail-on counts %d of the copied code", n)
	}
}
