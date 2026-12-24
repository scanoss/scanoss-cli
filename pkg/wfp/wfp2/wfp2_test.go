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

package wfp2

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// Normalizex is the heart of the format: a change to a byte code or to the type-run /
// identifier / punctuation handling silently re-keys every fingerprint. These cases pin
// the behaviour the reference and the engine depend on.
func TestNormalizex(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []byte
	}{
		{
			// "int" is a type (0x00 starts the run), space drops, "x" is an identifier
			// (0xff), "=" is punctuation (213), then another type-run and identifier.
			name: "type identifier punctuation",
			in:   "int x = int y",
			want: []byte{0x00, 0xff, 213, 0x00, 0xff},
		},
		{
			// Each type keyword emits 0x00. The lastWasType guard only suppresses a repeat
			// for immediately-adjacent types; the spaces between these reset it, so three
			// types give three 0x00 (verified against the reference). What's dropped is the
			// identity of the type, not its count.
			name: "space-separated types each emit 0x00",
			in:   "unsigned long int x",
			want: []byte{0x00, 0x00, 0x00, 0xff},
		},
		{
			// A reserved word takes its element code; "return" is 146.
			name: "reserved word",
			in:   "return x",
			want: []byte{146, 0xff},
		},
		{
			// "true" is in both tables; elementsMap is consulted first, so its code (169)
			// wins over the type-run 0x00.
			name: "element beats type",
			in:   "true",
			want: []byte{169},
		},
		{
			// Characters with no element code (here, the space) are dropped entirely.
			name: "unmapped chars dropped",
			in:   "a b",
			want: []byte{0xff, 0xff},
		},
		{
			// Newlines are preserved between lines so winnowing can number them.
			name: "newline preserved",
			in:   "a\nb",
			want: []byte{0xff, '\n', 0xff},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := []byte(Normalizex(tc.in))
			if string(got) != string(tc.want) {
				t.Errorf("Normalizex(%q) = % x, want % x", tc.in, got, tc.want)
			}
		})
	}
}

// DetectLanguage routes each recognised language to the comment-style key
// RemoveCommentsFromSource understands, deterministically, and declines to classify
// when the Naive Bayes classifier is not confident enough.
func TestDetectLanguageDeterministic(t *testing.T) {
	// Clear-majority inputs must pick the obvious language.
	clear := map[string]string{
		"import sys\ndef foo():\n    return None\nif __name__ == \"__main__\":\n    foo()\n":                "python",
		"package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"hi\") }\n":                               "go",
		"package com.acme;\nimport java.util.List;\npublic class A { public void m() { return; } }\n":       "java",
		"#include <stdio.h>\nint main(int argc, char **argv) {\n    printf(\"hi\\n\");\n    return 0;\n}\n": "c",
	}
	for src, want := range clear {
		if got := DetectLanguage(src); got != want {
			t.Errorf("DetectLanguage(%q) = %q, want %q", src, got, want)
		}
	}

	// Whatever a given input resolves to, it must resolve there every time: a classifier
	// that flipped run to run would produce different fingerprints for the same bytes.
	const sample = "class require def end import package func"
	first := DetectLanguage(sample)
	for i := 0; i < 200; i++ {
		if got := DetectLanguage(sample); got != first {
			t.Fatalf("DetectLanguage is not deterministic: run %d gave %q, first gave %q", i, got, first)
		}
	}

	// Content with no recognisable language signal → no classification (leaves the
	// source un-stripped downstream).
	if got := DetectLanguage("1 2 3 + 4 5\n"); got != "" {
		t.Errorf("DetectLanguage(no signal) = %q, want \"\"", got)
	}
}

// TestDetectLanguage_NoFalsePrefixMatches guards against the specific over-counting
// patterns of the prior keyword-count heuristic. `interface` must not route to C because
// `int` is a C keyword; `stdio.h` must not route to C++ because `std` is a C++ keyword;
// `default` must not route to Python because `def` is a Python keyword. Each of these
// used to yield the wrong comment-style key — and therefore the wrong fingerprint — for
// the entire file.
func TestDetectLanguage_NoFalsePrefixMatches(t *testing.T) {
	cases := []struct {
		name  string
		src   string
		wrong string // the key the old heuristic returned
	}{
		{
			name: "java interface not c",
			src: "package com.acme;\n" +
				"public interface IFoo {\n" +
				"    void doIt();\n" +
				"    boolean isReady();\n" +
				"}\n",
			wrong: "c",
		},
		{
			name: "typescript interface not c",
			src: "export interface User {\n" +
				"    id: number;\n" +
				"    name: string;\n" +
				"    createdAt: Date;\n" +
				"}\n" +
				"export function format(u: User): string { return u.name; }\n",
			wrong: "c",
		},
		{
			name: "c stdio not cpp",
			src: "#include <stdio.h>\n" +
				"#include <string.h>\n" +
				"int main(void) {\n" +
				"    printf(\"%s\\n\", \"ok\");\n" +
				"    return 0;\n" +
				"}\n",
			wrong: "cpp",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DetectLanguage(tc.src); got == tc.wrong {
				t.Errorf("DetectLanguage routed to %q (the prior heuristic's wrong answer); want anything else", got)
			}
		})
	}
}

// Minutiae runs the whole pipeline; these golden values were produced by the reference
// (scanoss-go pkg/fingerprint/wfp2, hash-len 8), which the engine port mirrors. A drift
// here means the client would stop matching the mined KB.
func TestMinutiaeGolden(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string // sorted "line=hex,hex" lines joined by \n
	}{
		{
			name: "c",
			src: "int add(int a, int b) {\n" +
				"    int result = a + b;\n" +
				"    return result;\n" +
				"}\n" +
				"int mul(int a, int b) {\n" +
				"    int acc = 0;\n" +
				"    for (int i = 0; i < b; i++) {\n" +
				"        acc = acc + a;\n" +
				"    }\n" +
				"    return acc;\n" +
				"}\n",
			want: "9=33cd85f3",
		},
		{
			name: "python",
			src: "import sys\n" +
				"\n" +
				"# A simple accumulator class\n" +
				"class Accumulator:\n" +
				"    \"\"\"Holds a running total.\"\"\"\n" +
				"    def __init__(self):\n" +
				"        self.total = 0\n" +
				"\n" +
				"    def add(self, value):\n" +
				"        self.total += value\n" +
				"        return self.total\n" +
				"\n" +
				"def main():\n" +
				"    acc = Accumulator()\n" +
				"    for i in range(10):\n" +
				"        acc.add(i * i)\n" +
				"    print(\"sum of squares:\", acc.total)\n" +
				"\n" +
				"if __name__ == \"__main__\":\n" +
				"    main()\n",
			want: "16=9fb18eb0\n19=d97a8f6d,2dc8c9ec",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatMinutiae(Minutiae([]byte(tc.src))); got != tc.want {
				t.Errorf("Minutiae mismatch\n got: %q\nwant: %q", got, tc.want)
			}
		})
	}
}

// Minutiae must be stable across runs: the CLI saves and re-scans WFPs, so the same bytes
// in must give the same bytes out every time.
func TestMinutiaeDeterministic(t *testing.T) {
	src := []byte("package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"hi\") }\n" +
		strings.Repeat("var x = someValue + otherValue\n", 40))
	first := formatMinutiae(Minutiae(src))
	for i := 0; i < 50; i++ {
		if got := formatMinutiae(Minutiae(src)); got != first {
			t.Fatalf("Minutiae not deterministic at run %d", i)
		}
	}
}

// RemoveCommentsFromSource preserves the line count so fingerprint line numbers stay
// aligned with the source, and leaves an unknown language untouched.
func TestRemoveCommentsFromSource(t *testing.T) {
	src := "int a; // trailing\n/* block */\nint b;\n"
	got := RemoveCommentsFromSource(src, "c")
	if lines := strings.Count(got, "\n"); lines != strings.Count(src, "\n") {
		t.Errorf("line count changed: got %d, want %d", lines, strings.Count(src, "\n"))
	}
	if strings.Contains(got, "trailing") || strings.Contains(got, "block") {
		t.Errorf("comment text survived: %q", got)
	}
	// Unknown language: returned unchanged.
	if out := RemoveCommentsFromSource(src, "cobol"); out != src {
		t.Errorf("unknown language should be unchanged, got %q", out)
	}
}

// formatMinutiae renders a minutiae map the way the WFP does: sorted lines, each
// "line=hex,hex,...", joined by newlines.
func formatMinutiae(m map[int][]uint32) string {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	var lines []string
	for _, k := range keys {
		parts := make([]string, len(m[k]))
		for i, h := range m[k] {
			parts[i] = fmt.Sprintf("%08x", h)
		}
		lines = append(lines, fmt.Sprintf("%d=%s", k, strings.Join(parts, ",")))
	}
	return strings.Join(lines, "\n")
}
