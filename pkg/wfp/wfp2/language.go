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
	"strings"

	langdetect "github.com/scanoss/lang-detect"
)

// MinConfidence is the minimum posterior probability DetectLanguage requires to accept a
// lang-detect classification. Below the threshold the function returns "", which leaves
// RemoveCommentsFromSource a no-op — the historical behaviour on ambiguous input.
const MinConfidence = 0.5

// MinBytes is the length under which DetectLanguage skips classification outright: a
// handful of tokens is not enough signal for a Naive Bayes classifier to be reliable,
// and the overconfident call (any) would route the file to the wrong comment stripper.
const MinBytes = 20

// nbToCommentKey maps a lang-detect class name (one of the model's 35 classes) to the
// comment-style key RemoveCommentsFromSource understands. C-family languages (Rust, C#,
// Swift, Kotlin, Scala, Dart, Groovy, Objective-C, Zig) share // and /* */ with C and
// are therefore routed to the "c" key; TypeScript is routed to "javascript" for the same
// reason. Script-family languages whose only line comment is # are routed to "ruby".
// Any class absent from this map returns "" (no stripping, as for unrecognised input).
var nbToCommentKey = map[string]string{
	"Python":      "python",
	"Java":        "java",
	"Go":          "go",
	"C":           "c",
	"C++":         "cpp",
	"JavaScript":  "javascript",
	"TypeScript":  "javascript",
	"Ruby":        "ruby",
	"PHP":         "php",
	"Rust":        "c",
	"C#":          "c",
	"Swift":       "c",
	"Kotlin":      "c",
	"Scala":       "c",
	"Dart":        "c",
	"Groovy":      "c",
	"Objective-C": "c",
	"Zig":         "c",
	"Perl":        "ruby",
	"Shell":       "ruby",
	"PowerShell":  "ruby",
	"R":           "ruby",
}

// DetectLanguage returns the comment-style key RemoveCommentsFromSource should strip for
// content, or "" when no classification is confident enough or the recognised class has
// no comment-style mapping. Classification is delegated to scanoss/lang-detect, a Naive
// Bayes classifier over hashed token features whose embedded model covers 35 languages.
// The prior keyword-count heuristic over-counted via prefix matches (`int` scored for
// `interface`, `std` for `stdio`, `def` for `default`, `go` for `google`) and inflated
// the C and Python scores for files written in other languages. The classifier is
// deterministic: its result for a given content is stable across runs.
func DetectLanguage(content string) string {
	if len(content) < MinBytes {
		return ""
	}
	lang, prob := langdetect.Detect(content)
	if prob < MinConfidence {
		return ""
	}
	return nbToCommentKey[lang]
}

// commentPattern is a language's comment syntax: line-comment prefixes and the paired
// delimiters of a block comment.
type commentPattern struct {
	line     []string // line-comment prefixes
	multiBeg []string // block-comment openers
	multiEnd []string // block-comment closers (paired by index with multiBeg)
}

var commentPatterns = map[string]commentPattern{
	"python": {
		line:     []string{"#"},
		multiBeg: []string{"'''", `"""`},
		multiEnd: []string{"'''", `"""`},
	},
	"java": {
		line:     []string{"//"},
		multiBeg: []string{"/*"},
		multiEnd: []string{"*/"},
	},
	"go": {
		line:     []string{"//"},
		multiBeg: []string{"/*"},
		multiEnd: []string{"*/"},
	},
	"c": {
		line:     []string{"//"},
		multiBeg: []string{"/*"},
		multiEnd: []string{"*/"},
	},
	"cpp": {
		line:     []string{"//"},
		multiBeg: []string{"/*"},
		multiEnd: []string{"*/"},
	},
	"javascript": {
		line:     []string{"//"},
		multiBeg: []string{"/*"},
		multiEnd: []string{"*/"},
	},
	"ruby": {
		line:     []string{"#"},
		multiBeg: []string{"=begin"},
		multiEnd: []string{"=end"},
	},
	"php": {
		line:     []string{"//", "#"},
		multiBeg: []string{"/*"},
		multiEnd: []string{"*/"},
	},
}

// RemoveCommentsFromSource strips comments from code for the given language, preserving
// the line count: a line that becomes empty is kept as an empty line, so line numbers in
// the fingerprint still line up with the source. An unknown language returns the code
// unchanged. The algorithm is a line-by-line port of the reference and must track its
// trimming exactly.
func RemoveCommentsFromSource(code string, lang string) string {
	pattern, ok := commentPatterns[lang]
	if !ok {
		return code // no pattern: return unchanged
	}

	lines := strings.Split(code, "\n")
	var result []string
	inMultiComment := false
	multiEnd := ""

	for _, line := range lines {
		if inMultiComment {
			if multiEnd != "" && strings.Contains(line, multiEnd) {
				inMultiComment = false
				idx := strings.Index(line, multiEnd)
				afterComment := strings.TrimSpace(line[idx+len(multiEnd):])
				if afterComment != "" {
					result = append(result, afterComment)
				} else {
					// Line holding only the end of the block comment.
					result = append(result, "")
				}
			} else {
				// Line wholly inside a block comment: preserved as an empty line.
				result = append(result, "")
			}
			continue
		}

		// Does a block comment open on this line?
		foundMultiComment := false
		for i := 0; i < len(pattern.multiBeg); i++ {
			beg := pattern.multiBeg[i]
			end := pattern.multiEnd[i]
			if strings.Contains(line, beg) {
				begIdx := strings.Index(line, beg)
				before := strings.TrimRight(line[:begIdx], " \t")

				// Does it also close on the same line? Search AFTER the opener.
				searchStart := begIdx + len(beg)
				if strings.Contains(line[searchStart:], end) {
					endIdx := strings.Index(line[searchStart:], end)
					after := line[searchStart+endIdx+len(end):]

					// Join the code before and after the comment.
					combined := before
					if strings.TrimSpace(after) != "" {
						if combined != "" {
							combined += " " + strings.TrimLeft(after, " \t")
						} else {
							combined = strings.TrimLeft(after, " \t")
						}
					}

					if strings.TrimSpace(combined) != "" {
						result = append(result, combined)
					} else {
						result = append(result, "")
					}
					foundMultiComment = true
					break
				} else {
					// The block comment runs on into the following lines.
					inMultiComment = true
					multiEnd = end
					if strings.TrimSpace(before) != "" {
						// Code precedes the opener on this line.
						result = append(result, before)
					} else {
						// Line holds only the opener.
						result = append(result, "")
					}
					foundMultiComment = true
					break
				}
			}
		}
		if foundMultiComment {
			continue
		}

		// Strip line comments.
		clean := line
		for _, prefix := range pattern.line {
			if idx := strings.Index(clean, prefix); idx != -1 {
				clean = strings.TrimRight(clean[:idx], " \t")
				break
			}
		}

		if strings.TrimSpace(clean) != "" {
			// Line with code (comment stripped or none).
			result = append(result, clean)
		} else {
			// Line that was only a comment: preserved as an empty line.
			result = append(result, "")
		}
	}

	return strings.Join(result, "\n")
}
