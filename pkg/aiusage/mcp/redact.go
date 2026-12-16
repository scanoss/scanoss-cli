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

package mcp

import (
	"net/url"
	"path"
	"regexp"
	"strings"
)

// What an expression may be made of to be reported: a name read through string keys or an env
// getter, optionally wrapped in a URL or string conversion, optionally with a harmless default.
// Everything else is dropped: the filter allows what it knows, it does not look for secrets.
var (
	quoted    = `(?:"[^"\\]*"|'[^'\\]*')`
	literal   = regexp.MustCompile(quoted + "|`[^`]*`")
	keyLit    = `(?:"([A-Za-z_][\w.-]{0,63})"|'([A-Za-z_][\w.-]{0,63})')`
	reference = regexp.MustCompile(`^(?:getenv\(\s*` + keyLit + `\s*\)|[A-Za-z_$#][\w.$#]*(?:\??\.?\[\s*` + keyLit + `\s*\]|\.(?:get|getenv)\(\s*` + keyLit + `\s*\)|\??\.[A-Za-z_$#][\w$]*)*)$`)
	keyName   = regexp.MustCompile(keyLit)
	wrapper   = regexp.MustCompile(`^(?:new\s+)?(?:URL|str|String)\(`)
	nonNull   = regexp.MustCompile(`([\w\])])!+([.\[?]|$)`)
	cleanup   = regexp.MustCompile(`^(.+?)\??\.(?:strip|trim|lower|upper|toLowerCase|toUpperCase)\(\)$`)
	withOp    = regexp.MustCompile(`^(.+?)\s*(?:\?\?|\|\||\bor\b)\s*(` + quoted + `|None|null|undefined|\d+)$`)
	withArg   = regexp.MustCompile(`^((?:[A-Za-z_][\w.]*\.)?(?:get|getenv))\(\s*(` + keyLit + `)\s*,\s*(?:default\s*=\s*)?(` + quoted + `|None|null|undefined|\d+)\s*\)$`)
	comment   = regexp.MustCompile(`//|/\*|(?:^|\s)#`)
	// A key name that reads like a token, not a variable: a known token prefix or four digits.
	tokenLike = regexp.MustCompile(`^(?:(?i:sk|pk|rk|ak|hf|r8|gsk|npm|pypi|ghp|gho|ghs|ghu|github_pat|xox[abpr]|glpat)[-_]|AIza|AKIA|ASIA|eyJ)|\d.*\d.*\d.*\d`)
	// A path segment that reads as a word: lowercase letters, a few digits, separators.
	wordSegment = regexp.MustCompile(`^(?:@?[a-z][a-z0-9]*(?:[-_.~][a-z0-9]+)*|v\d{1,3}|\d{4}-\d{2}-\d{2})$`)
	// A config file path: a name or path that ends in a config extension.
	configName = regexp.MustCompile(`^[\w ./\\:~@+-]{1,256}\.(?:json|jsonc|json5|ya?ml|toml)$`)
)

// maxExpr bounds the work spent on one expression; a longer one is not reported.
const maxExpr = 512

// RedactedSegment stands in for a URL path segment that is not reported.
const RedactedSegment = "REDACTED"

// safeExpr reports whether an expression can be reported: it says where a value comes from and
// holds no other text. A comment or any other string literal may carry a credential.
func safeExpr(expr string) bool {
	e := strings.TrimSpace(expr)
	if e == "" || len(e) > maxExpr || comment.MatchString(literal.ReplaceAllString(e, `""`)) {
		return false
	}
	return !strings.ContainsAny(e, "\"'`") || isReference(e)
}

// isReference reports whether an expression only reads a value: a name, a key or env lookup,
// inside URL(), str() or .strip() in any order, with a harmless default.
func isReference(e string) bool {
	e = nonNull.ReplaceAllString(strings.TrimSpace(e), "$1$2")
	if m := withOp.FindStringSubmatch(e); m != nil && closing(e, -1) {
		return isReference(m[1]) && harmlessDefault(m[2])
	}
	if m := cleanup.FindStringSubmatch(e); m != nil {
		return isReference(m[1])
	}
	if inner, ok := unwrap(e); ok {
		return isReference(inner)
	}
	if m := withArg.FindStringSubmatch(e); m != nil {
		return safeKeys(m[2]) && harmlessDefault(m[len(m)-1])
	}
	return reference.MatchString(e) && safeKeys(e)
}

// safeKeys reports whether every string key an expression reads names a variable, not a value
// pasted in its place.
func safeKeys(e string) bool {
	for _, m := range keyName.FindAllStringSubmatch(e, -1) {
		if tokenLike.MatchString(m[1] + m[2]) {
			return false
		}
	}
	return true
}

// unwrap returns what URL(...), new URL(...), str(...) or String(...) is given, when that call
// is the whole expression.
func unwrap(e string) (string, bool) {
	m := wrapper.FindStringIndex(e)
	if m == nil || closeOf(e, m[1]-1) != len(e)-1 {
		return "", false
	}
	return e[m[1] : len(e)-1], true
}

// closing reports whether an operator split at the top level: every parenthesis in the
// expression is balanced outside string literals.
func closing(e string, _ int) bool {
	return balance(literal.ReplaceAllString(e, `""`))
}

func balance(code string) bool {
	depth := 0
	for _, r := range code {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

// closeOf returns the index of the parenthesis that closes the one at open, skipping string
// literals, or -1.
func closeOf(e string, open int) int {
	depth := 0
	var quote rune
	for i, r := range e[open:] {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'' || r == '`':
			quote = r
		case r == '(':
			depth++
		case r == ')':
			depth--
			if depth == 0 {
				return open + i
			}
		}
	}
	return -1
}

// harmlessDefault reports whether a default value can be shown: none, empty, a number, or a
// URL on the local machine or a reserved example domain. Any other text may be a credential.
func harmlessDefault(lit string) bool {
	switch lit {
	case "None", "null", "undefined", `""`, "''":
		return true
	}
	if strings.Trim(lit, "0123456789") == "" {
		return true
	}
	v := strings.Trim(lit, `"'`)
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || redactPath(u.Path) != u.Path {
		return false
	}
	switch host := u.Hostname(); {
	case host == "localhost" || host == "127.0.0.1" || host == "0.0.0.0" || host == "::1":
		return true
	default:
		return placeholderHost(v)
	}
}

// redactPath replaces each segment of a URL path that does not read as a word with a
// placeholder: hosted MCP services put keys and tenant ids there.
func redactPath(p string) string {
	if p == "" {
		return p
	}
	parts := strings.Split(p, "/")
	for i, s := range parts {
		if s != "" && !wordLike(s) {
			parts[i] = RedactedSegment
		}
	}
	return strings.Join(parts, "/")
}

// wordLike reports whether a path segment reads as a word: short, lowercase, few digits.
func wordLike(s string) bool {
	if strings.Count(s, "-") == 2 && len(s) == 10 && wordSegment.MatchString(s) {
		return true // a date: 2024-11-05
	}
	return len(s) <= 40 && wordSegment.MatchString(s) && digitCount(s) <= 4 && !tokenLike.MatchString(s)
}

func digitCount(s string) int {
	n := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			n++
		}
	}
	return n
}

// programOf splits a command line into the program it runs and its arguments, skipping the
// environment assignments in front of it (TOKEN=x npx, env -i API_KEY=x npx): they are not
// reported.
func programOf(command string, args []string) (string, []string) {
	parts := shellWords(command)
	for len(parts) > 0 {
		p := parts[0]
		if strings.Contains(p, "=") || path.Base(p) == "env" || (strings.HasPrefix(p, "-") && len(parts) > 1) {
			parts = parts[1:]
			continue
		}
		break
	}
	if len(parts) == 0 {
		return "", args
	}
	return parts[0], append(parts[1:len(parts):len(parts)], args...)
}

// shellWords splits a command line on spaces outside quotes, so a quoted assignment stays one word.
func shellWords(s string) []string {
	var words []string
	var cur strings.Builder
	var quote rune
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
			cur.WriteRune(r)
		case r == '"' || r == '\'':
			quote = r
			cur.WriteRune(r)
		case r == ' ' || r == '\t' || r == '\n':
			if cur.Len() > 0 {
				words = append(words, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		words = append(words, cur.String())
	}
	return words
}

// configPath reports whether a config_file value is a path to a config file, not the config.
func configPath(v string) bool {
	return configName.MatchString(v)
}
