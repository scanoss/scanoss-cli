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

// readers are the calls that read a value by its key, per language: add a language's own when
// MCP cards cover it, with a test.
var readers = []string{
	"get", "getenv", // Python os.environ.get, os.getenv, dict.get; JS Map.get, Deno.env.get; Java System.getenv
	"Getenv", "GetString", // Go os.Getenv, viper.GetString
	"var",                    // Rust std::env::var
	"fetch",                  // Ruby ENV.fetch
	"env",                    // Laravel/Node helpers env("X")
	"getProperty",            // Java System.getProperty
	"GetEnvironmentVariable", // C# Environment.GetEnvironmentVariable
}

// What an expression may be made of to be reported: a name read through string keys or an env
// getter, optionally wrapped in a URL or string conversion, optionally with a harmless default.
// Everything else is dropped: the filter allows what it knows, it does not look for secrets.
var (
	quoted       = `(?:"[^"\\]*"|'[^'\\]*')`
	literal      = regexp.MustCompile(quoted + "|`[^`]*`")
	keyLit       = `(?:"([A-Za-z_][\w.-]{0,63})"|'([A-Za-z_][\w.-]{0,63})')`
	name         = `[A-Za-z_$#@][\w$#@]*(?:(?:\.|::)[A-Za-z_$#@][\w$#@]*)*`
	getter       = `(?:` + strings.Join(readers, "|") + `)`
	reference    = regexp.MustCompile(`^(?:` + name + `|` + getter + `\(\s*` + keyLit + `\s*\))(?:\??\.?\[\s*` + keyLit + `\s*\]|(?:\.|::)` + getter + `\(\s*` + keyLit + `\s*\)|\??\.[A-Za-z_$#][\w$]*)*$`)
	keyName      = regexp.MustCompile(keyLit)
	wrapper      = regexp.MustCompile(`^(?:new\s+)?(?:URL|str|String)\(`)
	nonNull      = regexp.MustCompile(`([\w\])])!+([.\[?]|$)`)
	cleanup      = regexp.MustCompile(`^(.+?)\??\.(?:strip|trim|lower|upper|toLowerCase|toUpperCase|unwrap|to_s)\(\)$`)
	withOp       = regexp.MustCompile(`^(.+?)\s*(?:\?\?|\|\||\bor\b)\s*(` + quoted + `|None|null|undefined|\d+)$`)
	withArg      = regexp.MustCompile(`^((?:` + name + `(?:\.|::))?` + getter + `)\(\s*(` + keyLit + `)\s*,\s*(?:default\s*=\s*)?(` + quoted + `|None|null|undefined|nil|\d+)\s*\)$`)
	assignment   = regexp.MustCompile(`^[A-Za-z_]\w*=`)
	plainCode    = regexp.MustCompile(`^[\w.$#@?!()\[\]{}\s<>:|&,=*+-]+$`)
	strayHash    = regexp.MustCompile(`(?:^|[^.\w])#|\w#`)
	plainDefault = regexp.MustCompile(`^["'][a-z][a-z-]{0,19}["']$`)
	comment      = regexp.MustCompile(`//|/\*|(?:^|\s)#`)
	// A key name that reads like a token, not a variable: a known token prefix or four digits.
	tokenLike = regexp.MustCompile(`^(?:(?i:sk|pk|rk|ak|hf|r8|gsk|npm|pypi|ghp|gho|ghs|ghu|github_pat|xox[abpr]|glpat)[-_]|AIza|AKIA|ASIA|eyJ)|\d.*\d.*\d.*\d`)
	// A path segment that reads as a word: lowercase letters, a few digits, separators.
	wordSegment = regexp.MustCompile(`^(?:@?[A-Za-z][A-Za-z0-9]*(?:[-_.~][A-Za-z0-9]+)*|\d{4}-\d{2}-\d{2})$`)
	// A config file path: a name or path that ends in a config extension.
	configName = regexp.MustCompile(`^(?:[A-Za-z]:)?[\w ./\\~+-]{1,256}\.(?:json|jsonc|json5|ya?ml|toml|config|conf|ini)$`)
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
	if !strings.ContainsAny(e, "\"'`") {
		return plainCode.MatchString(e) && !strayHash.MatchString(e)
	}
	return isReference(e)
}

// isReference reports whether an expression only reads a value: a name, a key or env lookup,
// inside URL(), str() or .strip() in any order, with a harmless default.
func isReference(e string) bool {
	e = nonNull.ReplaceAllString(strings.TrimSpace(e), "$1$2")
	if m := withOp.FindStringSubmatch(e); m != nil && closing(e) {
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
func closing(e string) bool {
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
	case "None", "null", "undefined", "nil", `""`, "''":
		return true
	}
	if strings.Trim(lit, "0123456789") == "" {
		return true
	}
	if plainDefault.MatchString(lit) {
		return true // a word such as "npx" or "localhost"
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
	return len(s) <= 40 && wordSegment.MatchString(s) && digitCount(s) <= 4 && !tokenLike.MatchString(strings.TrimPrefix(s, "@")) && caseChanges(s) <= 4
}

// caseChanges counts the switches between lower and upper case: a few in GitHub or TypeScript,
// many in a random key.
func caseChanges(s string) int {
	n, last := 0, 0
	for _, r := range s {
		c := 0
		switch {
		case r >= 'a' && r <= 'z':
			c = 1
		case r >= 'A' && r <= 'Z':
			c = 2
		}
		if c != 0 && last != 0 && c != last {
			n++
		}
		last = c
	}
	return n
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

// withoutEnv drops the environment set up in front of a command (TOKEN=x npx, env -i KEY=x npx),
// which may hold a credential, and returns the program with every word after it. A command that
// starts with neither is returned unchanged.
func withoutEnv(command string, args []string) (string, []string) {
	words := shellWords(command)
	if len(words) == 0 || !assignment.MatchString(words[0]) && path.Base(words[0]) != "env" {
		return command, args
	}
	words = append(words, args...)
	sawEnv := false
	for len(words) > 0 {
		w := words[0]
		switch {
		case assignment.MatchString(w):
			words = words[1:]
		case path.Base(w) == "env":
			sawEnv, words = true, words[1:]
		case sawEnv && envFlagWithValue[w]:
			words = words[min(2, len(words)):]
		case sawEnv && envFlag[w]:
			words = words[1:]
		case sawEnv && strings.HasPrefix(w, "-"):
			return "env", nil // a flag env does not take: its value could be read as the program
		default:
			return w, words[1:]
		}
	}
	if sawEnv {
		return "env", nil
	}
	return "", nil
}

// envFlag are env's flags that take no value.
var envFlag = map[string]bool{"-i": true, "--ignore-environment": true, "-0": true, "--null": true, "-v": true, "--debug": true, "-": true}

// envFlagWithValue are env's flags that take the next word as their value.
var envFlagWithValue = map[string]bool{"-u": true, "--unset": true, "-C": true, "--chdir": true, "-S": true, "--split-string": true, "-P": true}

// shellWords splits a command line on spaces outside quotes, so a quoted assignment stays one word.
func shellWords(s string) []string {
	var words []string
	var cur strings.Builder
	var quote rune
	escaped := false
	for _, r := range s {
		switch {
		case escaped:
			escaped = false
			cur.WriteRune(r)
		case r == '\\' && quote != '\'':
			escaped = true
			cur.WriteRune(r)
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
	return configName.MatchString(v) && !tokenLike.MatchString(path.Base(strings.ReplaceAll(v, "\\", "/")))
}
