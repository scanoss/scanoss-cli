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

// What an expression may be made of to be reported: a name, read through string keys or an
// env getter, optionally wrapped in a URL or string conversion, optionally with a default.
var (
	quoted     = `(?:"[^"\\]*"|'[^'\\]*')`
	literal    = regexp.MustCompile(quoted + "|`[^`]*`")
	keyLit     = `(?:"[\w.-]+"|'[\w.-]+')`
	reference  = regexp.MustCompile(`^(?:getenv\(\s*` + keyLit + `\s*\)|[A-Za-z_$][\w.$]*(?:\??\.?\[\s*` + keyLit + `\s*\]|\.(?:get|getenv)\(\s*` + keyLit + `\s*\)|\.[A-Za-z_$][\w$]*)*)$`)
	wrapper    = regexp.MustCompile(`^(?:new\s+)?(?:URL|str|String)\(\s*(.+?)\s*\)$`)
	cleanup    = regexp.MustCompile(`^(.+?)\.(?:strip|trim|lower|upper|toLowerCase|toUpperCase)\(\)$`)
	withOp     = regexp.MustCompile(`^(.+?)\s*(?:\?\?|\|\||\bor\b)\s*(` + quoted + `)$`)
	withArg    = regexp.MustCompile(`^((?:[A-Za-z_][\w.]*\.)?(?:get|getenv))\(\s*(` + keyLit + `)\s*,\s*(` + quoted + `|None|null|undefined)\s*\)$`)
	plainWord  = regexp.MustCompile(`^[\w.-]{1,40}$`)
	secretLike = regexp.MustCompile(`^(?:(?i:sk|pk|rk|ak|ghp|gho|ghs|ghu|github_pat|xox[abpr]|glpat)[-_]|AKIA|ASIA|eyJ)`)
)

// safeExpr reports whether an expression can be reported: it says where a value comes from and
// holds no other text. A comment or any other string literal may carry a credential.
func safeExpr(expr string) bool {
	e := strings.TrimSpace(expr)
	if code := literal.ReplaceAllString(e, `""`); e == "" || strings.Contains(code, "/*") || strings.Contains(code, "//") {
		return false
	}
	if !strings.ContainsAny(e, "\"'`") {
		return true
	}
	if m := withOp.FindStringSubmatch(e); m != nil {
		return isReference(m[1]) && harmlessDefault(m[2])
	}
	return isReference(e)
}

// isReference reports whether an expression only reads a value: a name, a key or env lookup,
// a getter with a harmless default, inside URL(), str() or .strip().
func isReference(e string) bool {
	for {
		e = strings.TrimSpace(e)
		if m := wrapper.FindStringSubmatch(e); m != nil {
			e = m[1]
			continue
		}
		if m := cleanup.FindStringSubmatch(e); m != nil {
			e = m[1]
			continue
		}
		break
	}
	if m := withArg.FindStringSubmatch(e); m != nil {
		return reference.MatchString(m[1]+"("+m[2]+")") && harmlessDefault(m[3])
	}
	return reference.MatchString(e)
}

// harmlessDefault reports whether a default value can be shown: no value, a short plain word,
// or a URL with no credentials, query or secret-looking path.
func harmlessDefault(lit string) bool {
	switch lit {
	case "None", "null", "undefined":
		return true
	}
	v := strings.Trim(lit, `"'`)
	if plainWord.MatchString(v) && !secretSegment(v) {
		return true
	}
	u, err := url.Parse(v)
	return err == nil && u.Scheme != "" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" &&
		len(u.Path) <= 32 && redactPath(u.Path) == u.Path
}

// secretSegment reports whether a URL path segment or word looks like a key: a known token
// prefix, or a long run of letters and digits.
func secretSegment(s string) bool {
	if secretLike.MatchString(s) {
		return true
	}
	if len(s) < 24 {
		return false
	}
	var letters, digits int
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			letters++
		}
	}
	return letters > 0 && digits >= 4
}

// redactPath drops the segments of a URL path that look like a key, as hosted MCP services that
// put the key in the path do.
func redactPath(p string) string {
	if p == "" {
		return p
	}
	parts := strings.Split(p, "/")
	kept := parts[:0]
	for _, s := range parts {
		if !secretSegment(s) {
			kept = append(kept, s)
		}
	}
	return strings.Join(kept, "/")
}

// programOf splits a command line into the program it runs and its arguments, skipping the
// environment assignments in front of it (TOKEN=x npx, env API_KEY=x npx): they are not reported.
func programOf(command string, args []string) (string, []string) {
	parts := strings.Fields(command)
	for len(parts) > 0 && (strings.Contains(parts[0], "=") || path.Base(parts[0]) == "env") {
		parts = parts[1:]
	}
	if len(parts) == 0 {
		return "", args
	}
	return parts[0], append(parts[1:len(parts):len(parts)], args...)
}

// configPath reports whether a config_file value is a path, not the config itself.
func configPath(v string) bool {
	return v != "" && len(v) <= 512 && !strings.ContainsAny(v, "{}[]\"'\n\r")
}
