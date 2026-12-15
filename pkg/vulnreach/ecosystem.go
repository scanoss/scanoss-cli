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
	"slices"
	"strings"

	"github.com/scanoss/reach/fragbuild"
)

// purlType is the type of a purl: "pypi" for "pkg:pypi/pyyaml@5.3".
func purlType(purl string) string {
	rest := strings.TrimPrefix(purl, "pkg:")
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		return strings.ToLower(rest[:i])
	}
	return ""
}

// EcosystemNative is the group of C and C++ component copies in the project tree (pkg:github,
// from --scan-results). It is parsed with both the C and the C++ parser, and stays on this machine
// in online mode: its source is the project's.
const EcosystemNative = "native"

// graphEcosystems maps a purl type to the call-graph ecosystem that parses its sources.
var graphEcosystems = map[string]string{
	"pypi":   fragbuild.EcosystemPython,
	"npm":    fragbuild.EcosystemNode,
	"golang": fragbuild.EcosystemGo,
	"maven":  fragbuild.EcosystemJava,
	"cargo":  fragbuild.EcosystemRust,
	"gem":    fragbuild.EcosystemRuby,
	"nuget":  fragbuild.EcosystemCSharp,
	"github": EcosystemNative,
}

// graphEcosystem is the call-graph ecosystem of a purl, "" when none parses it.
func graphEcosystem(purl string) string { return graphEcosystems[purlType(purl)] }

// CardLanguages uses the complete inventory, including unresolved versions.
// An unknown ecosystem makes the language selection unsafe.
func (c Closure) CardLanguages() []string {
	var langs []string
	add := func(purl string) bool {
		lang := graphEcosystem(purl)
		switch lang {
		case "":
			return false
		case fragbuild.EcosystemNode:
			lang = "javascript"
		case EcosystemNative:
			if !slices.Contains(langs, "c") {
				langs = append(langs, "c", "cpp")
			}
			return true
		}
		if !slices.Contains(langs, lang) {
			langs = append(langs, lang)
		}
		return true
	}
	for _, dep := range c.Dependencies {
		if !add(dep.Purl) {
			return nil
		}
	}
	for _, dep := range c.Skipped {
		if !add(dep.Purl) {
			return nil
		}
	}
	return langs
}
