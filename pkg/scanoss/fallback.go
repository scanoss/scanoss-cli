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

package scanoss

import (
	"strings"
	"unicode"

	"github.com/package-url/packageurl-go"
	scanossapi "github.com/scanoss/scanoss.api-sdk"
)

// Alternative is the component an API answer actually describes when the API had no data for the
// purl it was asked about and answered with another one (a source fallback): the package published
// from a source repository, or the source repository of a package.
//
// The answer stays keyed by the purl that was asked; Alternative only says whose data it carries.
type Alternative struct {
	// Purl is the purl the data comes from, as the API named it, without its version.
	Purl string
	// Version is the version the data comes from, when the message says it. Empty otherwise.
	Version string
}

// infoCodeAlternativePurl is the dedicated code the API may adopt for a source fallback, with an
// info_message that is exactly "purl@version". Forward-compatible: no API release sends it yet.
const infoCodeAlternativePurl scanossapi.InfoCode = "ALTERNATIVE_PURL"

// The source-fallback messages the API sends with info_code WARNING (scanoss.api
// pkg/common/status.go and pkg/remediation/service.go). Other WARNINGs, such as a different
// version of the same component or a generic attribution file, are not alternatives.
const (
	// Remediation Intelligence: "Showing results for pkg:pypi/requests, published from this source repository".
	publishedFromPrefix = "Showing results for "
	publishedFromSuffix = ", published from this source repository"
	// Every other endpoint: "Showing results from the source code purl (<purl>)", or with
	// " version <v>" after it when the source purl was served at another version.
	sourcePurlPrefix  = "Showing results from the source code purl ("
	sourcePurlSuffix  = ")"
	sourceVersionPart = ") version "
)

// AlternativeFrom reports whether an entry's info_code and info_message say the API answered with
// another purl's data, and which. It is true only for info_code WARNING with one of the API's
// source-fallback messages (or the forward-compatible ALTERNATIVE_PURL with "purl@version"), and
// only when the purl in it parses. Anything else, including a reworded message, is false: the
// purl is never guessed.
func AlternativeFrom(code *scanossapi.InfoCode, msg *string) (Alternative, bool) {
	if code == nil || msg == nil {
		return Alternative{}, false
	}
	m := *msg
	switch *code {
	case scanossapi.InfoCodeWARNING:
		if rest, ok := strings.CutPrefix(m, publishedFromPrefix); ok {
			if p, ok := strings.CutSuffix(rest, publishedFromSuffix); ok {
				return alternative(p, "")
			}
			return Alternative{}, false
		}
		if rest, ok := strings.CutPrefix(m, sourcePurlPrefix); ok {
			if i := strings.LastIndex(rest, sourceVersionPart); i >= 0 {
				v := rest[i+len(sourceVersionPart):]
				if !isToken(v) {
					return Alternative{}, false
				}
				return alternative(rest[:i], v)
			}
			if p, ok := strings.CutSuffix(rest, sourcePurlSuffix); ok {
				return alternative(p, "")
			}
		}
		return Alternative{}, false
	case infoCodeAlternativePurl:
		a, ok := alternative(m, "")
		if !ok || a.Version == "" {
			return Alternative{}, false
		}
		return a, true
	}
	return Alternative{}, false
}

// alternative validates purl and splits off its version. version is the one the message gave
// separately, if any; when the purl carries a different one the message contradicts itself and
// is rejected.
func alternative(purl, version string) (Alternative, bool) {
	if !isToken(purl) {
		return Alternative{}, false
	}
	p, err := packageurl.FromString(purl)
	if err != nil || p.Type == "" || p.Name == "" {
		return Alternative{}, false
	}
	base := purl
	if p.Version != "" {
		if version != "" && version != p.Version {
			return Alternative{}, false
		}
		version = p.Version
		base = withoutVersion(purl)
	}
	return Alternative{Purl: base, Version: version}, true
}

// withoutVersion drops the "@version" segment of a purl that has one, keeping its qualifiers and
// subpath as written.
func withoutVersion(purl string) string {
	end := len(purl)
	if i := strings.IndexAny(purl, "?#"); i >= 0 {
		end = i
	}
	head, tail := purl[:end], purl[end:]
	if at := strings.LastIndexByte(head, '@'); at > strings.LastIndexByte(head, '/') {
		head = head[:at]
	}
	return head + tail
}

// isToken reports whether s is non-empty and has no whitespace, as a purl or a version in a
// message must be.
func isToken(s string) bool {
	return s != "" && strings.IndexFunc(s, unicode.IsSpace) < 0
}
