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
	"testing"

	scanossapi "github.com/scanoss/scanoss.api-sdk"
)

func ptr[T any](v T) *T { return &v }

// AlternativeFrom recognises the API's source-fallback messages, as production sends them, and
// nothing else.
func TestAlternativeFrom(t *testing.T) {
	warning := scanossapi.InfoCodeWARNING
	tests := []struct {
		name string
		code scanossapi.InfoCode
		msg  string
		want Alternative
		ok   bool
	}{
		// Remediation Intelligence, a repository answered with the package published from it.
		{"remediation requests", warning, "Showing results for pkg:pypi/requests, published from this source repository",
			Alternative{Purl: "pkg:pypi/requests"}, true},
		{"remediation flask", warning, "Showing results for pkg:pypi/flask, published from this source repository",
			Alternative{Purl: "pkg:pypi/flask"}, true},
		{"remediation gorilla/mux", warning, "Showing results for pkg:golang/github.com/gorilla/mux, published from this source repository",
			Alternative{Purl: "pkg:golang/github.com/gorilla/mux"}, true},
		{"remediation versioned purl", warning, "Showing results for pkg:pypi/requests@2.31.0, published from this source repository",
			Alternative{Purl: "pkg:pypi/requests", Version: "2.31.0"}, true},
		// crypto, licenses, copyright, components, geo: SourceFallbackMessage.
		{"source code purl", warning, "Showing results from the source code purl (pkg:github/psf/requests)",
			Alternative{Purl: "pkg:github/psf/requests"}, true},
		{"source code purl npm scope", warning, "Showing results from the source code purl (pkg:npm/%40angular/core)",
			Alternative{Purl: "pkg:npm/%40angular/core"}, true},
		// copyright: SourceVersionFallbackMessage.
		{"source code purl at version", warning, "Showing results from the source code purl (pkg:github/psf/requests) version v2.31.0",
			Alternative{Purl: "pkg:github/psf/requests", Version: "v2.31.0"}, true},
		{"source code purl, versions disagree", warning, "Showing results from the source code purl (pkg:github/psf/requests@v2.30.0) version v2.31.0",
			Alternative{}, false},
		// Forward-compatible: a dedicated code whose message is exactly purl@version.
		{"ALTERNATIVE_PURL", infoCodeAlternativePurl, "pkg:pypi/requests@2.31.0",
			Alternative{Purl: "pkg:pypi/requests", Version: "2.31.0"}, true},
		{"ALTERNATIVE_PURL with qualifiers", infoCodeAlternativePurl, "pkg:maven/org.example/lib@1.0?type=jar",
			Alternative{Purl: "pkg:maven/org.example/lib?type=jar", Version: "1.0"}, true},
		{"ALTERNATIVE_PURL without version", infoCodeAlternativePurl, "pkg:pypi/requests", Alternative{}, false},
		{"ALTERNATIVE_PURL with prose", infoCodeAlternativePurl, "Showing results for pkg:pypi/requests@2.31.0", Alternative{}, false},

		// WARNINGs that are not another purl.
		{"version fallback", warning, "Showing results from version 2.30.0", Alternative{}, false},
		{"generic attribution", warning, "showing generic attribution file for the declared license MIT", Alternative{}, false},

		// Reworded or broken messages: never guess.
		{"reworded", warning, "Results for pkg:pypi/requests, published from this source repository", Alternative{}, false},
		{"lower case", warning, "showing results for pkg:pypi/requests, published from this source repository", Alternative{}, false},
		{"trailing text", warning, "Showing results for pkg:pypi/requests, published from this source repository.", Alternative{}, false},
		{"no closing paren", warning, "Showing results from the source code purl (pkg:pypi/requests", Alternative{}, false},
		{"empty purl", warning, "Showing results for , published from this source repository", Alternative{}, false},
		{"not a purl", warning, "Showing results for requests, published from this source repository", Alternative{}, false},
		{"purl without name", warning, "Showing results from the source code purl (pkg:pypi/)", Alternative{}, false},
		{"purl with spaces", warning, "Showing results for pkg:pypi/requests and pkg:pypi/flask, published from this source repository", Alternative{}, false},
		{"empty version", warning, "Showing results from the source code purl (pkg:pypi/requests) version ", Alternative{}, false},
		{"garbage", warning, "¯\\_(ツ)_/¯", Alternative{}, false},
		{"empty", warning, "", Alternative{}, false},

		// The message alone is not enough: the code must say fallback.
		{"not found with fallback text", scanossapi.InfoCodeCOMPONENTNOTFOUND, "Showing results for pkg:pypi/requests, published from this source repository", Alternative{}, false},
		{"requirement not met", scanossapi.InfoCodeREQUIREMENTNOTMET, "Showing results from the source code purl (pkg:pypi/requests)", Alternative{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := AlternativeFrom(ptr(tt.code), ptr(tt.msg))
			if ok != tt.ok || got != tt.want {
				t.Errorf("AlternativeFrom(%s, %q) = %+v, %v; want %+v, %v", tt.code, tt.msg, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestAlternativeFromNil(t *testing.T) {
	warning := scanossapi.InfoCodeWARNING
	msg := "Showing results for pkg:pypi/requests, published from this source repository"
	if _, ok := AlternativeFrom(nil, &msg); ok {
		t.Error("no info_code: want false")
	}
	if _, ok := AlternativeFrom(&warning, nil); ok {
		t.Error("no info_message: want false")
	}
}

// RemediationAlternative takes the version from the message's purl when it has one, else from the
// entry, which is the version served.
func TestRemediationAlternative(t *testing.T) {
	fallback := scanossapi.ComponentRemediationInfo{
		Purl:        "pkg:github/psf/requests@v2.31.0",
		Version:     ptr("2.31.0"),
		InfoCode:    ptr(scanossapi.InfoCodeWARNING),
		InfoMessage: ptr("Showing results for pkg:pypi/requests, published from this source repository"),
	}
	got, ok := RemediationAlternative(fallback)
	if !ok || got != (Alternative{Purl: "pkg:pypi/requests", Version: "2.31.0"}) {
		t.Errorf("fallback = %+v, %v; want pkg:pypi/requests 2.31.0", got, ok)
	}

	fallback.InfoMessage = ptr("Showing results for pkg:pypi/requests@2.31.1, published from this source repository")
	if got, _ := RemediationAlternative(fallback); got.Version != "2.31.1" {
		t.Errorf("version = %q, want the purl's 2.31.1", got.Version)
	}

	hit := scanossapi.ComponentRemediationInfo{Purl: "pkg:pypi/requests@2.31.0", Version: ptr("2.31.0")}
	if _, ok := RemediationAlternative(hit); ok {
		t.Error("a plain hit is not an alternative")
	}
	miss := scanossapi.ComponentRemediationInfo{
		Purl: "pkg:github/acme/none@v1.0.0", InfoCode: ptr(scanossapi.InfoCodeCOMPONENTNOTFOUND), InfoMessage: ptr("Component not found"),
	}
	if _, ok := RemediationAlternative(miss); ok {
		t.Error("a miss is not an alternative")
	}
}
