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

import "testing"

func ptr[T any](v T) *T { return &v }

// alternative accepts only a purl that parses, splits off its version and keeps qualifiers and
// subpath as written. Nothing is guessed.
func TestAlternativePurl(t *testing.T) {
	tests := []struct {
		purl string
		want Alternative
		ok   bool
	}{
		{"pkg:pypi/requests", Alternative{Purl: "pkg:pypi/requests"}, true},
		{"pkg:golang/github.com/gorilla/mux", Alternative{Purl: "pkg:golang/github.com/gorilla/mux"}, true},
		{"pkg:npm/%40angular/core", Alternative{Purl: "pkg:npm/%40angular/core"}, true},
		{"pkg:pypi/requests@2.31.0", Alternative{Purl: "pkg:pypi/requests", Version: "2.31.0"}, true},
		{"pkg:maven/org.example/lib@1.0?type=jar", Alternative{Purl: "pkg:maven/org.example/lib?type=jar", Version: "1.0"}, true},
		{"pkg:pypi/requests@", Alternative{Purl: "pkg:pypi/requests"}, true},

		{"", Alternative{}, false},
		{"requests", Alternative{}, false},
		{"pkg:pypi/", Alternative{}, false},
		{"pkg:pypi/requests pkg:pypi/flask", Alternative{}, false},
		{"Showing results for pkg:pypi/requests, published from this source repository", Alternative{}, false},
		{"¯\\_(ツ)_/¯", Alternative{}, false},
	}
	for _, tt := range tests {
		got, ok := alternative(tt.purl)
		if ok != tt.ok || got != tt.want {
			t.Errorf("alternative(%q) = %+v, %v; want %+v, %v", tt.purl, got, ok, tt.want, tt.ok)
		}
	}
}
