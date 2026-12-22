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
	"encoding/json"
	"testing"

	scanossapi "github.com/scanoss/scanoss.api-sdk"
)

// item decodes one remediation entry as the API sends it, so the tests read the same types a
// caller gets.
func item(t *testing.T, raw string) scanossapi.ComponentRemediationInfo {
	t.Helper()
	var c scanossapi.ComponentRemediationInfo
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatalf("decoding %s: %v", raw, err)
	}
	return c
}

// The per-item status decides when the server sends it; without it the legacy info_code says
// whether the item is resolved, and no served package is named; when both are there and disagree,
// the status wins.
func TestItemStatus(t *testing.T) {
	const fallbackMsg = `"info_message":"Showing results for pkg:pypi/requests, published from this source repository"`
	tests := []struct {
		name     string
		raw      string
		resolved bool
		alt      Alternative
		altOK    bool
	}{
		// A server that sends status.
		{"new server, OK", `{"purl":"pkg:npm/a@1.0.0","version":"1.0.0","status":{"code":"OK"},"risk":{}}`,
			true, Alternative{}, false},
		{"new server, OK with SOURCE_FALLBACK: served_purl from data, not the message",
			`{"purl":"pkg:github/psf/requests@v2.31.0","version":"2.31.0","info_code":"WARNING",` +
				`"info_message":"Showing results for pkg:pypi/not-this-one, published from this source repository",` +
				`"status":{"code":"OK","details":[{"severity":"info","code":"SOURCE_FALLBACK",` +
				`"message":"Showing results for pkg:pypi/not-this-one, published from this source repository",` +
				`"data":{"served_purl":"pkg:pypi/requests"}}]}}`,
			true, Alternative{Purl: "pkg:pypi/requests"}, true},
		{"new server, SOURCE_FALLBACK with a versioned served_purl",
			`{"purl":"pkg:github/psf/requests","status":{"code":"OK","details":[{"severity":"info",` +
				`"code":"SOURCE_FALLBACK","message":"m","data":{"served_purl":"pkg:pypi/requests@2.31.0"}}]}}`,
			true, Alternative{Purl: "pkg:pypi/requests", Version: "2.31.0"}, true},
		{"new server, ERROR",
			`{"purl":"pkg:npm/nolib@1.0.0","info_code":"COMPONENT_NOT_FOUND","info_message":"Component not found",` +
				`"status":{"code":"ERROR","details":[{"severity":"error","code":"COMPONENT_NOT_FOUND","message":"Component not found"}]}}`,
			false, Alternative{}, false},
		{"new server, unknown detail code and severity",
			`{"purl":"pkg:npm/a@1.0.0","status":{"code":"OK","details":[` +
				`{"severity":"warning","code":"SOMETHING_NEW","message":"m","data":{"k":"v"}},` +
				`{"severity":"notice","code":"ANOTHER_NEW","message":"m"}]}}`,
			true, Alternative{}, false},
		{"new server, ERROR with an unknown error code",
			`{"purl":"pkg:npm/a@1.0.0","status":{"code":"ERROR","details":[{"severity":"error","code":"SOMETHING_NEW","message":"m"}]}}`,
			false, Alternative{}, false},
		{"new server, SOURCE_FALLBACK without served_purl: the message is not parsed",
			`{"purl":"pkg:github/psf/requests","info_code":"WARNING",` + fallbackMsg + `,` +
				`"status":{"code":"OK","details":[{"severity":"info","code":"SOURCE_FALLBACK","message":"m"}]}}`,
			true, Alternative{}, false},
		{"new server, SOURCE_FALLBACK with a served_purl that is not a purl",
			`{"purl":"pkg:github/psf/requests","status":{"code":"OK","details":[{"severity":"info",` +
				`"code":"SOURCE_FALLBACK","message":"m","data":{"served_purl":"requests"}}]}}`,
			true, Alternative{}, false},

		// A server that predates status: the legacy reading, unchanged.
		{"old server, hit", `{"purl":"pkg:npm/a@1.0.0","version":"1.0.0","risk":{}}`, true, Alternative{}, false},
		// A source fallback from a server without status is resolved by its info_code but names no
		// package: info_message is never parsed.
		{"old server, WARNING source fallback", `{"purl":"pkg:github/psf/requests","info_code":"WARNING",` + fallbackMsg + `}`,
			true, Alternative{}, false},
		{"old server, other WARNING", `{"purl":"pkg:npm/a","info_code":"WARNING","info_message":"Showing results from version 1.0.0"}`,
			true, Alternative{}, false},
		{"old server, REQUIREMENT_NOT_MET", `{"purl":"pkg:npm/a","info_code":"REQUIREMENT_NOT_MET","info_message":"m"}`,
			true, Alternative{}, false},
		{"old server, COMPONENT_NOT_FOUND", `{"purl":"pkg:npm/a","info_code":"COMPONENT_NOT_FOUND","info_message":"m"}`,
			false, Alternative{}, false},
		{"old server, VERSION_NOT_FOUND", `{"purl":"pkg:npm/a","info_code":"VERSION_NOT_FOUND","info_message":"m"}`,
			false, Alternative{}, false},

		// Status and legacy fields disagree: the status wins.
		{"status ERROR, legacy WARNING fallback",
			`{"purl":"pkg:github/psf/requests","info_code":"WARNING",` + fallbackMsg + `,` +
				`"status":{"code":"ERROR","details":[{"severity":"error","code":"COMPONENT_NOT_FOUND","message":"m"}]}}`,
			false, Alternative{}, false},
		{"status OK, legacy COMPONENT_NOT_FOUND",
			`{"purl":"pkg:npm/a@1.0.0","info_code":"COMPONENT_NOT_FOUND","info_message":"m","status":{"code":"OK"}}`,
			true, Alternative{}, false},
		{"status OK without SOURCE_FALLBACK, legacy WARNING fallback",
			`{"purl":"pkg:github/psf/requests","info_code":"WARNING",` + fallbackMsg + `,"status":{"code":"OK"}}`,
			true, Alternative{}, false},

		// A status code the API does not define: not resolved and no alternative, whatever
		// info_code says. info_code is only read when there is no status at all.
		{"unknown status code, legacy miss",
			`{"purl":"pkg:npm/a","info_code":"COMPONENT_NOT_FOUND","info_message":"m","status":{"code":"PARTIAL"}}`,
			false, Alternative{}, false},
		{"unknown status code, no info_code",
			`{"purl":"pkg:npm/a@1.0.0","version":"1.0.0","status":{"code":"PARTIAL"},"risk":{}}`,
			false, Alternative{}, false},
		{"empty status, legacy WARNING fallback",
			`{"purl":"pkg:github/psf/requests","info_code":"WARNING",` + fallbackMsg + `,"status":{}}`,
			false, Alternative{}, false},
		{"unknown status code with a SOURCE_FALLBACK detail",
			`{"purl":"pkg:github/psf/requests","status":{"code":"PARTIAL","details":[{"severity":"info",` +
				`"code":"SOURCE_FALLBACK","message":"m","data":{"served_purl":"pkg:pypi/requests"}}]}}`,
			false, Alternative{}, false},
		{"ERROR with a SOURCE_FALLBACK detail: no alternative",
			`{"purl":"pkg:github/psf/requests","status":{"code":"ERROR","details":[` +
				`{"severity":"error","code":"COMPONENT_NOT_FOUND","message":"m"},` +
				`{"severity":"info","code":"SOURCE_FALLBACK","message":"m","data":{"served_purl":"pkg:pypi/requests"}}]}}`,
			false, Alternative{}, false},
		{"status null: read as a server without status",
			`{"purl":"pkg:github/psf/requests","info_code":"WARNING",` + fallbackMsg + `,"status":null}`,
			true, Alternative{}, false},
		{"first SOURCE_FALLBACK without a valid served_purl, second with one",
			`{"purl":"pkg:github/psf/requests","status":{"code":"OK","details":[` +
				`{"severity":"info","code":"SOURCE_FALLBACK","message":"m","data":{"served_purl":"not a purl"}},` +
				`{"severity":"info","code":"SOURCE_FALLBACK","message":"m","data":{"served_purl":"pkg:pypi/requests"}}]}}`,
			true, Alternative{Purl: "pkg:pypi/requests"}, true},
		{"served_purl with an empty version",
			`{"purl":"pkg:github/psf/requests","status":{"code":"OK","details":[{"severity":"info",` +
				`"code":"SOURCE_FALLBACK","message":"m","data":{"served_purl":"pkg:pypi/requests@"}}]}}`,
			true, Alternative{Purl: "pkg:pypi/requests"}, true},
		{"lower-case ok is not OK",
			`{"purl":"pkg:npm/a@1.0.0","status":{"code":"ok"},"risk":{}}`,
			false, Alternative{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := item(t, tt.raw)
			if got := ItemResolved(c.Status, c.InfoCode); got != tt.resolved {
				t.Errorf("ItemResolved = %v, want %v", got, tt.resolved)
			}
			alt, ok := ItemAlternative(c.Status)
			if ok != tt.altOK || alt != tt.alt {
				t.Errorf("ItemAlternative = %+v, %v; want %+v, %v", alt, ok, tt.alt, tt.altOK)
			}
		})
	}
}

func TestItemStatusNil(t *testing.T) {
	if !ItemResolved(nil, nil) {
		t.Error("no status and no info_code: want resolved")
	}
	if _, ok := ItemAlternative(nil); ok {
		t.Error("no status: want no alternative")
	}
	ok := &scanossapi.ItemStatus{Code: scanossapi.ItemStatusCodeOK}
	if _, found := ItemAlternative(ok); found {
		t.Error("OK with no details: want no alternative")
	}
	if !ItemResolved(ok, nil) {
		t.Error("OK status alone: want resolved")
	}
	unknown := &scanossapi.ItemStatus{Code: scanossapi.ItemStatusCode("PARTIAL")}
	warning := scanossapi.InfoCodeWARNING
	if ItemResolved(unknown, nil) || ItemResolved(unknown, &warning) {
		t.Error("a status with an unknown code: want not resolved, whatever info_code says")
	}
}
