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
	scanossapi "github.com/scanoss/scanoss.api-sdk"
)

// The per-item status the API sends next to info_code and info_message (scanoss.api#409): a code,
// OK when the item carries data and ERROR when it carries none, and details whose codes are an
// open set, each with a severity. A detail code this SDK does not know is never an error; only the
// status code decides whether an item is resolved.
const (
	// detailSourceFallback says the data comes from another package than the one asked, the one
	// published from the requested purl's source repository, named in data[dataServedPurl].
	detailSourceFallback = "SOURCE_FALLBACK"
	// dataServedPurl is the data key of a SOURCE_FALLBACK detail with the purl of the package
	// whose data is served.
	dataServedPurl = "served_purl"
)

// ItemResolved reports whether an item of a batch response carries an answer, the way the API
// counts it in the batch status. Pass the item's Status and InfoCode, which every item that has
// them carries under those names.
//
// When the item has a status, its code decides: OK is resolved and ERROR is not, whatever
// info_code says. Without one (a server that predates the per-item status), or with a code other
// than OK or ERROR, info_code decides as before: resolved when it is absent, WARNING (a source
// fallback, see ItemAlternative) or REQUIREMENT_NOT_MET.
func ItemResolved(status *scanossapi.ItemStatus, code *scanossapi.InfoCode) bool {
	if ok, known := statusOK(status); known {
		return ok
	}
	if code == nil {
		return true
	}
	switch *code {
	case "", scanossapi.InfoCodeWARNING, scanossapi.InfoCodeREQUIREMENTNOTMET:
		return true
	}
	return false
}

// ItemAlternative reports whether the API answered an item with another purl's data (a source
// fallback), and which. Pass the item's Status, InfoCode and InfoMessage.
//
// When the item has a status, only the status is read: the item is an alternative when its code
// is OK and a SOURCE_FALLBACK detail names a purl that parses in data.served_purl. The messages
// are not parsed, and an ERROR item is never an alternative. Without a status (a server that
// predates it), or with a code other than OK or ERROR, it is AlternativeFrom(code, msg).
//
// As with AlternativeFrom, Purl has no version; Version is the one in served_purl, if any. The
// remediation endpoint names the package without one: take it from the item's version.
func ItemAlternative(status *scanossapi.ItemStatus, code *scanossapi.InfoCode, msg *string) (Alternative, bool) {
	ok, known := statusOK(status)
	if !known {
		return AlternativeFrom(code, msg)
	}
	if !ok || status.Details == nil {
		return Alternative{}, false
	}
	for _, d := range *status.Details {
		if d.Code != detailSourceFallback || d.Data == nil {
			continue
		}
		if a, ok := alternative((*d.Data)[dataServedPurl], ""); ok {
			return a, true
		}
	}
	return Alternative{}, false
}

// statusOK reads a per-item status code. known is false when there is no status or its code is
// neither OK nor ERROR, the only two the API defines: the caller then reads info_code as for a
// server that does not send a status.
func statusOK(st *scanossapi.ItemStatus) (ok, known bool) {
	if st == nil {
		return false, false
	}
	switch st.Code {
	case scanossapi.ItemStatusCodeOK:
		return true, true
	case scanossapi.ItemStatusCodeERROR:
		return false, true
	}
	return false, false
}
