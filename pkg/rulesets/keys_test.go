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

package rulesets

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

// The UAT API signs its leases with uat-2026-11. The CLI trusts that key when it talks to the UAT
// API, without SCANOSS_RULESET_PUBKEYS, and only there: a UAT key must not sign rulesets a
// production user runs.
func TestTrustedKeysForHost(t *testing.T) {
	t.Setenv(PubKeysEnv, "")
	uat, err := TrustedKeysFor("uat.scanoss.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := uat["uat-2026-11"]; !ok {
		t.Errorf("uat.scanoss.com does not trust uat-2026-11: %v", keyIDs(uat))
	}
	if _, ok := uat["srv-2026-11"]; !ok {
		t.Errorf("uat.scanoss.com does not trust the production key: %v", keyIDs(uat))
	}
	for _, host := range []string{"api.scanoss.com", "api.osskb.org", "uat.scanoss.com.evil.example", ""} {
		keys, err := TrustedKeysFor(host)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := keys["uat-2026-11"]; ok {
			t.Errorf("%q trusts the UAT key", host)
		}
	}
}

// A lease signed by a key the CLI does not trust says which key and how to trust it.
func TestUnknownKeyErrorSaysHowToTrustIt(t *testing.T) {
	env, err := json.Marshal(envelope{Format: LeaseFormat, Lease: []byte(`{"format":"` + LeaseFormat + `","signing_key_id":"lab-1"}`)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = parseLease(env, map[string]ed25519.PublicKey{"srv": make([]byte, ed25519.PublicKeySize)})
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{`"lab-1"`, PubKeysEnv + "=lab-1:<base64 public key>"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not say %q", err, want)
		}
	}
}

func keyIDs[V any](m map[string]V) []string {
	var ids []string
	for id := range m {
		ids = append(ids, id)
	}
	return ids
}
