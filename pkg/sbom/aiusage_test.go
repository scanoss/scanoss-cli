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

package sbom

import (
	"encoding/json"
	"reflect"
	"testing"
)

// The ai block reads back what it wrote, keys sorted, keeping the keys a newer rule adds.
func TestAIDetailsRoundTrip(t *testing.T) {
	in := `{"api":"openai.chat.completions.create","cwe":["CWE-78"],"framework":"flask","model":"gpt-4o","model_resolution":"literal","owasp":"LLM05","provider":"openai","risk":"critical","type":"prompt_flow"}`
	var d AIDetails
	if err := json.Unmarshal([]byte(in), &d); err != nil {
		t.Fatal(err)
	}
	if d.Model != "gpt-4o" || d.OWASP != "LLM05" || !reflect.DeepEqual(d.CWE, []string{"CWE-78"}) || d.Extra["framework"] != "flask" {
		t.Fatalf("decoded %+v", d)
	}
	out, err := json.Marshal(d)
	if err != nil || string(out) != in {
		t.Fatalf("encoded %s, %v\nwant    %s", out, err, in)
	}
}

// A null model, as earlier reports wrote it, reads as no model; a single cwe as a list of one.
func TestAIDetailsReadsEarlierShapes(t *testing.T) {
	var d AIDetails
	if err := json.Unmarshal([]byte(`{"type":"model_usage","model":null,"model_resolution":"unresolved","cwe":"CWE-94","risk":"info"}`), &d); err != nil {
		t.Fatal(err)
	}
	if d.Model != "" || d.ModelResolution != "unresolved" || !reflect.DeepEqual(d.CWE, []string{"CWE-94"}) || d.Extra != nil {
		t.Fatalf("decoded %+v", d)
	}
}
