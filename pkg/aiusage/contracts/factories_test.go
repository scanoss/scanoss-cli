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

package contracts

import (
	"testing"

	reachcontracts "github.com/scanoss/reach/callgraph/contracts"
)

// A factory returning an undeclared type types nothing, so every factory must
// return a type the hierarchy declares.
func TestFactoriesReturnDeclaredTypes(t *testing.T) {
	kb, err := reachcontracts.LoadFS(files, "python")
	if err != nil {
		t.Fatal(err)
	}
	for key, cs := range kb.Contracts {
		for _, c := range cs {
			if c.Role != string(reachcontracts.RoleFactory) {
				continue
			}
			if _, ok := kb.Hierarchy[c.Return.Type]; !ok {
				t.Errorf("%s returns %q, which no hierarchy declares", key, c.Return.Type)
			}
		}
	}
}

// Each client, aliases included, returns its type and types its model call.
func TestClientFactories(t *testing.T) {
	kb, err := reachcontracts.LoadFS(files, "python")
	if err != nil {
		t.Fatal(err)
	}
	for method, want := range map[string]string{
		"groq.Client":                         "groq.Groq",
		"groq.AsyncClient.<init>":             "groq.AsyncGroq",
		"together.Client":                     "together.Together",
		"together.AsyncClient.<init>":         "together.AsyncTogether",
		"ollama.Client":                       "ollama.Client",
		"cohere.ClientV2":                     "cohere.ClientV2",
		"google.generativeai.GenerativeModel": "google.generativeai.GenerativeModel",
	} {
		got := kb.ContractsFor(method, 0)
		if len(got) == 0 || got[0].Return.Type != want {
			t.Errorf("%s returns %+v, want %s", method, got, want)
		}
	}
	for _, c := range []struct{ class, attr, want string }{
		{"groq.Groq", "chat", "groq.resources.chat.chat.Chat"},
		{"groq.resources.chat.chat.AsyncChat", "completions", "groq.resources.chat.completions.AsyncCompletions"},
		{"together.Together", "chat", "together.resources.chat.chat.ChatResource"},
	} {
		if got := kb.AttributeType(c.class, c.attr); got != c.want {
			t.Errorf("%s.%s = %q, want %q", c.class, c.attr, got, c.want)
		}
	}
}
