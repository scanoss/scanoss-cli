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

// Every file loads and merges, and each SDK client types its model call.
func TestContractsLoad(t *testing.T) {
	kb, err := reachcontracts.LoadFS(files, "python")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ class, attr, want string }{
		{"openai.OpenAI", "chat", "openai.resources.chat.chat.Chat"},
		{"openai.AzureOpenAI", "chat", "openai.resources.chat.chat.Chat"},
		{"anthropic.Anthropic", "messages", "anthropic.resources.messages.messages.Messages"},
		{"google.genai.client.Client", "models", "google.genai.models.Models"},
		{"mistralai.client.sdk.Mistral", "chat", "mistralai.client.chat.Chat"},
	} {
		if got := kb.AttributeType(c.class, c.attr); got != c.want {
			t.Errorf("%s.%s = %q, want %q", c.class, c.attr, got, c.want)
		}
	}
}
