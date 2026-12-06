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
	"context"
	"strings"
	"testing"
)

// Without a rules directory the run downloads the ruleset, which needs an API key; a
// directory with no valid card is an error, since a run with nothing to match would read as clean.
func TestLoadCards(t *testing.T) {
	if _, _, err := LoadCards(context.Background(), Rules{Ruleset: "vulnerabilities@latest"}); !IsRulesUnavailable(err) || !strings.Contains(err.Error(), "API key required") {
		t.Errorf("ruleset: %v", err)
	}
	if _, _, err := LoadCards(context.Background(), Rules{Dir: t.TempDir()}); !IsRulesUnavailable(err) {
		t.Errorf("empty dir: %v", err)
	}
	if _, _, err := LoadCards(context.Background(), Rules{Dir: "testdata/nowhere"}); !IsRulesUnavailable(err) {
		t.Errorf("missing dir: %v", err)
	}
	dir := t.TempDir()
	put(t, dir+"/bad.cards", "format: scanoss-cards/3\nrules:\n  vuln.X:\n    purl: pkg:pypi/x\ncards: []\n")
	if _, _, err := LoadCards(context.Background(), Rules{Dir: dir}); !IsRulesUnavailable(err) {
		t.Errorf("only invalid cards: %v", err)
	}
	set, release, err := LoadCards(context.Background(), Rules{Dir: "testdata/pyproject/cards"})
	if err != nil || len(set.Cards) != 4 {
		t.Fatalf("fixture cards: %v", err)
	}
	release()
}
