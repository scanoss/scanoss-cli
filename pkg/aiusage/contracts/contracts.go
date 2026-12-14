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

// Package contracts holds the types of the AI SDK client objects (what a
// constructor returns, what its attributes hold), which reach needs to type
// calls such as client.chat.completions.create, and the library calls a
// prompt flow passes: callbacks a library runs, and calls returning an argument.
package contracts

import (
	"embed"
	"sync"

	reachcontracts "github.com/scanoss/reach/callgraph/contracts"
)

//go:embed python/*.yaml node/*.yaml
var files embed.FS

var install sync.Once

// Install makes these contracts reach's knowledge base, once per process.
// reach holds a single knowledge base per process, so a process that also
// installs another one must merge both.
func Install() {
	install.Do(func() { reachcontracts.SetSource(files) })
}
