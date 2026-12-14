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
	"errors"
	"fmt"
)

// StatusError is returned by the transport when the API responds with a non-success
// status (anything outside the 2xx range). It exposes the status code so callers can
// branch on it (e.g. distinguish 401 Unauthorized) via errors.As.
type StatusError struct {
	StatusCode int
	Body       string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("API returned status %d: %s", e.StatusCode, e.Body)
}

// PartialError is returned, together with the answer, by a batch query that split into chunks
// when some chunks failed and at least one did not: the answer covers every component except the
// ones in Failed. Check for it with errors.As and keep the answer; any other error means there is
// no answer.
type PartialError struct {
	// Failed are the chunks that got no answer, each with the components it held.
	Failed []ChunkError
}

func (e *PartialError) Error() string {
	n := 0
	for _, f := range e.Failed {
		n += len(f.Purls)
	}
	return fmt.Sprintf("%d component(s) in %d chunk(s) got no answer: %v", n, len(e.Failed), errors.Join(e.Unwrap()...))
}

// Unwrap exposes each chunk's error, so errors.As and errors.Is reach, say, a *StatusError.
func (e *PartialError) Unwrap() []error {
	errs := make([]error, len(e.Failed))
	for i, f := range e.Failed {
		errs[i] = f
	}
	return errs
}

// Purls lists every component left without an answer.
func (e *PartialError) Purls() []string {
	var out []string
	for _, f := range e.Failed {
		out = append(out, f.Purls...)
	}
	return out
}
