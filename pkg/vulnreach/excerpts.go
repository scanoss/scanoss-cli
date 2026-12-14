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

	"github.com/scanoss/reach/appreach"
	engine "github.com/scanoss/reach/vulnreach"
)

// attachExcerpts gives every chain frame of verdicts the source around its call: the project's
// frames from root, a dependency's from where Sources finds it on this machine (nothing is
// downloaded). Server-answered chains get them too: the server has no source, this machine
// often does. A frame whose source is not here says why (excerpt_unavailable).
func attachExcerpts(ctx context.Context, verdicts []engine.AdvisoryVerdict, root string, deps []appreach.Dependency, sources *Sources) {
	byComponent := make(map[string]appreach.Dependency, len(deps))
	for _, d := range deps {
		byComponent[engine.ComponentKey{Purl: canonicalPurl(d.Purl), Version: d.Version}.String()] = d
	}
	engine.AttachExcerpts(verdicts, func(component string) string {
		if component == appreach.Root.String() {
			return root
		}
		d, ok := byComponent[component]
		if !ok {
			return ""
		}
		src, err := sources.Locate(ctx, d)
		if err != nil {
			return ""
		}
		return src.Dir
	})
}
