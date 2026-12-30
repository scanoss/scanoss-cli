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

package mcp

import "github.com/scanoss/reach/configfile"

// node is a JSON value that remembers the line each object key is on.
type node struct {
	members []member // object members, in file order
	items   []*node  // array items
	str     string
	isObj   bool
	isStr   bool
}

type member struct {
	key  string
	line int
	val  *node
}

// get returns the member named key, or nil.
func (n *node) get(key string) *member {
	if n == nil || !n.isObj {
		return nil
	}
	for i := range n.members {
		if n.members[i].key == key {
			return &n.members[i]
		}
	}
	return nil
}

// stringOf returns the string value of member key, or "".
func (n *node) stringOf(key string) string {
	if m := n.get(key); m != nil && m.val.isStr {
		return m.val.str
	}
	return ""
}

// treeOf rebuilds the JSON value of one file from its configfile entries, which come in file
// order with every object and array before what it holds. It returns nil for no entries.
func treeOf(entries []configfile.Entry) *node {
	var open []*node // open[d] is the container at depth d
	var root *node
	for _, e := range entries {
		n := &node{
			isObj: e.ValueType == configfile.ValueTypeObject,
			isStr: e.ValueType == configfile.ValueTypeString,
		}
		if n.isStr {
			n.str = e.Value
		}
		depth := len(e.Path)
		if depth == 0 {
			root = n
		} else if depth <= len(open) {
			parent := open[depth-1]
			if parent.isObj {
				parent.members = append(parent.members, member{key: e.Path[depth-1], line: e.KeyLine, val: n})
			} else {
				parent.items = append(parent.items, n)
			}
		}
		open = append(open[:min(depth, len(open))], n)
	}
	return root
}
