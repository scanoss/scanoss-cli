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

// node is a JSON value rebuilt from configfile entries.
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

// treeOf rebuilds one file's JSON from its entries, which come in document order with
// each object or array before its children.
func treeOf(entries []configfile.Entry) *node {
	var stack []*node // stack[d] is the open container at path depth d
	root := &node{}
	for _, e := range entries {
		n := &node{}
		switch e.ValueType {
		case configfile.ValueTypeObject:
			n.isObj = true
		case configfile.ValueTypeString:
			n.str, n.isStr = e.Value, true
		}
		d := len(e.Path)
		if d == 0 {
			root = n
		} else if d <= len(stack) {
			parent := stack[d-1]
			if parent.isObj {
				parent.members = append(parent.members, member{key: e.Path[d-1], line: e.KeyLine, val: n})
			} else {
				parent.items = append(parent.items, n)
			}
		}
		if e.ValueType == configfile.ValueTypeObject || e.ValueType == configfile.ValueTypeArray {
			stack = append(stack[:min(d, len(stack))], n)
		}
	}
	return root
}
