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

package wfp

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strconv"
)

// relLabel is the path a file is labelled by in its WFP "file=" line: relative to root in
// slash form when root is set and the file sits under it, the path as given otherwise. It is
// the one place the label is computed, so the obfuscator and the fingerprinter agree on what
// an un-obfuscated scan would have sent — the obfuscator maps each id back to exactly this.
func relLabel(filePath, root string) string {
	if root == "" {
		return filePath
	}
	if rel, err := filepath.Rel(root, filePath); err == nil {
		return filepath.ToSlash(rel)
	}
	return filePath
}

// obfExt is the suffix an obfuscated id keeps from a path: the final extension including the
// dot (".c", ".tar.gz" → ".gz"), or empty for an extensionless name. The engine matches on it,
// so it is the one thing about the path the obfuscated id preserves.
func obfExt(label string) string {
	return filepath.Ext(label)
}

// Obfuscator replaces each scanned file's path in the WFP with an opaque id that keeps only
// the file extension, so a scan can be run without sending any path or filename to the API.
// The id-to-path map is kept locally and never uploaded; it is what turns the ids in the scan
// result back into real paths (see Scan's WithPathDeobfuscation and the deobfuscate step).
//
// Ids are the sequence number of the path in sorted order plus its extension ("0.c", "1.h",
// …), matching scanoss.py. Assigning them from a sorted, pre-built list — rather than a shared
// counter — keeps them stable across runs and free of a per-worker race, so the concurrent,
// streaming fingerprinter can read the map with no synchronisation.
//
// Unlike scanoss.py, the obfuscated "file=" line also hides the real size (it is sent as 0):
// the path is not the only thing a size can leak about a file.
type Obfuscator struct {
	byPath map[string]string // scanned file path (as passed to the fingerprinter) → opaque id
	idPath map[string]string // opaque id → the real path label (what an un-obfuscated scan would send)
}

// NewObfuscator assigns an opaque id to every file, keyed by the exact path strings the
// fingerprinter will be given (so a worker can look its id up with no label recomputation) and
// reverse-mapped by the label an un-obfuscated scan would have sent. root is what the labels
// are taken relative to, the same value passed to Files/Stream.
func NewObfuscator(files []string, root string) *Obfuscator {
	type entry struct{ path, label string }
	entries := make([]entry, 0, len(files))
	for _, f := range files {
		entries = append(entries, entry{path: f, label: relLabel(f, root)})
	}
	// Sorted by label so the ids a given tree produces are the same on every run, whatever
	// order collection walked the files in. The path breaks ties for the rare case two files
	// share a label (distinct absolute paths resolving to the same relative label).
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].label != entries[j].label {
			return entries[i].label < entries[j].label
		}
		return entries[i].path < entries[j].path
	})

	o := &Obfuscator{
		byPath: make(map[string]string, len(entries)),
		idPath: make(map[string]string, len(entries)),
	}
	for i, e := range entries {
		id := strconv.Itoa(i) + obfExt(e.label)
		o.byPath[e.path] = id
		o.idPath[id] = e.label
	}
	return o
}

// idFor returns the opaque id assigned to a scanned file path, and whether one was assigned.
// A file the obfuscator does not know is not in the map; the fingerprinter fails safe rather
// than emit the real path (see generateFingerprint).
func (o *Obfuscator) idFor(filePath string) (string, bool) {
	if o == nil {
		return "", false
	}
	id, ok := o.byPath[filePath]
	return id, ok
}

// ReverseMap returns the id-to-path map: what each opaque id in the WFP and in the scan result
// stands for. It is the map a caller persists next to a saved WFP (WriteMap) and hands to a
// scan to turn result ids back into real paths (scanoss.WithPathDeobfuscation). The returned
// map is the obfuscator's own — treat it as read-only.
func (o *Obfuscator) ReverseMap() map[string]string {
	if o == nil {
		return nil
	}
	return o.idPath
}

// WriteMap writes an id-to-path obfuscation map as indented JSON (keys sorted by encoding/json,
// so the file is stable and inspectable). It is written next to an obfuscated WFP so the real
// paths can be restored from a later scan of that WFP — a raw .wfp alone cannot be reversed.
func WriteMap(w io.Writer, idToPath map[string]string) error {
	b, err := json.MarshalIndent(idToPath, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding the obfuscation map: %w", err)
	}
	if _, err := w.Write(b); err != nil {
		return fmt.Errorf("writing the obfuscation map: %w", err)
	}
	return nil
}

// ReadMap reads an id-to-path obfuscation map written by WriteMap. It is how `scan wfp
// --path-map` restores the real paths of an already-obfuscated WFP.
func ReadMap(r io.Reader) (map[string]string, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("reading the obfuscation map: %w", err)
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parsing the obfuscation map: %w", err)
	}
	return m, nil
}
