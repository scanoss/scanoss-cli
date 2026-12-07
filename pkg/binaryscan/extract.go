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

// Package binaryscan identifies the open source components inside compiled binaries.
//
// The client side is local: it reads ELF executables (a file, a directory tree, or the final
// filesystem of a container image tarball) and reduces each to hashes with the public
// github.com/scanoss/binscan library: code signatures of its functions, hashes of its strings
// and of its constant tables. Only those hashes are sent to the SCANOSS API, which answers
// with the components and versions that hold them. No string and no byte of a binary leaves
// the machine. Identity the binary states about itself (a Go build info, for instance) is read
// locally and reported as metadata evidence; it needs no request.
package binaryscan

import (
	"bytes"
	"debug/elf"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/scanoss/binscan/codesig"
	"github.com/scanoss/binscan/container"
	"github.com/scanoss/binscan/elfx"
	"github.com/scanoss/binscan/features"
	"github.com/scanoss/binscan/gobin"
	"github.com/scanoss/binscan/literals"
)

// maxFileBytes is the largest file read into memory. Bigger files are skipped with a warning.
const maxFileBytes = 1 << 30

// Artifact is what one ELF file reduces to: the hashes that are sent, and the identity claims
// that stay local.
type Artifact struct {
	// ID is the path of the file, relative to the scanned root ("usr/bin/foo", slash separated).
	ID      string
	Codesig []string
	Strings []string
	Tables  []string
	// Metadata are the claims the binary makes about itself. They are never sent.
	Metadata []features.Claim
}

// hashCount is the number of hashes the artifact adds to a request.
func (a *Artifact) hashCount() int { return len(a.Codesig) + len(a.Strings) + len(a.Tables) }

// Collection is the artifacts found under one input.
type Collection struct {
	Artifacts []*Artifact
	// Skipped counts the regular files that are not ELF, and those that could not be read.
	Skipped int
}

// Collect reads the input: a file, a directory (recursively) or a container image tarball
// (.tar, the output of `docker save`). Files that are not ELF are skipped.
func Collect(input string) (*Collection, error) {
	info, err := os.Stat(input)
	if err != nil {
		return nil, fmt.Errorf("binaryscan: %w", err)
	}
	c := &Collection{}
	switch {
	case info.IsDir():
		err = c.walkDir(input)
	case strings.EqualFold(filepath.Ext(input), ".tar"):
		err = c.readImage(input)
	default:
		c.addFile(input, filepath.Base(input))
	}
	if err != nil {
		return nil, err
	}
	sort.Slice(c.Artifacts, func(i, j int) bool { return c.Artifacts[i].ID < c.Artifacts[j].ID })
	return c, nil
}

func (c *Collection) walkDir(root string) error {
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			slog.Warn("cannot read", "path", path, "error", err)
			c.Skipped++
			return nil
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		// Symbolic links are not followed: the target is scanned where it lives, or not at all.
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		c.addFile(path, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return fmt.Errorf("binaryscan: walk %s: %w", root, err)
	}
	return nil
}

func (c *Collection) addFile(path, id string) {
	f, err := os.Open(path)
	if err != nil {
		slog.Warn("cannot read", "path", path, "error", err)
		c.Skipped++
		return
	}
	defer func() { _ = f.Close() }()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil || string(magic[:]) != elf.ELFMAG {
		c.Skipped++
		return
	}
	if st, err := f.Stat(); err == nil && st.Size() > maxFileBytes {
		slog.Warn("file too large, skipped", "path", path, "bytes", st.Size())
		c.Skipped++
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("cannot read", "path", path, "error", err)
		c.Skipped++
		return
	}
	c.add(id, data)
}

func (c *Collection) readImage(tarball string) error {
	img, err := container.Read(tarball)
	if err != nil {
		return fmt.Errorf("binaryscan: read image %s: %w", tarball, err)
	}
	for _, p := range img.Paths() {
		c.add(strings.TrimPrefix(p, "/"), img.Files[p].Data)
	}
	return nil
}

// add fingerprints data under id, or counts it as skipped when it is not an ELF file.
func (c *Collection) add(id string, data []byte) {
	a, ok := Fingerprint(id, data)
	if !ok {
		c.Skipped++
		return
	}
	c.Artifacts = append(c.Artifacts, a)
}

// Fingerprint reduces the bytes of one file to an Artifact. ok is false when data is not an ELF
// file. A file whose code cannot be signed (not x86-64, or without unwind tables, as Go
// binaries) still yields its string and table hashes and its metadata claims.
func Fingerprint(id string, data []byte) (a *Artifact, ok bool) {
	if len(data) < 4 || !bytes.Equal(data[:4], []byte(elf.ELFMAG)) {
		return nil, false
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		slog.Debug("not a readable ELF file", "path", id, "error", err)
		return nil, false
	}
	defer func() { _ = f.Close() }()

	a = &Artifact{ID: id}
	if fns, err := codesig.Fingerprint(bytes.NewReader(data)); err != nil {
		slog.Debug("no code signatures", "path", id, "error", err)
	} else {
		hashes := make([]uint64, 0, len(fns))
		for _, fn := range fns {
			hashes = append(hashes, fn.Exact)
		}
		a.Codesig = hexSet(hashes)
	}
	strs := elfx.Strings(f, literals.MinLen)
	hashes := make([]uint64, 0, len(strs))
	for _, s := range strs {
		hashes = append(hashes, literals.Hash(s))
	}
	a.Strings = hexSet(hashes)
	a.Tables = hexSet(literals.BinaryTableKeys(f))
	if claims, _, isGo := gobin.Info(bytes.NewReader(data)); isGo {
		a.Metadata = claims
	}
	return a, true
}

// hexSet renders the distinct hashes as 16 lowercase hex digits each, sorted.
func hexSet(hashes []uint64) []string {
	out := make([]string, 0, len(hashes))
	seen := make(map[uint64]struct{}, len(hashes))
	for _, h := range hashes {
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, fmt.Sprintf("%016x", h))
	}
	slices.Sort(out)
	return out
}
