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
// The CLI reads ELF, PE and Mach-O files locally. It sends opaque IDs, hashes of
// functions, strings and tables, and candidate version tokens with hashed prefixes
// to the SCANOSS API. File paths, binaries and Go build info stay local.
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
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/scanoss/binscan/binfile"
	"github.com/scanoss/binscan/codesig"
	"github.com/scanoss/binscan/container"
	"github.com/scanoss/binscan/elfx"
	"github.com/scanoss/binscan/features"
	"github.com/scanoss/binscan/gobin"
	"github.com/scanoss/binscan/literals"
)

// maxFileBytes is the largest file read into memory. Bigger files are skipped with a warning.
const maxFileBytes = 1 << 30

// largeFileThreshold serializes fingerprinting of files above this size so concurrent workers
// do not hold multiple huge binaries in memory simultaneously.
const largeFileThreshold = 64 << 20

var largeFileMu sync.Mutex

// Artifact holds the fingerprints and local identity claims of one ELF, PE or Mach-O file.
type Artifact struct {
	// ID is the path of the file, relative to the scanned root ("usr/bin/foo", slash separated).
	ID      string
	Codesig []string
	Strings []string
	Tables  []string
	// VersionStrings are literals followed by a version number ("OpenSSL " and "3.0.13"): the
	// hash of the literal and the number. The server keeps the candidates it indexes.
	VersionStrings []VersionString
	// Truncated is set when the artifact held more hashes than MaxHashesPerArtifact and was cut.
	Truncated bool
	// Metadata are the claims the binary makes about itself. They are never sent.
	Metadata []features.Claim
}

// hashCount is the number of hashes the artifact adds to a request.
func (a *Artifact) hashCount() int {
	return len(a.Codesig) + len(a.Strings) + len(a.Tables) + len(a.VersionStrings)
}

// VersionString is the request form of a version literal.
type VersionString struct {
	Hash    string `json:"hash"`
	Version string `json:"version"`
}

// MaxHashesPerArtifact is the most hashes the API takes for one artifact. A larger artifact is
// truncated (see truncate).
const MaxHashesPerArtifact = 500_000

// maxArtifactHashes is MaxHashesPerArtifact; tests lower it.
var maxArtifactHashes = MaxHashesPerArtifact

// truncate cuts the artifact to the cap, deterministically. Version strings are tiny and name a
// version, so they are reserved first and kept whole (only more of them than the cap are cut).
// The rest of the room goes to code signatures, then strings, then tables, each in its sorted
// order: strings identify a component on their own, tables are the largest and the weakest.
// It reports whether anything was dropped.
func (a *Artifact) truncate(limit int) bool {
	total := a.hashCount()
	if total <= limit {
		return false
	}
	max := limit
	if len(a.VersionStrings) > limit {
		a.VersionStrings = a.VersionStrings[:limit]
	}
	limit -= len(a.VersionStrings)
	keep := func(s []string) []string {
		if len(s) > limit {
			s = s[:limit]
		}
		limit -= len(s)
		return s
	}
	dropped := [3]int{len(a.Codesig), len(a.Strings), len(a.Tables)}
	a.Codesig = keep(a.Codesig)
	a.Strings = keep(a.Strings)
	a.Tables = keep(a.Tables)
	dropped[0] -= len(a.Codesig)
	dropped[1] -= len(a.Strings)
	dropped[2] -= len(a.Tables)
	a.Truncated = true
	slog.Warn("artifact has too many hashes and is sent truncated", "path", a.ID, "hashes", total, "kept", max,
		"dropped_codesig", dropped[0], "dropped_strings", dropped[1], "dropped_tables", dropped[2])
	return true
}

// Collection is the artifacts found under one input.
type Collection struct {
	Artifacts []*Artifact
	// Skipped counts the regular files that are not ELF, PE or Mach-O, and those that could not
	// be read.
	Skipped int
}

// Collect reads the input: a file, a directory (recursively) or a container image tarball
// (.tar, the output of `docker save`). Files that are not ELF, PE or Mach-O are skipped.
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

func collectWorkers() int {
	n := runtime.GOMAXPROCS(0)
	if n < 1 {
		return 1
	}
	if n > 4 {
		return 4
	}
	return n
}

type pendingFile struct {
	path string
	id   string
}

func (c *Collection) walkDir(root string) error {
	var files []pendingFile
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
		files = append(files, pendingFile{path: path, id: filepath.ToSlash(rel)})
		return nil
	})
	if err != nil {
		return fmt.Errorf("binaryscan: walk %s: %w", root, err)
	}
	if len(files) <= 1 {
		for _, pf := range files {
			c.addFile(pf.path, pf.id)
		}
		return nil
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	jobs := make(chan pendingFile)
	workers := min(collectWorkers(), len(files))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pf := range jobs {
				arts, ok := fingerprintFile(pf.path, pf.id)
				mu.Lock()
				if !ok {
					c.Skipped++
				} else {
					c.Artifacts = append(c.Artifacts, arts...)
				}
				mu.Unlock()
			}
		}()
	}
	for _, pf := range files {
		jobs <- pf
	}
	close(jobs)
	wg.Wait()
	return nil
}

func fingerprintFile(path, id string) ([]*Artifact, bool) {
	f, err := os.Open(path)
	if err != nil {
		slog.Warn("cannot read", "path", path, "error", err)
		return nil, false
	}
	var magic [4]byte
	_, err = io.ReadFull(f, magic[:])
	if err != nil || !supportedMagic(id, magic[:]) {
		_ = f.Close()
		return nil, false
	}
	var fileSize int64
	if st, err := f.Stat(); err == nil {
		if st.Size() > maxFileBytes {
			_ = f.Close()
			slog.Warn("file too large, skipped", "path", path, "bytes", st.Size())
			return nil, false
		}
		fileSize = st.Size()
	}
	_ = f.Close()
	if fileSize > largeFileThreshold {
		largeFileMu.Lock()
		defer largeFileMu.Unlock()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("cannot read", "path", path, "error", err)
		return nil, false
	}
	return fingerprintAll(id, data)
}

func (c *Collection) addFile(path, id string) {
	arts, ok := fingerprintFile(path, id)
	if !ok {
		c.Skipped++
		return
	}
	c.Artifacts = append(c.Artifacts, arts...)
}

func (c *Collection) readImage(tarball string) error {
	img, err := container.Read(tarball)
	if err != nil {
		return fmt.Errorf("binaryscan: read image %s: %w", tarball, err)
	}
	c.addImage(img)
	return nil
}

// addImage fingerprints the files of the image's final filesystem.
func (c *Collection) addImage(img *container.Image) {
	paths := img.Paths()
	if len(paths) <= 1 {
		for _, p := range paths {
			c.add(strings.TrimPrefix(p, "/"), img.Files[p].Data)
		}
		return
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	jobs := make(chan string)
	workers := min(collectWorkers(), len(paths))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				arts, ok := fingerprintAll(strings.TrimPrefix(p, "/"), img.Files[p].Data)
				mu.Lock()
				if !ok {
					c.Skipped++
				} else {
					c.Artifacts = append(c.Artifacts, arts...)
				}
				mu.Unlock()
			}
		}()
	}
	for _, p := range paths {
		jobs <- p
	}
	close(jobs)
	wg.Wait()
}

// binaryMagic reports whether the first four bytes of a file start an ELF, PE (the DOS stub's
// "MZ") or Mach-O (thin or fat) file.
func binaryMagic(m []byte) bool {
	switch string(m) {
	case elf.ELFMAG, "\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe":
		return true
	}
	return len(m) >= 2 && m[0] == 'M' && m[1] == 'Z'
}

func supportedMagic(id string, m []byte) bool {
	if binaryMagic(m) {
		return true
	}
	if isJarExt(id) && isZipMagic(m) {
		return true
	}
	if isAsarExt(id) && isAsarMagic(m) {
		return true
	}
	return false
}

// add fingerprints data under id, or counts it as skipped when it is not a supported artifact.
func (c *Collection) add(id string, data []byte) {
	arts, ok := fingerprintAll(id, data)
	if !ok {
		c.Skipped++
		return
	}
	c.Artifacts = append(c.Artifacts, arts...)
}

func fingerprintAll(id string, data []byte) ([]*Artifact, bool) {
	a, ok := Fingerprint(id, data)
	if !ok {
		return nil, false
	}
	out := []*Artifact{a}
	if !isJarExt(id) && !isAsarExt(id) {
		pyinstallerExtract(data, func(name string, body []byte) {
			if ea, ok := Fingerprint(id+"!"+name, body); ok {
				out = append(out, ea)
			}
		})
	}
	return out, true
}

// Fingerprint reduces the bytes of one file to an Artifact. ok is false when data is not an ELF,
// PE, Mach-O, JAR/WAR/EAR or Electron ASAR file. A file whose code cannot be signed (not x86-64
// ELF, or without unwind tables, as Go binaries) still yields its string and table hashes and its
// local metadata claims (Go build info, Cargo registry paths, PyInstaller metadata, Maven POM
// properties, or npm package.json).
func Fingerprint(id string, data []byte) (a *Artifact, ok bool) {
	if isJarExt(id) && isZipMagic(data) {
		claims, ok := jarMetadata(id, data)
		if !ok {
			return nil, false
		}
		return &Artifact{ID: id, Metadata: claims}, true
	}
	if isAsarExt(id) && isAsarMagic(data) {
		claims, ok := asarMetadata(data)
		if !ok {
			return nil, false
		}
		return &Artifact{ID: id, Metadata: claims}, true
	}
	var strs []string
	var tables []uint64
	a = &Artifact{ID: id}
	if len(data) >= 4 && bytes.Equal(data[:4], []byte(elf.ELFMAG)) {
		f, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			slog.Debug("not a readable ELF file", "path", id, "error", err)
			return nil, false
		}
		defer func() { _ = f.Close() }()
		if fns, err := codesig.Fingerprint(bytes.NewReader(data)); err != nil {
			slog.Debug("no code signatures", "path", id, "error", err)
		} else {
			hashes := make([]uint64, 0, len(fns))
			for _, fn := range fns {
				hashes = append(hashes, fn.Exact)
			}
			a.Codesig = hexSet(hashes)
		}
		strs = elfx.Strings(f, literals.MinLen)
		tables = literals.BinaryTableKeys(f)
	} else {
		kind, secs, err := binfile.Sections(data)
		if err != nil {
			slog.Debug("not a readable PE or Mach-O file", "path", id, "error", err)
			return nil, false
		}
		slog.Debug("no code signatures for this format", "path", id, "format", string(kind))
		strs = binfile.Strings(secs)
		tables = binfile.TableKeys(secs)
	}
	hashes := make([]uint64, 0, len(strs))
	for _, s := range strs {
		hashes = append(hashes, literals.Hash(s))
	}
	a.Strings = hexSet(hashes)
	a.VersionStrings = versionStrings(strs)
	a.Tables = hexSet(tables)
	if claims, _, isGo := gobin.Info(bytes.NewReader(data)); isGo {
		a.Metadata = append(a.Metadata, claims...)
	}
	if claims := rustMetadata(strs); len(claims) > 0 {
		a.Metadata = append(a.Metadata, claims...)
	}
	if claims := pyinstallerExtract(data, nil); len(claims) > 0 {
		a.Metadata = append(a.Metadata, claims...)
	}
	a.truncate(maxArtifactHashes)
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

// versionStrings are the version literals of the strings, sorted by hash, one per hash.
func versionStrings(strs []string) []VersionString {
	vs := literals.VersionStrings(strs)
	sort.Slice(vs, func(i, j int) bool { return vs[i].Hash < vs[j].Hash })
	out := make([]VersionString, 0, len(vs))
	for _, v := range vs {
		out = append(out, VersionString{Hash: fmt.Sprintf("%016x", v.Hash), Version: v.Version})
	}
	return out
}
