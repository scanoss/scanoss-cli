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

package binaryscan

import (
	"archive/tar"
	"bytes"
	"context"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/scanoss/binscan/elfx"
	"github.com/scanoss/binscan/literals"

	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

var hex16 = regexp.MustCompile(`^[0-9a-f]{16}$`)

// tinyELF is a small x86-64 executable with unwind tables, committed in testdata (see tiny.c).
func tinyELF(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "tiny"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var (
	goFixtureMu sync.Mutex
	goFixtures  = map[string][]byte{}
)

// goELF builds a tiny Go program for linux/amd64: an ELF with a build info, whose code has no
// unwind tables.
func goELF(t *testing.T) []byte { return goBinary(t, "linux", "amd64") }

// goBinary builds the tiny Go program for goos/goarch (cached): the linker's own PE, Mach-O or
// ELF output, so the fixture is a real executable of that format.
func goBinary(t *testing.T, goos, goarch string) []byte {
	t.Helper()
	goFixtureMu.Lock()
	defer goFixtureMu.Unlock()
	key := goos + "/" + goarch
	if b, ok := goFixtures[key]; ok {
		return b
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("cannot build the Go fixture: %v", err)
	}
	dir := t.TempDir()
	src := `package main

import "fmt"

func main() {
	fmt.Println("a fixture string long enough to be hashed\x00Example Lib 1.1.1w\x00" +
		"Example OID 1.2.3.4.5.6\x00SSH-2.0-libssh2_1.11.1\x00")
}
`
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/fixture\n\ngo 1.22\n"), 0o600)
	out := filepath.Join(dir, "fixture")
	cmd := exec.Command(goBin, "build", "-o", out, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0", "GOFLAGS=-mod=mod")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("cannot build the Go fixture: go build: %v: %s", err, msg)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Skipf("cannot build the Go fixture: %v", err)
	}
	goFixtures[key] = b
	return b
}

func TestFingerprintHashes(t *testing.T) {
	a, ok := Fingerprint("usr/bin/tiny", tinyELF(t))
	if !ok {
		t.Fatal("tiny is an ELF file")
	}
	if len(a.Codesig) == 0 || len(a.Strings) == 0 || len(a.Tables) == 0 {
		t.Fatalf("codesig=%d strings=%d tables=%d, want all present", len(a.Codesig), len(a.Strings), len(a.Tables))
	}
	for _, set := range [][]string{a.Codesig, a.Strings, a.Tables} {
		seen := map[string]bool{}
		for _, h := range set {
			if !hex16.MatchString(h) {
				t.Fatalf("hash %q is not 16 lowercase hex digits", h)
			}
			if seen[h] {
				t.Fatalf("hash %q repeated", h)
			}
			seen[h] = true
		}
	}
	if len(a.Metadata) != 0 {
		t.Fatalf("a C binary has no Go build info: %+v", a.Metadata)
	}
	// Deterministic: the same bytes give the same hashes.
	b, _ := Fingerprint("usr/bin/tiny", tinyELF(t))
	if strings.Join(a.Codesig, ",") != strings.Join(b.Codesig, ",") || strings.Join(a.Strings, ",") != strings.Join(b.Strings, ",") {
		t.Fatal("hashes differ between runs")
	}
}

// PE and Mach-O files (thin or universal) give code signatures (x86-64/arm64), string, table and
// version-string hashes, and the strings equal those the same bytes give in an ELF.
func TestFingerprintPEAndMachO(t *testing.T) {
	for _, c := range []struct{ goos, goarch string }{{"windows", "amd64"}, {"darwin", "arm64"}, {"darwin", "amd64"}} {
		t.Run(c.goos+"-"+c.goarch, func(t *testing.T) {
			a, ok := Fingerprint("fixture", goBinary(t, c.goos, c.goarch))
			if !ok {
				t.Fatalf("%s/%s fixture not fingerprinted", c.goos, c.goarch)
			}
			if len(a.Codesig) == 0 {
				t.Errorf("codesig = 0 hashes, want function signatures for %s/%s", c.goos, c.goarch)
			}
			if len(a.Strings) == 0 || len(a.Tables) == 0 {
				t.Fatalf("strings=%d tables=%d, want both", len(a.Strings), len(a.Tables))
			}
			for _, h := range append(append(append([]string{}, a.Codesig...), a.Strings...), a.Tables...) {
				if !hex16.MatchString(h) {
					t.Fatalf("hash %q is not 16 lowercase hex digits", h)
				}
			}
		})
	}
}

// TestFingerprintMachOZeroPadInvariance verifies that x86-64 Mach-O functions
// with ld64 trailing zero-byte alignment padding hash identically to unpadded
// code (fixed in binscan v0.2.6).
func TestFingerprintMachOZeroPadInvariance(t *testing.T) {
	// 18 x86-64 instructions ending in ret (above codesig's minInsns threshold).
	body := []byte{
		0x55,             // push rbp
		0x48, 0x89, 0xe5, // mov rbp, rsp
		0x48, 0x31, 0xf7, // xor rdi, rsi
		0x48, 0x01, 0xf7, // add rdi, rsi
		0x48, 0xc1, 0xef, 0x03, // shr rdi, 3
		0x48, 0x31, 0xf7, // xor rdi, rsi
		0x48, 0x01, 0xf7, // add rdi, rsi
		0x48, 0xc1, 0xe7, 0x05, // shl rdi, 5
		0x48, 0x31, 0xf7, // xor rdi, rsi
		0x48, 0x01, 0xf7, // add rdi, rsi
		0x48, 0xc1, 0xef, 0x07, // shr rdi, 7
		0x48, 0x31, 0xf7, // xor rdi, rsi
		0x48, 0x01, 0xf7, // add rdi, rsi
		0x48, 0x89, 0xf8, // mov rax, rdi
		0x48, 0x31, 0xf0, // xor rax, rsi
		0x48, 0x01, 0xf0, // add rax, rsi
		0x5d, // pop rbp
		0xc3, // ret
	}
	buildMachO := func(code []byte) []byte {
		const (
			hdrSize    = 32
			segCmdSize = 72 + 80 // LC_SEGMENT_64 + 1 Section64
			fnCmdSize  = 16      // LC_FUNCTION_STARTS (linkedit_data_command)
			textOff    = 256
			textAddr   = 0x100000000 + textOff
		)
		fnStarts := []byte{0x80, 0x02, 0x00} // ULEB128(256) = textOff, terminator 0
		fnOff := textOff + len(code)
		buf := make([]byte, fnOff+len(fnStarts))
		le := binary.LittleEndian
		le.PutUint32(buf[0:], macho.Magic64)
		le.PutUint32(buf[4:], uint32(macho.CpuAmd64))
		le.PutUint32(buf[8:], 3) // CPU_SUBTYPE_X86_64_ALL
		le.PutUint32(buf[12:], uint32(macho.TypeExec))
		le.PutUint32(buf[16:], 2) // ncmds
		le.PutUint32(buf[20:], segCmdSize+fnCmdSize)
		off := hdrSize
		le.PutUint32(buf[off:], uint32(macho.LoadCmdSegment64))
		le.PutUint32(buf[off+4:], segCmdSize)
		copy(buf[off+8:], "__TEXT")
		le.PutUint64(buf[off+24:], 0x100000000)   // vmaddr
		le.PutUint64(buf[off+32:], uint64(fnOff)) // vmsize
		le.PutUint64(buf[off+40:], 0)             // fileoff
		le.PutUint64(buf[off+48:], uint64(fnOff)) // filesize
		le.PutUint32(buf[off+56:], 7)             // maxprot
		le.PutUint32(buf[off+60:], 5)             // initprot
		le.PutUint32(buf[off+64:], 1)             // nsects
		sec := off + 72
		copy(buf[sec:], "__text")
		copy(buf[sec+16:], "__TEXT")
		le.PutUint64(buf[sec+32:], textAddr)          // addr
		le.PutUint64(buf[sec+40:], uint64(len(code))) // size
		le.PutUint32(buf[sec+48:], textOff)           // offset
		fc := off + segCmdSize
		le.PutUint32(buf[fc:], 0x26) // LC_FUNCTION_STARTS
		le.PutUint32(buf[fc+4:], fnCmdSize)
		le.PutUint32(buf[fc+8:], uint32(fnOff))          // dataoff
		le.PutUint32(buf[fc+12:], uint32(len(fnStarts))) // datasize
		copy(buf[textOff:], code)
		copy(buf[fnOff:], fnStarts)
		return buf
	}
	unpadded, ok1 := Fingerprint("unpadded", buildMachO(body))
	padded, ok2 := Fingerprint("padded", buildMachO(append(append([]byte{}, body...), make([]byte, 8)...)))
	if !ok1 || !ok2 || len(unpadded.Codesig) != 1 || len(padded.Codesig) != 1 {
		t.Fatalf("unexpected Mach-O fingerprint: ok=(%v,%v) codesig=(%v,%v)", ok1, ok2, unpadded.Codesig, padded.Codesig)
	}
	if unpadded.Codesig[0] != padded.Codesig[0] {
		t.Fatalf("ld64 zero-pad changed Mach-O codesig: unpadded=%s padded=%s", unpadded.Codesig[0], padded.Codesig[0])
	}
}

// TestFingerprintPESparsePdata verifies that Fingerprint recovers x86-64
// functions from a PE32+ executable with empty .pdata (fixed in binscan v0.2.7).
func TestFingerprintPESparsePdata(t *testing.T) {
	fnA := []byte{
		0x55, 0x48, 0x89, 0xe5,
		0x48, 0x31, 0xf7, 0x48, 0x01, 0xf7, 0x48, 0xc1, 0xef, 0x03,
		0x48, 0x31, 0xf7, 0x48, 0x01, 0xf7, 0x48, 0xc1, 0xe7, 0x05,
		0x48, 0x31, 0xf7, 0x48, 0x01, 0xf7, 0x48, 0xc1, 0xef, 0x07,
		0x48, 0x31, 0xf7, 0x48, 0x01, 0xf7, 0x48, 0x89, 0xf8,
		0x5d, 0xc3,
	}
	fnB := append([]byte{}, fnA...)
	fnB[len(fnB)-4] = 0xc7

	text := make([]byte, 0, 128)
	text = append(text, fnA...)
	for len(text)%16 != 0 {
		text = append(text, 0xcc)
	}
	text = append(text, fnB...)
	text = append(text, 0xcc, 0xcc, 0xcc, 0xcc)

	const (
		peOff      = 0x80
		optSize    = 240
		secHdrOff  = peOff + 4 + 20 + optSize
		textFileOf = 0x200
		textRVA    = 0x1000
	)
	rawSize := ((len(text) + 0x1ff) / 0x200) * 0x200
	img := make([]byte, textFileOf+rawSize)
	le := binary.LittleEndian
	copy(img[0:2], "MZ")
	le.PutUint32(img[0x3c:0x40], peOff)
	copy(img[peOff:peOff+4], "PE\x00\x00")
	fh := peOff + 4
	le.PutUint16(img[fh+0:], 0x8664)
	le.PutUint16(img[fh+2:], 1)
	le.PutUint16(img[fh+16:], optSize)
	le.PutUint16(img[fh+18:], 0x22)
	oh := fh + 20
	le.PutUint16(img[oh+0:], 0x20b)
	le.PutUint64(img[oh+24:], 0x140000000)
	le.PutUint32(img[oh+32:], 0x1000)
	le.PutUint32(img[oh+36:], 0x200)
	le.PutUint32(img[oh+108:], 16)
	copy(img[secHdrOff:], ".text")
	le.PutUint32(img[secHdrOff+8:], uint32(len(text)))
	le.PutUint32(img[secHdrOff+12:], textRVA)
	le.PutUint32(img[secHdrOff+16:], uint32(rawSize))
	le.PutUint32(img[secHdrOff+20:], textFileOf)
	le.PutUint32(img[secHdrOff+36:], 0x60000020)
	copy(img[textFileOf:], text)

	a, ok := Fingerprint("sparse.dll", img)
	if !ok || len(a.Codesig) != 2 {
		t.Fatalf("sparse-pdata PE: ok=%v codesig=%v, want 2 hashes", ok, a.Codesig)
	}
}

// The strings of a Go program are the same hashes whatever the container format: the ones of its
// linux ELF build that live in the program's own data appear in its PE and Mach-O builds.
func TestPEAndMachOStringsMatchELF(t *testing.T) {
	elfA, _ := Fingerprint("elf", goBinary(t, "linux", "amd64"))
	for _, c := range []struct{ goos, goarch string }{{"windows", "amd64"}, {"darwin", "amd64"}} {
		a, ok := Fingerprint(c.goos, goBinary(t, c.goos, c.goarch))
		if !ok {
			t.Fatal(c.goos)
		}
		in := map[string]bool{}
		for _, h := range a.Strings {
			in[h] = true
		}
		common := 0
		for _, h := range elfA.Strings {
			if in[h] {
				common++
			}
		}
		if common < 100 {
			t.Errorf("%s: only %d of the ELF build's %d string hashes are in it", c.goos, common, len(elfA.Strings))
		}
	}
}

func TestCollectReadsPEAndMachO(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.exe"), goBinary(t, "windows", "amd64"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app"), goBinary(t, "darwin", "arm64"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Starts like a PE or a fat file but is neither: skipped.
	_ = os.WriteFile(filepath.Join(root, "notpe.txt"), []byte("MZ but just text"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "Foo.class"), []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0x34}, 0o644)
	col, err := Collect(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(col.Artifacts) != 2 || col.Artifacts[0].ID != "app" || col.Artifacts[1].ID != "app.exe" || col.Skipped != 2 {
		t.Fatalf("artifacts=%d skipped=%d, want app and app.exe with 2 skipped", len(col.Artifacts), col.Skipped)
	}
}

func TestFingerprintRejectsNonELF(t *testing.T) {
	for name, data := range map[string][]byte{
		"text":      []byte("#!/bin/sh\necho hello\n"),
		"empty":     nil,
		"short":     []byte("\x7fEL"),
		"bad ELF":   []byte("\x7fELF\x02\x01\x01 truncated"),
		"zip magic": []byte("PK\x03\x04 and more"),
		"bad PE":    []byte("MZ\x90\x00 truncated"),
		"bad macho": []byte("\xcf\xfa\xed\xfe truncated"),
	} {
		if a, ok := Fingerprint("f", data); ok || a != nil {
			t.Errorf("%s: fingerprinted as ELF", name)
		}
	}
}

// A Go binary has no unwind tables, so no code signatures; its strings and its build info are
// still read, and the build info stays local.
func TestFingerprintGoBinary(t *testing.T) {
	a, ok := Fingerprint("fixture", goELF(t))
	if !ok {
		t.Fatal("Go fixture is an ELF file")
	}
	if len(a.Codesig) != 0 {
		t.Logf("code signatures found: %d", len(a.Codesig))
	}
	if len(a.Strings) == 0 {
		t.Fatal("no string hashes")
	}
	var stdlib bool
	for _, m := range a.Metadata {
		if m.Via == "go-buildinfo" && strings.HasPrefix(m.PURL, "pkg:golang/stdlib") {
			stdlib = true
		}
	}
	if !stdlib {
		t.Fatalf("metadata = %+v, want the go-buildinfo stdlib claim", a.Metadata)
	}
}

func TestCollectSkipsNonELFAndWalksDirs(t *testing.T) {
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "usr", "bin"), 0o755))
	must(os.MkdirAll(filepath.Join(root, ".git"), 0o755))
	must(os.WriteFile(filepath.Join(root, "usr", "bin", "tiny"), tinyELF(t), 0o755))
	must(os.WriteFile(filepath.Join(root, "README.md"), []byte("# not a binary\n"), 0o644))
	must(os.WriteFile(filepath.Join(root, "usr", "bin", "script.sh"), []byte("#!/bin/sh\n"), 0o755))
	must(os.WriteFile(filepath.Join(root, ".git", "elf"), tinyELF(t), 0o644))
	must(os.Symlink(filepath.Join(root, "usr", "bin", "tiny"), filepath.Join(root, "link")))

	col, err := Collect(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(col.Artifacts) != 1 || col.Artifacts[0].ID != "usr/bin/tiny" {
		t.Fatalf("artifacts = %+v, want only usr/bin/tiny", col.Artifacts)
	}
	if col.Skipped != 2 {
		t.Fatalf("skipped = %d, want 2 (README.md, script.sh)", col.Skipped)
	}

	// A single file is named by its base name.
	col, err = Collect(filepath.Join(root, "usr", "bin", "tiny"))
	if err != nil || len(col.Artifacts) != 1 || col.Artifacts[0].ID != "tiny" {
		t.Fatalf("single file: %+v, %v", col, err)
	}
	col, err = Collect(filepath.Join(root, "README.md"))
	if err != nil || len(col.Artifacts) != 0 || col.Skipped != 1 {
		t.Fatalf("non-ELF file: %+v, %v", col, err)
	}
	if _, err = Collect(filepath.Join(root, "missing")); err == nil {
		t.Fatal("missing input accepted")
	}
}

// writeImage writes a docker-save style tarball: a manifest and one layer holding the files.
func writeImage(t *testing.T, files map[string][]byte) string {
	t.Helper()
	var layer bytes.Buffer
	lw := tar.NewWriter(&layer)
	for name, data := range files {
		if err := lw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = lw.Write(data)
	}
	_ = lw.Close()
	path := filepath.Join(t.TempDir(), "image.tar")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	w := tar.NewWriter(f)
	for name, data := range map[string][]byte{
		"manifest.json":    []byte(`[{"Config":"c.json","Layers":["abc123/layer.tar"]}]`),
		"abc123/layer.tar": layer.Bytes(),
	} {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(data)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCollectImageTarball(t *testing.T) {
	img := writeImage(t, map[string][]byte{
		"usr/bin/tiny":   tinyELF(t),
		"etc/os-release": []byte("ID=test\nVERSION_ID=1\n"),
		"usr/share/doc":  []byte("docs"),
	})
	col, err := Collect(img)
	if err != nil {
		t.Fatal(err)
	}
	if len(col.Artifacts) != 1 || col.Artifacts[0].ID != "usr/bin/tiny" || col.Skipped != 2 {
		t.Fatalf("artifacts = %+v skipped = %d, want usr/bin/tiny and 2 skipped", col.Artifacts, col.Skipped)
	}
	if len(col.Artifacts[0].Codesig) == 0 {
		t.Fatal("no hashes from the layer file")
	}
}

func TestBatches(t *testing.T) {
	mk := func(id string, codesig, strs, tables int) *Artifact {
		a := &Artifact{ID: id}
		for i := range codesig {
			a.Codesig = append(a.Codesig, hexN(i))
		}
		for i := range strs {
			a.Strings = append(a.Strings, hexN(i))
		}
		for i := range tables {
			a.Tables = append(a.Tables, hexN(i))
		}
		return a
	}
	arts := []*Artifact{mk("a", 1, 1, 0), mk("none", 0, 0, 0), mk("b", 0, 2, 1), mk("c", 3, 0, 0), mk("d", 1, 0, 0)}

	reqs := Batches(arts, 2)
	if len(reqs) != 2 || len(reqs[0].Artifacts) != 2 || len(reqs[1].Artifacts) != 2 {
		t.Fatalf("batches = %+v, want 2 requests of 2 artifacts", reqs)
	}
	if len(reqs[0].Artifacts[0].Codesig) != 1 || len(reqs[0].Artifacts[1].Strings) != 2 || len(reqs[1].Artifacts[0].Codesig) != 3 {
		t.Fatalf("order or contents wrong: %+v", reqs)
	}
	for _, r := range reqs {
		if r.CodesigVersion != "codesig-1" || r.BinsigVersion != "binsig-1" {
			t.Fatalf("versions = %q %q", r.CodesigVersion, r.BinsigVersion)
		}
	}
	for _, r := range Batches(arts, 0) {
		if len(r.Artifacts) > DefaultBatchSize {
			t.Fatal("default batch size exceeded")
		}
	}

	// The hash cap splits requests, and an artifact over it travels alone.
	big := mk("big", MaxHashesPerRequest+10, 0, 0)
	reqs = Batches([]*Artifact{mk("x", 5, 0, 0), big, mk("y", 5, 0, 0)}, 100)
	if len(reqs) != 3 || len(reqs[1].Artifacts) != 1 || len(reqs[1].Artifacts[0].Codesig) != len(big.Codesig) {
		t.Fatalf("hash cap: %d requests", len(reqs))
	}
}

func hexN(i int) string {
	return strings.Repeat("0", 8) + strings.Repeat("a", 7) + string(rune('0'+i%10))
}

// fakeAPI answers like the identification endpoint and records what it was sent.
type fakeAPI struct {
	mu      sync.Mutex
	reqs    []Request
	raw     [][]byte
	headers []http.Header
	answer  func(Request) Response
}

func (f *fakeAPI) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != Endpoint {
			http.NotFound(w, r)
			return
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		var req Request
		if err := json.Unmarshal(buf.Bytes(), &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, req)
		f.raw = append(f.raw, buf.Bytes())
		f.headers = append(f.headers, r.Header.Clone())
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(f.answer(req))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestClient(t *testing.T, url, key string) *Client {
	t.Helper()
	c, err := NewClient(scanoss.Config{APIURL: url, APIKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestIdentifyBatchesAndMerges(t *testing.T) {
	api := &fakeAPI{answer: func(req Request) Response {
		var resp Response
		resp.KB = &KB{CodesigVersion: "codesig-1", BinsigVersion: "binsig-1", Tables: "gen-7"}
		// Reverse the first batch. No-match replies still echo their IDs.
		for i := len(req.Artifacts) - 1; i >= 0; i-- {
			result := ResponseArtifact{ID: req.Artifacts[i].ID}
			if len(req.Artifacts) == 2 && i == 0 {
				result.Components = []Component{{
					PURL: "pkg:github/openssl/openssl", Version: "3.0.13", Versions: []string{"3.0.13"},
					Evidence: Evidence{CodesigSpecific: 412, StringsSpecific: 57, Tables: 3, Score: 61.5, TableWindows: 12, VersionStrings: 4, VersionFrom: "code"}, Confidence: "present",
				}}
			}
			resp.Artifacts = append(resp.Artifacts, result)
		}
		return resp
	}}
	srv := api.server(t)

	tiny := tinyELF(t)
	var col Collection
	for _, id := range []string{"known", "other", "third"} {
		a, _ := Fingerprint(id, tiny)
		col.Artifacts = append(col.Artifacts, a)
	}
	col.Artifacts[2].Metadata = nil
	col.Skipped = 4

	report, err := Identify(context.Background(), newTestClient(t, srv.URL, "k3y"), &col, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(api.reqs) != 2 || len(api.reqs[0].Artifacts)+len(api.reqs[1].Artifacts) != 3 ||
		(len(api.reqs[0].Artifacts) != 2 && len(api.reqs[1].Artifacts) != 2) {
		t.Fatalf("requests = %d (sizes %d, %d), want 2 batches totaling 3 artifacts", len(api.reqs), len(api.reqs[0].Artifacts), len(api.reqs[1].Artifacts))
	}
	if h := api.headers[0]; h.Get("x-api-key") != "k3y" || h.Get("Content-Type") != "application/json" {
		t.Fatalf("headers = %v", h)
	}
	// Neither the file names nor the local paths identify artifacts on the wire.
	seen := map[string]bool{}
	for i, batch := range api.reqs {
		for _, input := range col.Artifacts {
			if bytes.Contains(api.raw[i], []byte(input.ID)) {
				t.Fatalf("local ID %q was sent", input.ID)
			}
		}
		for _, a := range batch.Artifacts {
			if a.ID == "" || seen[a.ID] {
				t.Fatalf("missing or reused artifact ID: %q", a.ID)
			}
			seen[a.ID] = true
		}
	}
	req := api.reqs[0]
	if req.CodesigVersion != "codesig-1" || req.BinsigVersion != "binsig-1" {
		t.Fatalf("request = %+v", req)
	}
	for _, a := range req.Artifacts {
		for _, h := range append(append(append([]string{}, a.Codesig...), a.Strings...), a.Tables...) {
			if !hex16.MatchString(h) {
				t.Fatalf("sent %q, want 16 hex digits", h)
			}
		}
	}
	var generic map[string]any
	_ = json.Unmarshal(api.raw[0], &generic)
	art := generic["artifacts"].([]any)[0].(map[string]any)
	if len(art) != 4 {
		t.Fatalf("an artifact in the request has %d fields, want id, codesig, strings, tables", len(art))
	}
	// No string literal of the binary appears in the body.
	f, err := elf.NewFile(bytes.NewReader(tiny))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range elfx.Strings(f, literals.MinLen) {
		for _, raw := range api.raw {
			if bytes.Contains(raw, []byte(s)) {
				t.Fatalf("request holds the string %q of the binary", s)
			}
		}
	}

	if report.Skipped != 4 || report.KB == nil || report.KB.Tables != "gen-7" || report.Format != ReportFormat {
		t.Fatalf("report = %+v", report)
	}
	if len(report.Artifacts) != 3 || report.Artifacts[0].Path != "known" || len(report.Artifacts[0].Components) != 1 {
		t.Fatalf("artifacts = %+v", report.Artifacts)
	}
	if c := report.Artifacts[0].Components[0]; c.PURL != "pkg:github/openssl/openssl" || c.Version != "3.0.13" || c.Evidence.CodesigSpecific != 412 ||
		c.Evidence.VersionFrom != "code" || c.Evidence.TableWindows != 12 || c.Evidence.VersionStrings != 4 {
		t.Fatalf("component = %+v", c)
	}
	if report.Artifacts[1].Components == nil || len(report.Artifacts[1].Components) != 0 {
		t.Fatal("an unmatched artifact must have an empty component list")
	}
}

func TestIdentifyRejectsMismatchedReplies(t *testing.T) {
	for name, ids := range map[string][]int{"unknown": {0, -1}, "duplicate": {0, 0}, "missing": {1}} {
		t.Run(name, func(t *testing.T) {
			api := &fakeAPI{answer: func(req Request) Response {
				var resp Response
				for _, i := range ids {
					id := "usr/bin/b"
					if i >= 0 {
						id = req.Artifacts[i].ID
					}
					resp.Artifacts = append(resp.Artifacts, ResponseArtifact{ID: id})
				}
				return resp
			}}
			col := &Collection{Artifacts: []*Artifact{
				{ID: "usr/bin/a", Strings: []string{hexN(0)}},
				{ID: "usr/bin/b", Strings: []string{hexN(1)}},
			}}
			if report, err := Identify(context.Background(), newTestClient(t, api.server(t).URL, "k"), col, 2); err == nil || report != nil {
				t.Fatalf("accepted mismatched response: %+v, %v", report, err)
			}
		})
	}
}

func TestIdentifyAddsLocalMetadataWithoutRequest(t *testing.T) {
	api := &fakeAPI{answer: func(req Request) Response {
		return Response{Artifacts: []ResponseArtifact{{ID: req.Artifacts[0].ID}}}
	}}
	srv := api.server(t)
	a, ok := Fingerprint("fixture", goELF(t))
	if !ok {
		t.Fatal("not ELF")
	}
	// A Go binary yields strings, so it is sent; the metadata is not.
	report, err := Identify(context.Background(), newTestClient(t, srv.URL, "k"), &Collection{Artifacts: []*Artifact{a}}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Artifacts[0].Metadata) == 0 {
		t.Fatal("metadata missing from the report")
	}
	if bytes.Contains(api.raw[0], []byte("golang")) || bytes.Contains(api.raw[0], []byte("go-buildinfo")) {
		t.Fatal("metadata claims were sent to the API")
	}

	// With nothing to look up, no request is made.
	api.reqs = nil
	if _, err := Identify(context.Background(), newTestClient(t, srv.URL, "k"), &Collection{Artifacts: []*Artifact{{ID: "empty"}}, Skipped: 1}, 10); err != nil || len(api.reqs) != 0 {
		t.Fatalf("empty artifacts: err=%v requests=%d", err, len(api.reqs))
	}
}

func TestIdentifyErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unsupported codesig_version", http.StatusBadRequest)
	}))
	defer srv.Close()
	a, _ := Fingerprint("tiny", tinyELF(t))
	_, err := Identify(context.Background(), newTestClient(t, srv.URL, "k"), &Collection{Artifacts: []*Artifact{a}}, 10)
	se, ok := err.(*StatusError)
	if !ok || se.StatusCode != 400 || !strings.Contains(err.Error(), "unsupported codesig_version") {
		t.Fatalf("err = %v, want a 400 StatusError carrying the body", err)
	}
	if _, err := NewClient(scanoss.Config{}); err != ErrAPIKeyRequired {
		t.Fatalf("keyless default endpoint: %v", err)
	}
	if _, err := NewClient(scanoss.Config{APIURL: srv.URL}); err != nil {
		t.Fatalf("keyless custom endpoint: %v", err)
	}
}

func sampleReport() *Report {
	return &Report{
		Format: ReportFormat, CodesigVersion: CodesigVersion, BinsigVersion: BinsigVersion,
		KB: &KB{Tables: "gen-7"},
		Artifacts: []ArtifactResult{
			{Path: "usr/bin/a", Components: []Component{
				{PURL: "pkg:github/openssl/openssl", Version: "3.0.13", Versions: []string{"3.0.13"}, Evidence: Evidence{CodesigSpecific: 412, Score: 61.5, VersionFrom: "code", TableWindows: 13, VersionStrings: 3}, Confidence: "present"},
				{PURL: "pkg:github/madler/zlib", Versions: []string{"1.2.11", "1.2.12"}, Evidence: Evidence{StringsSpecific: 9, Score: 9}, Confidence: "present"},
				{PURL: "pkg:github/unknown/thing", Evidence: Evidence{Tables: 2, Score: 8}},
			}},
			{Path: "usr/bin/b", Components: []Component{
				{PURL: "pkg:github/openssl/openssl", Version: "3.0.13", Versions: []string{"3.0.13"}, Evidence: Evidence{VersionFrom: "strings", Score: 21}, Confidence: "candidate"},
			}, Metadata: nil},
		},
	}
}

func decodeBOM(t *testing.T, doc string) *cdx.BOM {
	t.Helper()
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(strings.NewReader(doc), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatalf("not a CycloneDX document: %v\n%s", err, doc)
	}
	return &bom
}

func TestRenderJSON(t *testing.T) {
	r := sampleReport()
	r.Artifacts[1].Metadata = nil
	out, err := Render(r, FormatJSON, "proj")
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal([]byte(out), &back); err != nil {
		t.Fatal(err)
	}
	if back.Format != ReportFormat || len(back.Artifacts) != 2 || back.Artifacts[0].Components[1].Versions[1] != "1.2.12" {
		t.Fatalf("round trip = %+v", back)
	}
	if strings.Contains(out, `"metadata"`) {
		t.Fatal("empty metadata should be omitted")
	}
	if _, err := Render(r, "xml", "proj"); err == nil {
		t.Fatal("unsupported format accepted")
	}
}

func TestRenderJSONMetadata(t *testing.T) {
	a, _ := Fingerprint("fixture", goELF(t))
	r := &Report{Format: ReportFormat, Artifacts: []ArtifactResult{{Path: "fixture", Components: []Component{}, Metadata: a.Metadata}}}
	out, err := Render(r, FormatJSON, "p")
	if err != nil || !strings.Contains(out, `"via": "go-buildinfo"`) || !strings.Contains(out, "pkg:golang/stdlib@") {
		t.Fatalf("metadata evidence missing: %v\n%s", err, out)
	}
}

func TestRenderCycloneDX(t *testing.T) {
	out, err := Render(sampleReport(), FormatCycloneDX, "proj")
	if err != nil {
		t.Fatal(err)
	}
	bom := decodeBOM(t, out)
	if bom.Components == nil || len(*bom.Components) != 3 {
		t.Fatalf("components = %+v, want 3 (the two artifacts share openssl)", bom.Components)
	}
	byRef := map[string]cdx.Component{}
	for _, c := range *bom.Components {
		byRef[c.BOMRef] = c
	}
	ssl := byRef["pkg:github/openssl/openssl@3.0.13"]
	if ssl.PackageURL != "pkg:github/openssl/openssl@3.0.13" || ssl.Version != "3.0.13" || ssl.Name != "openssl" || ssl.Group != "openssl" {
		t.Fatalf("openssl = %+v", ssl)
	}
	if ssl.Evidence == nil || ssl.Evidence.Occurrences == nil || len(*ssl.Evidence.Occurrences) != 2 ||
		(*ssl.Evidence.Occurrences)[0].Location != "usr/bin/a" || (*ssl.Evidence.Occurrences)[1].Location != "usr/bin/b" {
		t.Fatalf("occurrences = %+v, want both files", ssl.Evidence)
	}
	// A range of candidates is not a version.
	zlib := byRef["pkg:github/madler/zlib"]
	if zlib.Version != "" || zlib.PackageURL != "pkg:github/madler/zlib" {
		t.Fatalf("zlib = %+v, want no version", zlib)
	}
	if !hasProp(zlib, "scanoss:candidate_versions", "1.2.11,1.2.12") {
		t.Fatalf("zlib properties = %+v", zlib.Properties)
	}
	unknown := byRef["pkg:github/unknown/thing"]
	if unknown.Version != "" || hasProp(unknown, "scanoss:candidate_versions", "") {
		t.Fatalf("unknown = %+v, want neither version nor candidates", unknown)
	}
	for _, key := range []string{"scanoss:confidence", "scanoss:score", "scanoss:version_from", "scanoss:evidence"} {
		if hasProp(ssl, key, "") {
			t.Fatalf("file-specific property %s applied to both binaries", key)
		}
	}
	for i, occ := range *ssl.Evidence.Occurrences {
		var ctx struct {
			Binary Component `json:"binary"`
		}
		if err := json.Unmarshal([]byte(occ.AdditionalContext), &ctx); err != nil {
			t.Fatal(err)
		}
		want := sampleReport().Artifacts[i].Components[0]
		if ctx.Binary.Confidence != want.Confidence || ctx.Binary.Evidence != want.Evidence {
			t.Fatalf("%s: got %+v, want %+v", occ.Location, ctx.Binary, want)
		}
	}
	if !hasProp(zlib, "scanoss:confidence", "present") || !hasProp(zlib, "scanoss:score", "9") {
		t.Fatalf("zlib properties = %+v", zlib.Properties)
	}
	if bom.Metadata == nil || bom.Metadata.Component.Name != "proj" || !strings.Contains(out, `"specVersion": "1.6"`) {
		t.Fatalf("metadata = %+v", bom.Metadata)
	}
}

func TestRenderCycloneDXListsMetadataClaimsWithPurl(t *testing.T) {
	a, _ := Fingerprint("fixture", goELF(t))
	a.Metadata = append(a.Metadata, a.Metadata[0])
	a.Metadata[len(a.Metadata)-1].PURL = ""
	r := &Report{Artifacts: []ArtifactResult{{Path: "fixture", Components: []Component{}, Metadata: a.Metadata}}}
	bom := decodeBOM(t, mustRender(t, r))
	if len(*bom.Components) != 1 {
		t.Fatalf("components = %+v, want only the claim that has a purl", *bom.Components)
	}
	c := (*bom.Components)[0]
	if !strings.HasPrefix(c.PackageURL, "pkg:golang/stdlib@") || !hasProp(c, "scanoss:identified_via", "go-buildinfo") {
		t.Fatalf("component = %+v", c)
	}
}

func mustRender(t *testing.T, r *Report) string {
	t.Helper()
	out, err := Render(r, FormatCycloneDX, "p")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func hasProp(c cdx.Component, name, value string) bool {
	if c.Properties == nil {
		return false
	}
	for _, p := range *c.Properties {
		if p.Name == name && (value == "" || p.Value == value) {
			return true
		}
	}
	return false
}

func TestVersionStringsFromTheSameStringSet(t *testing.T) {
	data := goELF(t)
	a, _ := Fingerprint("fixture", data)
	if len(a.VersionStrings) == 0 {
		t.Fatal("no version strings")
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	want := literals.VersionStrings(elfx.Strings(f, literals.MinLen))
	if len(want) != len(a.VersionStrings) {
		t.Fatalf("got %d version strings, the library returns %d", len(a.VersionStrings), len(want))
	}
	got := map[string]string{}
	for i, v := range a.VersionStrings {
		if !hex16.MatchString(v.Hash) || v.Version == "" {
			t.Fatalf("version string %+v", v)
		}
		if i > 0 && a.VersionStrings[i-1].Hash >= v.Hash {
			t.Fatal("version strings are not sorted by hash")
		}
		got[v.Hash] = v.Version
	}
	for _, w := range want {
		if got[fmt.Sprintf("%016x", w.Hash)] != w.Version {
			t.Fatalf("version string %+v missing", w)
		}
	}

	// They go in the request as {"hash","version"}, and count towards the batch.
	reqs := Batches([]*Artifact{a}, 5)
	raw, _ := json.Marshal(reqs[0])
	var back struct {
		Artifacts []struct {
			VersionStrings []map[string]string `json:"version_strings"`
		} `json:"artifacts"`
	}
	if err := json.Unmarshal(raw, &back); err != nil || len(back.Artifacts[0].VersionStrings) != len(want) {
		t.Fatalf("request version_strings: %v %s", err, raw[:200])
	}
	sent := map[string]string{}
	for _, hint := range back.Artifacts[0].VersionStrings {
		sent[hint["hash"]] = hint["version"]
	}
	if v := sent[fmt.Sprintf("%016x", literals.Hash("Example Lib "))]; v != "1.1.1w" {
		t.Errorf("sent version %q, want the full letter release 1.1.1w", v)
	}
	if v := sent[fmt.Sprintf("%016x", literals.Hash("SSH-2.0-libssh2_"))]; v != "1.11.1" {
		t.Errorf("sent version %q, want the libssh2 release 1.11.1", v)
	}
	for _, prefix := range []string{"Example OID ", "Example OID"} {
		if v, ok := sent[fmt.Sprintf("%016x", literals.Hash(prefix))]; ok {
			t.Errorf("sent an OID as a version: %q", v)
		}
	}
	if got, want := a.hashCount(), len(a.Codesig)+len(a.Strings)+len(a.Tables)+len(a.VersionStrings); got != want {
		t.Fatalf("hashCount = %d, want %d", got, want)
	}
	only := &Artifact{ID: "v", VersionStrings: a.VersionStrings}
	if len(Batches([]*Artifact{only}, 5)) != 1 {
		t.Fatal("an artifact with only version strings is not sent")
	}
	tiny, _ := Fingerprint("tiny", tinyELF(t))
	raw, _ = json.Marshal(Batches([]*Artifact{tiny}, 5)[0])
	if bytes.Contains(raw, []byte("version_strings")) {
		t.Fatal("empty version_strings must be omitted")
	}
}

func TestTruncateKeepsCodesigThenStringsThenTables(t *testing.T) {
	mk := func(prefix string, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("%s%015d", prefix, i)
		}
		return out
	}
	versions := []VersionString{{Hash: "v", Version: "1"}, {Hash: "w", Version: "2"}}
	a := &Artifact{Codesig: mk("c", 5), Tables: mk("t", 4), Strings: mk("s", 6), VersionStrings: versions}
	if !a.truncate(12) || !a.Truncated {
		t.Fatal("not truncated")
	}
	// Version strings are reserved first (2), then 5 codesigs, then 5 of the 6 strings, then tables.
	if len(a.Codesig) != 5 || len(a.Strings) != 5 || len(a.Tables) != 0 || len(a.VersionStrings) != 2 || a.hashCount() != 12 {
		t.Fatalf("kept codesig=%d strings=%d tables=%d versions=%d", len(a.Codesig), len(a.Strings), len(a.Tables), len(a.VersionStrings))
	}
	if a.Strings[4] != "s000000000000004" {
		t.Fatalf("not the first strings in sorted order: %v", a.Strings)
	}
	// Strings that fit leave room for the first tables.
	c := &Artifact{Codesig: mk("c", 3), Tables: mk("t", 9), Strings: mk("s", 2), VersionStrings: versions}
	c.truncate(10)
	if len(c.Codesig) != 3 || len(c.Strings) != 2 || len(c.VersionStrings) != 2 || len(c.Tables) != 3 {
		t.Fatalf("kept codesig=%d strings=%d tables=%d versions=%d", len(c.Codesig), len(c.Strings), len(c.Tables), len(c.VersionStrings))
	}
	// Codesig alone over the limit is cut too (version strings are still kept), and an artifact
	// within the limit is untouched.
	b := &Artifact{Codesig: mk("c", 10), Tables: mk("t", 3), Strings: mk("s", 3), VersionStrings: versions[:1]}
	b.truncate(4)
	if len(b.Codesig) != 3 || len(b.Strings) != 0 || len(b.Tables) != 0 || len(b.VersionStrings) != 1 {
		t.Fatalf("codesig=%d strings=%d tables=%d versions=%d", len(b.Codesig), len(b.Strings), len(b.Tables), len(b.VersionStrings))
	}
	d := &Artifact{Codesig: mk("c", 3)}
	if d.truncate(3) || d.Truncated {
		t.Fatal("an artifact at the limit was truncated")
	}
	// More version strings than the cap are cut as a last resort.
	e := &Artifact{Codesig: mk("c", 3), VersionStrings: append(versions, VersionString{Hash: "x", Version: "3"})}
	e.truncate(2)
	if len(e.VersionStrings) != 2 || len(e.Codesig) != 0 {
		t.Fatalf("codesig=%d versions=%d", len(e.Codesig), len(e.VersionStrings))
	}
	if MaxHashesPerArtifact != 500_000 || MaxHashesPerRequest != 400_000 {
		t.Fatal("caps changed")
	}
}

func TestTruncatedIsReported(t *testing.T) {
	old := maxArtifactHashes
	maxArtifactHashes = 10
	defer func() { maxArtifactHashes = old }()
	api := &fakeAPI{answer: func(req Request) Response {
		return Response{Artifacts: []ResponseArtifact{{ID: req.Artifacts[0].ID, Components: []Component{{PURL: "pkg:github/acme/lib", Version: "1.0"}}}}}
	}}
	srv := api.server(t)
	a, _ := Fingerprint("tiny", tinyELF(t))
	if !a.Truncated || a.hashCount() != 10 {
		t.Fatalf("truncated=%v hashes=%d", a.Truncated, a.hashCount())
	}
	report, err := Identify(context.Background(), newTestClient(t, srv.URL, "k"), &Collection{Artifacts: []*Artifact{a}}, 5)
	if err != nil {
		t.Fatal(err)
	}
	sent := api.reqs[0].Artifacts[0]
	if n := len(sent.Codesig) + len(sent.Strings) + len(sent.Tables) + len(sent.VersionStrings); n != 10 {
		t.Fatalf("sent %d hashes, want the 10 kept", n)
	}
	if !report.Artifacts[0].Truncated {
		t.Fatal("report does not mark the artifact truncated")
	}
	js, _ := Render(report, FormatJSON, "p")
	if !strings.Contains(js, `"truncated": true`) {
		t.Fatalf("JSON lacks the flag: %s", js)
	}
	bom := decodeBOM(t, mustRender(t, report))
	occ := (*(*bom.Components)[0].Evidence.Occurrences)[0]
	if !strings.Contains(occ.AdditionalContext, "truncated") {
		t.Fatalf("CycloneDX occurrence = %+v", occ)
	}
	full, _ := Render(&Report{Artifacts: []ArtifactResult{{Path: "x", Components: []Component{}}}}, FormatJSON, "p")
	if strings.Contains(full, "truncated") {
		t.Fatal("flag present on a whole artifact")
	}
}

// TestEnrichCrypto uses a traced report with two assets in one dependency
// file. The service counts assets, not files, and supplies component routes.
func TestEnrichCrypto(t *testing.T) {
	const p = "pkg:github/example/lib"
	const success = `{"status":{"status":"SUCCESS"},"info_code":"READY","rules_version":"v8",
 "missing_components":[{"purl":"pkg:github/example/hole","version":"1"}],
 "data":[{"purl":"pkg:github/example/lib","version":"v1.2.3","finding_count":2,
 "crypto_entry_points":[{"signature":"start"}],"supporting_calls":[{"id":"setup"}],
 "findings":[{"dependency_info":{"purl":"pkg:github/example/leaf","version":"3"},
 "cryptographic_assets":[{"finding_id":"a","source":"indirect","reachability":"reachable",
 "call_chains":[{"path":["start","bridge","leaf"]}],"supporting_call_ids":["setup"]},
 {"finding_id":"b","reachability":"unknown"}]}]}]}`
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/v3/cryptography/reachability/component" || r.Method != "POST" || r.Header.Get("x-api-key") != "test-key" {
			t.Errorf("wrong endpoint, method or credentials")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req) != 6 || req["purl"] != p ||
			req["include_crypto_entry_points"] != true || req["include_call_chains"] != true ||
			req["include_supporting_calls"] != true || req["max_chains_per_asset"] != float64(3) {
			t.Errorf("unexpected payload: %v", req)
		}
		tag, _ := req["requirement"].(string)
		requests = append(requests, tag)
		switch tag {
		case "v1.2.3":
			fmt.Fprint(w, success)
		case "2":
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
		default:
			http.Error(w, "sensitive error", http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	client := newTestClient(t, srv.URL, "test-key")
	pin := Component{PURL: p, Confidence: "present", Version: "v1.2.3", Versions: []string{"v1.2.3"}}
	report := &Report{Artifacts: []ArtifactResult{
		{Path: "private", Components: []Component{
			{PURL: p, Confidence: "candidate", Version: "1"},
			{PURL: p, Confidence: "present", Versions: []string{"1"}},
			{PURL: p, Confidence: "present", Version: "1.x"},
			{PURL: p, Confidence: "present", Version: "1", Versions: []string{"1", "2"}},
			{PURL: p, Confidence: "present", Version: "2"}, pin}},
		{Components: []Component{pin, {PURL: p, Confidence: "present", Version: "3"}}},
		{Truncated: true, Components: []Component{{PURL: p, Confidence: "present", Version: "4"}}},
	}}
	if err := client.EnrichCrypto(t.Context(), report); err != nil {
		t.Fatal(err)
	}
	cr := report.CryptoReachability
	if got := strings.Join(requests, ","); got != "2,v1.2.3,3" || !cr.Incomplete() || cr.ApplicationReachability != "unknown" || cr.SkippedDetections != 5 || len(cr.Results) != 3 {
		t.Fatalf("requests %s; report %+v", got, cr)
	}
	result := cr.Results[1]
	if cr.Results[0].State != "request_failed" || cr.Results[2].State != "request_failed" || result.State != "partial" || result.RulesVersion != "v8" ||
		len(result.MissingComponents) != 1 || result.MissingComponents[0].Version != "1" {
		t.Fatalf("results %+v", cr.Results)
	}
	var original struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(success), &original); err != nil || !bytes.Equal(original.Data[0], result.Component) {
		t.Fatal("lost transitive trace fields")
	}
	raw, err := json.Marshal(cr)
	if err != nil || bytes.Contains(raw, []byte("sensitive")) || bytes.Contains(raw, []byte("test-key")) || bytes.Contains(raw, []byte("private")) {
		t.Fatal("unsafe report")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := client.EnrichCrypto(ctx, report); err != context.Canceled {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestCryptoValidation(t *testing.T) {
	const zero = `{"purl":"pkg:github/example/lib","version":"1","finding_count":0,"findings":[]}`
	const envelope = `{"status":{"status":"SUCCESS"},"info_code":"READY","data":[%s]}`
	for _, tt := range []struct{ name, reply, want string }{
		{"zero", fmt.Sprintf(envelope, zero), "ready"},
		{"missing", `{"status":{"status":"SUCCESS"},"info_code":"COMPONENT_NOT_FOUND"}`, "no_info"},
		{"deadline", `{"status":{"status":"SUCCESS"},"info_code":"NO_INFO","info_message":"request timeout"}`, "deadline"},
		{"bad status", strings.Replace(fmt.Sprintf(envelope, zero), "SUCCESS", "FAILED", 1), "invalid_response"},
		{"wrong pin", fmt.Sprintf(envelope, strings.Replace(zero, `"1"`, `"2"`, 1)), "version_mismatch"},
		{"other component", fmt.Sprintf(envelope, strings.Replace(zero, "lib", "other", 1)), "invalid_response"},
		{"fallback", fmt.Sprintf(envelope, strings.Replace(zero, "{", `{"actual_mined_version":"1",`, 1)), "fallback"},
		{"bad count", fmt.Sprintf(envelope, strings.Replace(zero, ":0", ":1", 1)), "invalid_response"},
		{"null", fmt.Sprintf(envelope, strings.Replace(zero, "[]", "null", 1)), "invalid_response"},
		{"duplicate", fmt.Sprintf(envelope, zero+","+zero), "invalid_response"},
		{"broken", "{", "invalid_response"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := CryptoResult{PURL: "pkg:github/example/lib", Version: "1"}
			r.State = r.accept([]byte(tt.reply))
			if r.State != tt.want || (r.Component != nil) != (tt.want == "ready") {
				t.Fatalf("got %+v", r)
			}
		})
	}
}
