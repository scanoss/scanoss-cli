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
	"archive/zip"
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/package-url/packageurl-go"
	"github.com/scanoss/binscan/elfx"
	"github.com/scanoss/binscan/features"
)

const (
	maxJarDepth      = 4
	maxMetadataBytes = 4 << 20
	maxNestedMember  = 128 << 20
	maxAsarHeader    = 64 << 20
)

func isJarExt(id string) bool {
	switch strings.ToLower(filepath.Ext(id)) {
	case ".jar", ".war", ".ear":
		return true
	}
	return false
}

func isAsarExt(id string) bool {
	return strings.EqualFold(filepath.Ext(id), ".asar")
}

func isZipMagic(m []byte) bool {
	return len(m) >= 4 && m[0] == 'P' && m[1] == 'K' && m[2] == 0x03 && m[3] == 0x04
}

func isAsarMagic(m []byte) bool {
	return len(m) >= 4 && binary.LittleEndian.Uint32(m[:4]) == 4
}

// rustMetadata extracts exact Cargo crate claims from panic source paths embedded in binary strings.
func rustMetadata(strs []string) []features.Claim {
	crates := elfx.RustCratePaths(strs)
	if len(crates) == 0 {
		return nil
	}
	names := elfx.SortedKeys(crates)
	out := make([]features.Claim, 0, len(names))
	for _, name := range names {
		ver := crates[name]
		if name == "" || ver == "" {
			continue
		}
		p := packageurl.NewPackageURL(packageurl.TypeCargo, "", name, ver, nil, "").ToString()
		out = append(out, features.Claim{
			Via:     "cargo-registry-path",
			Name:    name,
			Version: ver,
			PURL:    p,
			Exact:   true,
		})
	}
	return out
}

// jarMetadata reads Maven pom.properties claims from a JAR/WAR/EAR archive and any nested JARs.
func jarMetadata(id string, data []byte) ([]features.Claim, bool) {
	seen := map[string]bool{}
	var claims []features.Claim
	if !readJarClaims(data, id, 0, seen, &claims) {
		return nil, false
	}
	sortClaims(claims)
	return claims, true
}

func readJarClaims(data []byte, where string, depth int, seen map[string]bool, out *[]features.Claim) bool {
	if depth > maxJarDepth || !isZipMagic(data) {
		return false
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return false
	}
	for _, f := range zr.File {
		switch {
		case strings.HasPrefix(f.Name, "META-INF/maven/") && strings.HasSuffix(f.Name, "/pom.properties"):
			b, err := readZipEntry(f, maxMetadataBytes)
			if err != nil {
				continue
			}
			if c, ok := parsePomProperties(b, where+"!"+f.Name); ok && !seen[c.PURL] {
				seen[c.PURL] = true
				*out = append(*out, c)
			}
		case depth < maxJarDepth && strings.HasSuffix(strings.ToLower(f.Name), ".jar"):
			b, err := readZipEntry(f, maxNestedMember)
			if err != nil {
				slog.Warn("nested jar member skipped", "path", where+"!"+f.Name, "error", err)
				continue
			}
			readJarClaims(b, where+"!"+f.Name, depth+1, seen, out)
		case depth >= maxJarDepth && strings.HasSuffix(strings.ToLower(f.Name), ".jar"):
			slog.Warn("nested jar member skipped: max depth exceeded", "path", where+"!"+f.Name, "depth", depth)
		}
	}
	return true
}

func readZipEntry(f *zip.File, limit int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	out, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, fmt.Errorf("binaryscan: zip member %q exceeds %d bytes", f.Name, limit)
	}
	return out, nil
}

func parsePomProperties(b []byte, where string) (features.Claim, bool) {
	kv := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	g, art, v := kv["groupId"], kv["artifactId"], kv["version"]
	if g == "" || art == "" || v == "" {
		return features.Claim{}, false
	}
	p := packageurl.NewPackageURL(packageurl.TypeMaven, g, art, v, nil, "").ToString()
	return features.Claim{
		Via:     "maven-pom-properties",
		Name:    g + ":" + art,
		Version: v,
		PURL:    p,
		Exact:   true,
		Note:    where,
	}, true
}

type asarNode struct {
	Files    map[string]*asarNode `json:"files"`
	Size     int64                `json:"size"`
	Offset   string               `json:"offset"`
	Unpacked bool                 `json:"unpacked"`
	Link     string               `json:"link"`
}

// asarMetadata reads npm package.json claims from an Electron ASAR archive in memory.
func asarMetadata(data []byte) ([]features.Claim, bool) {
	if len(data) < 20 || binary.LittleEndian.Uint32(data[:4]) != 4 || data[16] != '{' {
		return nil, false
	}
	hsize := int(binary.LittleEndian.Uint32(data[4:8]))
	if hsize < 8 || hsize > maxAsarHeader || 8+hsize > len(data) {
		return nil, false
	}
	jl := int(binary.LittleEndian.Uint32(data[12:16]))
	if jl < 0 || 16+jl > 8+hsize {
		return nil, false
	}
	var root asarNode
	if err := json.Unmarshal(data[16:16+jl], &root); err != nil {
		return nil, false
	}
	base := 8 + hsize
	seen := map[string]bool{}
	var claims []features.Claim
	var walk func(prefix string, n *asarNode)
	walk = func(prefix string, n *asarNode) {
		for name, c := range n.Files {
			if c == nil {
				continue
			}
			p := path.Join(prefix, name)
			if c.Files != nil {
				walk(p, c)
				continue
			}
			if c.Unpacked || c.Link != "" || name != "package.json" || !strings.Contains("/"+p, "/node_modules/") {
				continue
			}
			off, err := strconv.Atoi(c.Offset)
			if err != nil || off < 0 || c.Size <= 0 || c.Size > maxMetadataBytes {
				continue
			}
			size := int(c.Size)
			if off > len(data)-base || size > len(data)-base-off {
				continue
			}
			var pj struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			}
			if json.Unmarshal(data[base+off:base+off+size], &pj) != nil || pj.Name == "" || pj.Version == "" {
				continue
			}
			ns, pkg := "", pj.Name
			if strings.HasPrefix(pkg, "@") {
				if s, n, ok := strings.Cut(pkg, "/"); ok {
					ns, pkg = s, n
				}
			}
			purl := packageurl.NewPackageURL(packageurl.TypeNPM, ns, pkg, pj.Version, nil, "").ToString()
			if seen[purl] {
				continue
			}
			seen[purl] = true
			claims = append(claims, features.Claim{
				Via:     "npm-package-json",
				Name:    pj.Name,
				Version: pj.Version,
				PURL:    purl,
				Exact:   true,
			})
		}
	}
	walk("", &root)
	sortClaims(claims)
	return claims, true
}

var pyiCookieMagic = []byte("MEI\x0c\x0b\x0a\x0b\x0e")

const (
	pyiCookieSize21 = 88
	pyiCookieSize20 = 24
	pyiCookieSearch = 4 << 20
)

// pyinstallerExtract reads PyInstaller dist-info/egg-info metadata claims and,
// when onBinary is non-nil, streams each embedded native binary one at a time
// so inflated libraries are not all held in memory concurrently.
func pyinstallerExtract(data []byte, onBinary func(name string, body []byte)) []features.Claim {
	lo := len(data) - pyiCookieSearch
	if lo < 0 {
		lo = 0
	}
	dataLen := uint64(len(data))
	var start, tocOff, tocLen uint64
	var pyver int
	found := false
	for p := len(data); p > lo; {
		i := bytes.LastIndex(data[lo:p], pyiCookieMagic)
		if i < 0 {
			break
		}
		i += lo
		iu := uint64(i)
		if iu+pyiCookieSize20 <= dataLen {
			be := binary.BigEndian
			pkgLen := uint64(be.Uint32(data[i+8:]))
			tOff := uint64(be.Uint32(data[i+12:]))
			tLen := uint64(be.Uint32(data[i+16:]))
			pv := int(be.Uint32(data[i+20:]))
			size := uint64(pyiCookieSize21)
			if pv < 100 {
				size = pyiCookieSize20
			}
			if iu+size <= dataLen && pkgLen <= iu+size {
				s := iu + size - pkgLen
				if tOff > 0 && tLen > 0 && tOff <= dataLen-s && tLen <= dataLen-s-tOff {
					start, tocOff, tocLen, pyver = s, tOff, tLen, pv
					found = true
					break
				}
			}
		}
		p = i
	}
	if !found {
		return nil
	}
	t := data[int(start+tocOff):int(start+tocOff+tocLen)]
	seen := map[string]bool{}
	var claims []features.Claim
	for len(t) >= 18 {
		nu := uint64(binary.BigEndian.Uint32(t))
		if nu < 18 || nu > uint64(len(t)) {
			break
		}
		n := int(nu)
		pos := uint64(binary.BigEndian.Uint32(t[4:]))
		dlen := uint64(binary.BigEndian.Uint32(t[8:]))
		cflag := t[16]
		typ := t[17]
		name := strings.ReplaceAll(strings.TrimRight(string(t[18:n]), "\x00"), "\\", "/")
		t = t[n:]
		if pos > dataLen-start || dlen > dataLen-start-pos {
			continue
		}
		member := data[int(start+pos):int(start+pos+dlen)]
		switch typ {
		case 'x':
			base := path.Base(name)
			dir := path.Base(path.Dir(name))
			isDistMeta := base == "METADATA" && strings.HasSuffix(dir, ".dist-info")
			isEggMeta := base == "PKG-INFO" && strings.HasSuffix(dir, ".egg-info")
			if !isDistMeta && !isEggMeta {
				continue
			}
			body, err := pyiInflate(member, cflag, maxMetadataBytes)
			if err != nil {
				continue
			}
			if c, ok := parsePythonMetadata(body); ok && !seen[c.PURL] {
				seen[c.PURL] = true
				claims = append(claims, c)
			}
		case 'b':
			if onBinary == nil || name == "" {
				continue
			}
			body, err := pyiInflate(member, cflag, maxNestedMember)
			if err != nil {
				slog.Warn("pyinstaller embedded binary skipped", "name", name, "error", err)
				continue
			}
			if len(body) < 4 || !binaryMagic(body[:4]) {
				continue
			}
			onBinary(name, body)
		}
	}
	if pyver > 0 {
		ver := fmt.Sprintf("%d.%d", pyver/10, pyver%10)
		if pyver >= 100 {
			ver = fmt.Sprintf("%d.%d", pyver/100, pyver%100)
		}
		claims = append(claims, features.Claim{
			Via:     "pyinstaller-cookie",
			Name:    "python",
			Version: ver,
			Exact:   false,
			Note:    "interpreter minor version",
		})
	}
	sortClaims(claims)
	return claims
}

func pyiInflate(raw []byte, cflag byte, limit int64) ([]byte, error) {
	if cflag == 0 {
		if int64(len(raw)) > limit {
			return nil, fmt.Errorf("binaryscan: pyinstaller member exceeds %d bytes", limit)
		}
		return raw, nil
	}
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, fmt.Errorf("binaryscan: pyinstaller member exceeds %d bytes", limit)
	}
	return out, nil
}

func parsePythonMetadata(data []byte) (features.Claim, bool) {
	var pn, pv string
	for _, ln := range strings.Split(string(data), "\n") {
		ln = strings.TrimRight(ln, "\r")
		if ln == "" {
			break
		}
		if v, ok := strings.CutPrefix(ln, "Name:"); ok && pn == "" {
			pn = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(ln, "Version:"); ok && pv == "" {
			pv = strings.TrimSpace(v)
		}
	}
	if pn == "" || pv == "" {
		return features.Claim{}, false
	}
	norm := strings.ToLower(strings.ReplaceAll(pn, "_", "-"))
	p := packageurl.NewPackageURL(packageurl.TypePyPi, "", norm, pv, nil, "").ToString()
	return features.Claim{
		Via:     "python-metadata",
		Name:    pn,
		Version: pv,
		PURL:    p,
		Exact:   true,
	}, true
}

func sortClaims(claims []features.Claim) {
	sort.Slice(claims, func(i, j int) bool {
		if claims[i].PURL != claims[j].PURL {
			return claims[i].PURL < claims[j].PURL
		}
		if claims[i].Via != claims[j].Via {
			return claims[i].Via < claims[j].Via
		}
		return claims[i].Name < claims[j].Name
	})
}
