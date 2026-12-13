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
	"archive/zip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/scanoss/reach/appreach"
)

func put(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func dep(purl, version string) appreach.Dependency {
	return appreach.Dependency{Purl: purl, Version: version}
}

// npm packages are found by the name and version their package.json states: top level, scoped,
// nested under another package, and in the pnpm virtual store. A version that is not installed
// has no source.
func TestLocateNode(t *testing.T) {
	root := t.TempDir()
	nm := filepath.Join(root, "node_modules")
	put(t, filepath.Join(nm, "express", "package.json"), `{"name":"express","version":"4.19.2"}`)
	put(t, filepath.Join(nm, "@types", "node", "package.json"), `{"name":"@types/node","version":"20.1.0"}`)
	put(t, filepath.Join(nm, "express", "node_modules", "qs", "package.json"), `{"name":"qs","version":"6.11.0"}`)
	put(t, filepath.Join(nm, ".pnpm", "lodash@4.17.21", "node_modules", "lodash", "package.json"), `{"name":"lodash","version":"4.17.21"}`)
	s := NewSources(root, SourceOptions{})
	for purl, want := range map[string]string{
		"pkg:npm/express@4.19.2":       filepath.Join(nm, "express"),
		"pkg:npm/%40types/node@20.1.0": filepath.Join(nm, "@types", "node"),
		"pkg:npm/qs@6.11.0":            filepath.Join(nm, "express", "node_modules", "qs"),
		"pkg:npm/lodash@4.17.21":       filepath.Join(nm, ".pnpm", "lodash@4.17.21", "node_modules", "lodash"),
	} {
		base, version, _ := strings.Cut(purl, "@")
		if strings.HasPrefix(purl, "pkg:npm/%40") {
			base, version, _ = strings.Cut(purl[len("pkg:npm/%40"):], "@")
			base = "pkg:npm/%40" + base
		}
		got, err := s.Locate(context.Background(), dep(base, version))
		if err != nil || got.Dir != want {
			t.Errorf("%s: %+v, %v (want %s)", purl, got, err, want)
		}
	}
	if _, err := s.Locate(context.Background(), dep("pkg:npm/express", "4.0.0")); !errors.Is(err, ErrNoSource) {
		t.Errorf("another version: %v", err)
	}
}

// Go modules are in the module cache under the case-encoded path, or in vendor/ when modules.txt
// lists the version.
func TestLocateGo(t *testing.T) {
	cache, root := t.TempDir(), t.TempDir()
	put(t, filepath.Join(cache, "github.com", "!burnt!sushi", "toml@v1.3.2", "go.mod"), "module x")
	put(t, filepath.Join(root, "vendor", "modules.txt"), "# example.com/vend v1.0.0\n## explicit\nexample.com/vend\n")
	put(t, filepath.Join(root, "vendor", "example.com", "vend", "v.go"), "package vend")
	s := NewSources(root, SourceOptions{GoModCache: cache})
	got, err := s.Locate(context.Background(), dep("pkg:golang/github.com/BurntSushi/toml", "v1.3.2"))
	if err != nil || got.Dir != filepath.Join(cache, "github.com", "!burnt!sushi", "toml@v1.3.2") || got.ImportPath != "github.com/BurntSushi/toml" {
		t.Errorf("cache: %+v, %v", got, err)
	}
	got, err = s.Locate(context.Background(), dep("pkg:golang/example.com/vend", "v1.0.0"))
	if err != nil || got.Dir != filepath.Join(root, "vendor", "example.com", "vend") {
		t.Errorf("vendor: %+v, %v", got, err)
	}
	if _, err := s.Locate(context.Background(), dep("pkg:golang/example.com/vend", "v2.0.0")); !errors.Is(err, ErrNoSource) {
		t.Errorf("missing: %v", err)
	}
}

// A Python distribution is found by its normalized name and an equal version in the project's
// virtual environment or an extra directory; only the .py and .pyi files its RECORD lists are
// its sources.
func TestLocatePython(t *testing.T) {
	root, extra := t.TempDir(), t.TempDir()
	site := filepath.Join(root, ".venv", "lib", "python3.12", "site-packages")
	put(t, filepath.Join(site, "PyYAML-5.3.1.dist-info", "RECORD"),
		"yaml/__init__.py,sha256=x,10\nyaml/constructor.py,,\nyaml/_yaml.so,,\n../../../bin/x.py,,\nyaml/gone.py,,\nPyYAML-5.3.1.dist-info/METADATA,,\n")
	put(t, filepath.Join(site, "yaml", "__init__.py"), "")
	put(t, filepath.Join(site, "yaml", "constructor.py"), "")
	put(t, filepath.Join(site, "yaml", "_yaml.so"), "")
	put(t, filepath.Join(extra, "Typing_Extensions-4.0.0.dist-info", "RECORD"), "typing_extensions.py,,\n")
	put(t, filepath.Join(extra, "typing_extensions.py"), "")
	s := NewSources(root, SourceOptions{PythonDirs: []string{extra}, VirtualEnv: filepath.Join(root, "none")})
	got, err := s.Locate(context.Background(), dep("pkg:pypi/pyyaml", "5.3.1"))
	want := []string{filepath.Join(site, "yaml", "__init__.py"), filepath.Join(site, "yaml", "constructor.py")}
	if err != nil || got.Dir != site || !reflect.DeepEqual(got.IncludeFiles, want) || got.DistributionName != "pyyaml" {
		t.Errorf("pyyaml: %+v, %v", got, err)
	}
	if got, err := s.Locate(context.Background(), dep("pkg:pypi/typing-extensions", "4.0")); err != nil || got.Dir != extra {
		t.Errorf("extra dir, PEP 440 equal version: %+v, %v", got, err)
	}
	if _, err := s.Locate(context.Background(), dep("pkg:pypi/pyyaml", "6.0")); !errors.Is(err, ErrNoSource) {
		t.Errorf("other version: %v", err)
	}
}

// A crate is in Cargo's registry source cache or the project's vendor/.
func TestLocateCargo(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	put(t, filepath.Join(home, "registry", "src", "index.crates.io-1", "serde-1.0.1", "Cargo.toml"), "")
	put(t, filepath.Join(root, "vendor", "rand", "Cargo.toml"), "[package]\nname = \"rand\"\nversion = \"0.8.5\"\n")
	s := NewSources(root, SourceOptions{CargoHome: home})
	if got, err := s.Locate(context.Background(), dep("pkg:cargo/serde", "1.0.1")); err != nil || !strings.HasSuffix(got.Dir, "serde-1.0.1") {
		t.Errorf("registry: %+v, %v", got, err)
	}
	if got, err := s.Locate(context.Background(), dep("pkg:cargo/rand", "0.8.5")); err != nil || got.Dir != filepath.Join(root, "vendor", "rand") {
		t.Errorf("vendor: %+v, %v", got, err)
	}
	if _, err := s.Locate(context.Background(), dep("pkg:cargo/rand", "0.9.0")); !errors.Is(err, ErrNoSource) {
		t.Errorf("missing: %v", err)
	}
}

func writeJar(t *testing.T, path string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

// A Maven dependency's source is its -sources.jar in the local repository, unpacked to a
// temporary directory Close removes; a path that would leave it is not written.
func TestLocateMaven(t *testing.T) {
	repo := t.TempDir()
	base := filepath.Join(repo, "org", "example", "codec", "1.2.0")
	writeJar(t, filepath.Join(base, "codec-1.2.0-sources.jar"), map[string]string{
		"org/example/codec/Codec.java": "package org.example.codec; class Codec {}",
		"../../evil.java":              "x",
		"META-INF/MANIFEST.MF":         "x",
	})
	writeJar(t, filepath.Join(base, "codec-1.2.0.jar"), map[string]string{"a.class": "x"})
	s := NewSources(t.TempDir(), SourceOptions{M2Repo: repo})
	got, err := s.Locate(context.Background(), dep("pkg:maven/org.example/codec", "1.2.0"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(got.Dir, "org", "example", "codec", "Codec.java")); err != nil {
		t.Errorf("source not unpacked: %v", err)
	}
	if _, err := os.Stat(filepath.Join(got.Dir, "META-INF")); err == nil {
		t.Error("a non-source file was unpacked")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(got.Dir), "evil.java")); err == nil {
		t.Error("a path outside the directory was written")
	}
	if got.Jar != filepath.Join(base, "codec-1.2.0.jar") {
		t.Errorf("jar = %q", got.Jar)
	}
	if _, err := s.Locate(context.Background(), dep("pkg:maven/org.example/codec", "9.9")); !errors.Is(err, ErrNoSource) {
		t.Errorf("no sources jar: %v", err)
	}
	s.Close()
	if _, err := os.Stat(got.Dir); err == nil {
		t.Error("Close left the extracted sources")
	}
}

func TestLocateGem(t *testing.T) {
	root := t.TempDir()
	gemDir := filepath.Join(root, "vendor", "bundle", "ruby", "3.3.0", "gems", "codec-1.2.0")
	put(t, filepath.Join(gemDir, "lib", "codec.rb"), "module Codec; end\n")
	platDir := filepath.Join(root, "vendor", "bundle", "ruby", "3.3.0", "gems", "nokogiri-1.15.4-x86_64-linux")
	put(t, filepath.Join(platDir, "lib", "nokogiri.rb"), "module Nokogiri; end\n")

	s := NewSources(root, SourceOptions{})
	got, err := s.Locate(context.Background(), dep("pkg:gem/codec", "1.2.0"))
	if err != nil || got.Dir != gemDir || got.ImportPath != "" {
		t.Fatalf("exact gem: %+v, %v", got, err)
	}
	gotPlat, err := s.Locate(context.Background(), dep("pkg:gem/nokogiri", "1.15.4"))
	if err != nil || gotPlat.Dir != platDir {
		t.Fatalf("platform gem: %+v, %v", gotPlat, err)
	}
	if _, err := s.Locate(context.Background(), dep("pkg:gem/missing", "1.0.0")); !errors.Is(err, ErrNoSource) {
		t.Errorf("missing gem: %v", err)
	}
}

func TestLocateNuGet(t *testing.T) {
	root := t.TempDir()
	sourcesRoot := t.TempDir()
	atDir := filepath.Join(sourcesRoot, "Acme.Codec@1.2.0")
	put(t, filepath.Join(atDir, "Parser.cs"), "namespace Acme.Codec {}\n")
	nestedDir := filepath.Join(sourcesRoot, "newtonsoft.json", "13.0.3")
	put(t, filepath.Join(nestedDir, "JsonConvert.cs"), "namespace Newtonsoft.Json {}\n")

	s := NewSources(root, SourceOptions{NuGetDirs: []string{sourcesRoot}})
	got, err := s.Locate(context.Background(), dep("pkg:nuget/Acme.Codec", "1.2.0"))
	if err != nil || got.Dir != atDir || got.ImportPath != "" {
		t.Fatalf("@-style nuget: %+v, %v", got, err)
	}
	gotNested, err := s.Locate(context.Background(), dep("pkg:nuget/Newtonsoft.Json", "13.0.3"))
	if err != nil || gotNested.Dir != nestedDir {
		t.Fatalf("nested case-insensitive nuget: %+v, %v", gotNested, err)
	}
	if _, err := s.Locate(context.Background(), dep("pkg:nuget/Missing.Pkg", "1.0.0")); !errors.Is(err, ErrNoSource) {
		t.Errorf("missing nuget: %v", err)
	}
}
