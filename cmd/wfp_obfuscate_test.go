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

package cmd

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scanoss/scanoss.go/pkg/wfp"
)

// resetObfuscateFlag puts --obfuscate back to its default after a test, since cobra keeps flag
// values between Execute calls in one process and other wfp tests do not pass the flag.
func resetObfuscateFlag(t *testing.T) {
	t.Cleanup(func() { _ = wfpCmd.Flags().Set("obfuscate", "false") })
}

// --obfuscate needs somewhere to put the id→path map, so without -o it must fail fast rather
// than fingerprint and strand the map.
func TestWFPObfuscateRequiresOutput(t *testing.T) {
	resetObfuscateFlag(t)
	root := t.TempDir()
	writeTreeFile(t, filepath.Join(root, "main.go"), 200)

	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
	rootCmd.SetArgs([]string{"wfp", root, "--output", "", "--obfuscate"})

	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected an error when --obfuscate is used without -o")
	}
	if !strings.Contains(err.Error(), "requires -o") {
		t.Errorf("error = %q; want it to mention the -o requirement", err)
	}
}

// With -o, the WFP leaks no filename and the id→path map is written next to it, round-tripping
// back to the real relative path.
func TestWFPObfuscateWritesMap(t *testing.T) {
	resetObfuscateFlag(t)
	root := t.TempDir()
	writeTreeFile(t, filepath.Join(root, "clientname", "secret.go"), 200)

	out := filepath.Join(t.TempDir(), "out.wfp")
	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
	rootCmd.SetArgs([]string{
		"wfp", root, "--output", out,
		"--min-size", "0", "--max-size", "0", "--all-extensions=false", "--gitignore=true",
		"--obfuscate",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("wfp --obfuscate: %v", err)
	}

	wfpBytes, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(wfpBytes), "secret") || strings.Contains(string(wfpBytes), "clientname") {
		t.Errorf("obfuscated WFP leaked the real path:\n%s", wfpBytes)
	}

	mapFile := out + ".map.json"
	f, err := os.Open(mapFile)
	if err != nil {
		t.Fatalf("map file not written: %v", err)
	}
	defer func() { _ = f.Close() }()
	m, err := wfp.ReadMap(f)
	if err != nil {
		t.Fatalf("ReadMap: %v", err)
	}
	// One file → id "0.go" → its real relative path.
	if got := m["0.go"]; got != "clientname/secret.go" {
		t.Errorf("map[0.go] = %q; want %q (full map: %v)", got, "clientname/secret.go", m)
	}
}
