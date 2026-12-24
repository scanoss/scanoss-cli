package vulnreach

import (
	"path/filepath"
	"strings"
	"testing"

	engine "github.com/scanoss/reach/vulnreach"
)

// The project defines the functions the copy calls nowhere, as a real copy would leave some.
const goCopy = `package reader

func ReadHeader(buf []byte) []byte {
	size := decodeSize(buf)
	out := make([]byte, 64)
	copyBytes(out, buf[4:], size)
	return out
}

func decodeSize(buf []byte) int { return int(buf[0]) }

func copyBytes(dst, src []byte, n int) { copy(dst[:n], src[:n]) }
`

func TestTraceCopied(t *testing.T) {
	const call = "int read_header(void *r, const char *b, int n);\n"
	for name, tc := range map[string]struct {
		files   map[string]string
		fn      CopiedFunction
		verdict engine.Verdict
		reason  string
		chain   string // the names of the first chain
	}{
		"main in another directory": {
			map[string]string{"deps/r.c": unsafeCopy, "src/main.c": call + "static int run(char *b) {\n\treturn read_header(0, b, 9);\n}\nint main(int argc, char **argv) {\n\treturn run(argv[1]);\n}\n"},
			CopiedFunction{Function: "read_header", File: "deps/r.c", StartLine: 2, EndLine: 9}, engine.Reachable, "", "main run read_header",
		},
		"a copy in third_party": {
			map[string]string{"third_party/z/r.c": unsafeCopy, "src/main.c": call + "int main(int argc, char **argv) {\n\treturn read_header(0, argv[1], 9);\n}\n"},
			CopiedFunction{Function: "read_header", File: "third_party/z/r.c", StartLine: 2, EndLine: 9}, engine.Reachable, "", "main read_header",
		},
		"a renamed copy called from C++": {
			map[string]string{"deps/r.c": strings.ReplaceAll(unsafeCopy, "read_header", "own_read"), "src/main.cpp": "extern \"C\" int own_read(void *r, const char *b, int n);\nint main(int argc, char **argv) {\n\treturn own_read(0, argv[1], 9);\n}\n"},
			CopiedFunction{Function: "read_header", Local: "own_read", File: "deps/r.c", StartLine: 2, EndLine: 9}, engine.Reachable, "", "main own_read",
		},
		"only code nothing calls": {
			map[string]string{"deps/r.c": unsafeCopy, "src/lib.c": call + "int lib_open(char *b) {\n\treturn read_header(0, b, 9);\n}\n"},
			CopiedFunction{Function: "read_header", File: "deps/r.c", StartLine: 2, EndLine: 9}, engine.Unknown, engine.ReasonOnlyFromUncalledCode, "lib_open read_header",
		},
		"a table of pointers": {
			map[string]string{"deps/r.c": unsafeCopy, "deps/ops.c": call + "struct ops { int (*read)(void *, const char *, int); };\nconst struct ops all[] = { { read_header } };\n", "src/main.c": "int main(void) {\n\treturn 0;\n}\n"},
			CopiedFunction{Function: "read_header", File: "deps/r.c", StartLine: 2, EndLine: 9}, engine.Unknown, ReasonThroughPointer, "ops read_header",
		},
		"only an example program of the library": {
			map[string]string{"deps/z/r.c": unsafeCopy, "deps/z/examples/dump.c": call + "int main(int argc, char **argv) {\n\treturn read_header(0, argv[1], 9);\n}\n", "src/main.c": "int main(void) {\n\treturn 0;\n}\n"},
			CopiedFunction{Function: "read_header", File: "deps/z/r.c", StartLine: 2, EndLine: 9}, engine.Unknown, ReasonOnlyVendoredEntry, "main read_header",
		},
		"the project's own entry goes before the library's": {
			map[string]string{"deps/z/r.c": unsafeCopy, "deps/z/examples/dump.c": call + "int main(int argc, char **argv) {\n\treturn read_header(0, argv[1], 9);\n}\n", "src/main.c": call + "static int run(char *b) {\n\treturn read_header(0, b, 9);\n}\nint main(int argc, char **argv) {\n\treturn run(argv[1]);\n}\n"},
			CopiedFunction{Function: "read_header", File: "deps/z/r.c", StartLine: 2, EndLine: 9}, engine.Reachable, "", "main run read_header",
		},
		"no caller": {
			map[string]string{"deps/r.c": unsafeCopy, "src/main.c": "int main(void) {\n\treturn 0;\n}\n"},
			CopiedFunction{Function: "read_header", File: "deps/r.c", StartLine: 2, EndLine: 9}, engine.Unknown, ReasonNoKnownCallers, "",
		},
		"a function the graph does not have": {
			map[string]string{"deps/r.c": unsafeCopy},
			CopiedFunction{Function: "gone", File: "deps/r.c", StartLine: 90, EndLine: 99}, engine.Unknown, ReasonFunctionNotInGraph, "",
		},
		"Python": {
			map[string]string{"vendor/loader.py": "def load(name, root):\n    path = os.path.join(root, name)\n    return open(path).read()\n", "app.py": "from flask import Flask, request\nfrom vendor.loader import load\n\napp = Flask(__name__)\n\n@app.route('/file')\ndef show():\n    return load(request.args['name'], '/srv')\n"},
			CopiedFunction{Function: "load", File: "vendor/loader.py", StartLine: 1, EndLine: 3}, engine.Reachable, "", "show load",
		},
		"JavaScript": {
			map[string]string{"package.json": `{"name":"shop","main":"server.js"}`, "lib/merge.js": "exports.merge = function (target, source) {\n  for (const key in source) target[key] = source[key]\n  return target\n}\n", "server.js": "const express = require('express')\nconst { merge } = require('./lib/merge')\nconst app = express()\nfunction save(req, res) {\n  res.json(merge({}, req.body))\n}\napp.post('/save', save)\n"},
			CopiedFunction{Function: "merge", File: "lib/merge.js", StartLine: 1, EndLine: 4}, engine.Reachable, "", "save merge",
		},
		"TypeScript method": {
			map[string]string{"package.json": `{"name":"shop"}`, "src/box.ts": "export class Box {\n  seal(target: any, source: any): any {\n    return Object.assign(target, source)\n  }\n}\n", "src/main.ts": "import { Box } from './box'\nimport express from 'express'\nconst app = express()\napp.post('/x', (req, res) => {\n  const box = new Box()\n  res.json(box.seal({}, req.body))\n})\n"},
			CopiedFunction{Function: "seal", File: "src/box.ts", StartLine: 2, EndLine: 4}, engine.Reachable, "", "<anonymous>@4:16 seal",
		},
		"Java constructor": {
			map[string]string{"src/main/java/a/Reader.java": "package a;\npublic class Reader {\n  final String path;\n  public Reader(String root, String name) {\n    this.path = root + name;\n  }\n}\n", "src/main/java/a/Main.java": "package a;\npublic class Main {\n  public static void main(String[] args) {\n    new Reader(\"/srv/\", args[0]);\n  }\n}\n"},
			CopiedFunction{Function: "Reader", File: "src/main/java/a/Reader.java", StartLine: 4, EndLine: 6}, engine.Reachable, "", "main <init>",
		},
		"Rust": {
			map[string]string{"Cargo.toml": "[package]\nname = \"app\"\nversion = \"0.1.0\"\n", "src/buf.rs": "pub fn get(data: &[u8], i: usize) -> u8 {\n    unsafe { *data.as_ptr().add(i) }\n}\n", "src/main.rs": "mod buf;\n\nfn main() {\n    let v = vec![1u8];\n    println!(\"{}\", buf::get(&v, 9));\n}\n"},
			CopiedFunction{Function: "get", File: "src/buf.rs", StartLine: 1, EndLine: 3}, engine.Reachable, "", "main get",
		},
		"C#": {
			map[string]string{"App.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n", "Loader.cs": "namespace App;\npublic class Loader {\n  public string Load(string name) {\n    return System.IO.File.ReadAllText(name);\n  }\n}\n", "Program.cs": "namespace App;\npublic class Program {\n  public static void Main(string[] args) {\n    var l = new Loader();\n    l.Load(args[0]);\n  }\n}\n"},
			CopiedFunction{Function: "Load", File: "Loader.cs", StartLine: 3, EndLine: 5}, engine.Reachable, "", "Main Load",
		},
		"Ruby has no entry points yet": {
			map[string]string{"lib/box.rb": "def pack(name)\n  File.read(name)\nend\n\ndef run(name)\n  pack(name)\nend\n"},
			CopiedFunction{Function: "pack", File: "lib/box.rb", StartLine: 1, EndLine: 3}, engine.Unknown, engine.ReasonOnlyFromUncalledCode, "run pack",
		},
		"Go": {
			map[string]string{"go.mod": "module example.com/app\n\ngo 1.23\n", "reader/r.go": goCopy, "main.go": "package main\n\nimport \"example.com/app/reader\"\n\nfunc main() { run([]byte{1}) }\n\nfunc run(b []byte) { reader.ReadHeader(b) }\n"},
			CopiedFunction{Function: "ReadHeader", File: "reader/r.go", StartLine: 3, EndLine: 8}, engine.Reachable, "", "main run ReadHeader",
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for file, src := range tc.files {
				put(t, filepath.Join(root, filepath.FromSlash(file)), src)
			}
			tc.fn.State = CopiedVulnerable
			copied := []CopiedCode{
				{State: CopiedVulnerable, Functions: []CopiedFunction{{Function: "elsewhere", State: CopiedFixed, File: tc.fn.File}, tc.fn}},
				{State: CopiedFixed, Functions: []CopiedFunction{{Function: tc.fn.Function, State: CopiedFixed, File: tc.fn.File}}},
			}
			TraceCopied(root, copied, 0, false)
			if copied[1].Reachability != nil {
				t.Errorf("a fixed copy was traced: %+v", copied[1].Reachability)
			}
			got := copied[0].Reachability
			if got == nil || got.Verdict != tc.verdict || got.Reason != tc.reason {
				t.Fatalf("got %+v, want %s %q", got, tc.verdict, tc.reason)
			}
			var names []string
			if len(got.CallChains) > 0 {
				for i, f := range got.CallChains[0].Frames {
					names = append(names, f.Name)
					if f.Excerpt == nil || filepath.IsAbs(f.File) {
						t.Errorf("frame %d has no code or no relative file: %+v", i, f)
					}
				}
			}
			if strings.Join(names, " ") != tc.chain {
				t.Errorf("chain %q, want %q", strings.Join(names, " "), tc.chain)
			}
		})
	}
}

func TestFitNative(t *testing.T) {
	root := t.TempDir()
	var files []string
	for _, f := range []struct {
		name string
		size int
	}{{"3rdParty/boost/a.hpp", 90}, {"3rdParty/curl/lib/c.c", 20}, {"3rdParty/zlib/inflate.c", 30}, {"src/main.c", 40}} {
		file := filepath.Join(root, filepath.FromSlash(f.name))
		put(t, file, strings.Repeat("x", f.size))
		files = append(files, file)
	}
	for limit, want := range map[int64]string{
		180: "3rdParty/boost/a.hpp 3rdParty/curl/lib/c.c 3rdParty/zlib/inflate.c src/main.c",
		179: "3rdParty/zlib/inflate.c src/main.c 3rdParty/curl/lib/c.c",
		89:  "3rdParty/zlib/inflate.c src/main.c",
		30:  "3rdParty/zlib/inflate.c",
	} {
		kept, cut := fitNative(root, files, []string{"3rdParty/zlib/inflate.c"}, limit)
		var names []string
		for _, file := range kept {
			names = append(names, relativeTo(root, file))
		}
		if got := strings.Join(names, " "); got != want || cut != (limit < 180) {
			t.Errorf("limit %d: kept %q (cut %v), want %q", limit, got, cut, want)
		}
	}
}

// What a graph without all the code does not find is not said to be missing.
func TestCopiedGraphCut(t *testing.T) {
	root := t.TempDir()
	put(t, filepath.Join(root, "deps", "r.c"), unsafeCopy)
	g, err := newCopiedGraph(root, EcosystemNative, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	g.cut = true
	got := g.trace(CopiedFunction{Function: "read_header", File: "deps/r.c", StartLine: 2, EndLine: 9})
	if got.Verdict != engine.Unknown || got.Reason != ReasonProjectTooLarge {
		t.Errorf("got %+v", got)
	}
}
