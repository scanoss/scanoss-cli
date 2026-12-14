package vulnreach

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractJavaSourcesStaysInDir(t *testing.T) {
	tmp := t.TempDir()
	jar := filepath.Join(tmp, "x-sources.jar")
	f, err := os.Create(jar)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, name := range []string{"com/acme/Ok.java", "../Evil.java", "com/../../Evil2.java", "/abs/Evil3.java", "README.txt"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("class X {}"))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	dir := filepath.Join(tmp, "out")
	if err := extractJavaSources(jar, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "com", "acme", "Ok.java")); err != nil {
		t.Fatalf("the ordinary entry must be extracted: %v", err)
	}
	for _, p := range []string{filepath.Join(tmp, "Evil.java"), filepath.Join(tmp, "Evil2.java"), filepath.Join(dir, "README.txt")} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s must not be written", p)
		}
	}
}
