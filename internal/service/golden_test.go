package service

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "update golden files")

func assertGolden(t *testing.T, relPath string, got []byte) {
	t.Helper()
	goldenPath := filepath.Join("testdata", relPath)
	if *update {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(goldenPath), err)
		}
		if err := os.WriteFile(goldenPath, got, 0o644); err != nil {
			t.Fatalf("write golden %s: %v", goldenPath, err)
		}
		return
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update to create)", goldenPath, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("golden mismatch for %s (run with -update to refresh)\n--- want ---\n%s\n--- got ---\n%s", goldenPath, want, got)
	}
}
