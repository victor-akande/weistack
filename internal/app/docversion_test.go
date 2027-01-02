package app

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestActionVersionInDocs checks that every example of the GitHub Action
// names the newest release, the one with the newest notes in
// docs/releases. People copy these lines, so an old one keeps them on an
// old WeiStack.
func TestActionVersionInDocs(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	newest := newestRelease(t, filepath.Join(root, "docs", "releases"))

	uses := regexp.MustCompile(`victor-akande/weistack@(v[0-9][0-9A-Za-z.-]*)`)
	found := 0
	check := func(path string) {
		b, err := os.ReadFile(path) //nolint:gosec // a file of this repository
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range uses.FindAllStringSubmatch(string(b), -1) {
			found++
			if m[1] != newest {
				t.Errorf("%s names weistack@%s, but the newest release is %s", path, m[1], newest)
			}
		}
	}
	check(filepath.Join(root, "README.md"))
	check(filepath.Join(root, "action.yml"))
	for _, dir := range []string{"docs", "examples"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "releases" { // a release's notes keep its own version
					return filepath.SkipDir
				}
				return nil
			}
			switch filepath.Ext(path) {
			case ".md", ".yml", ".yaml":
				check(path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if found == 0 {
		t.Error("found no example of the action: has it been renamed?")
	}
}

// TestReadmeKeepsUp checks that a release updates the README: it must have
// a "What's new" section for the newest release, and a link to every guide
// in docs.
func TestReadmeKeepsUp(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	b, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	readme := string(b)
	newest := newestRelease(t, filepath.Join(root, "docs", "releases"))
	if !strings.Contains(readme, "\n## What's new in "+newest+"\n") {
		t.Errorf("README.md has no section \"What's new in %s\", the newest release: replace the old one", newest)
	}
	guides, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	if len(guides) == 0 {
		t.Fatal("found no guides in docs")
	}
	for _, g := range guides {
		if link := "](docs/" + filepath.Base(g); !strings.Contains(readme, link) {
			t.Errorf("README.md does not link to docs/%s", filepath.Base(g))
		}
	}
}

// newestRelease is the highest version, pre-releases left out, that has
// notes in dir.
func newestRelease(t *testing.T, dir string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "v*.md"))
	if err != nil {
		t.Fatal(err)
	}
	var newest string
	var top [3]int
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".md")
		parts := strings.Split(strings.TrimPrefix(name, "v"), ".")
		if len(parts) != 3 {
			continue
		}
		var v [3]int
		ok := true
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			ok = ok && err == nil
			v[i] = n
		}
		if ok && (v[0] > top[0] || v[0] == top[0] && (v[1] > top[1] || v[1] == top[1] && v[2] > top[2])) {
			newest, top = name, v
		}
	}
	if newest == "" {
		t.Fatalf("no release notes in %s", dir)
	}
	return newest
}
