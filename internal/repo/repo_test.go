package repo

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"ladon/internal/storage/cas"
)

func newService(t *testing.T) *Service {
	t.Helper()
	root := t.TempDir()
	blobs, err := cas.New(filepath.Join(root, "cas"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(root, blobs, 1024)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCreateGetListDelete(t *testing.T) {
	s := newService(t)
	m, err := s.Create(Model, "acme", "bert", true)
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "acme/bert" || !m.Private || len(m.Sha) != 40 {
		t.Fatalf("unexpected meta %+v", m)
	}
	if _, err := s.Create(Model, "acme", "bert", false); !errors.Is(err, ErrExists) {
		t.Fatalf("expected ErrExists, got %v", err)
	}
	if _, err := s.Create(Dataset, "acme", "bert", false); err != nil {
		t.Fatalf("same name in another type should work: %v", err)
	}
	all, _ := s.List("")
	if len(all) != 2 {
		t.Fatalf("expected 2 repos, got %d", len(all))
	}
	models, _ := s.List(Model)
	if len(models) != 1 || models[0].Type != Model {
		t.Fatalf("unexpected models list %+v", models)
	}
	if err := s.Delete(Model, "acme", "bert"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(Model, "acme", "bert"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestInvalidNamesAndPaths(t *testing.T) {
	s := newService(t)
	for _, bad := range []string{"", "..", "a/b", ".hidden", "name with space"} {
		if _, err := s.Create(Model, "ns", bad, false); !errors.Is(err, ErrInvalidName) {
			t.Errorf("name %q: expected ErrInvalidName, got %v", bad, err)
		}
	}
	if _, err := s.Create(Model, "../etc", "x", false); !errors.Is(err, ErrInvalidName) {
		t.Errorf("namespace traversal not rejected: %v", err)
	}
	s.Create(Model, "ns", "r", false)
	for _, bad := range []string{"", "../x", "a/../../x", "/"} {
		_, _, err := s.WriteFile(context.Background(), Model, "ns", "r", bad, bytes.NewReader([]byte("x")))
		if !errors.Is(err, ErrInvalidPath) {
			t.Errorf("path %q: expected ErrInvalidPath, got %v", bad, err)
		}
	}
	if p, err := CleanPath("./dir//file.txt"); err != nil || p != "dir/file.txt" {
		t.Errorf("CleanPath = %q, %v", p, err)
	}
}

func TestWriteTreeOpenAndSha(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	m0, _ := s.Create(Model, "ns", "r", false)

	m1, info, err := s.WriteFile(ctx, Model, "ns", "r", "config.json", bytes.NewReader([]byte(`{"a":1}`)))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size != 7 || len(info.Sha256) != 64 {
		t.Fatalf("bad info %+v", info)
	}
	if m1.Sha == m0.Sha {
		t.Fatal("sha should change after write")
	}
	big := bytes.Repeat([]byte("b"), 2048)
	m2, _, err := s.WriteFile(ctx, Model, "ns", "r", "weights/model.bin", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	if m2.Sha == m1.Sha {
		t.Fatal("sha should change after second write")
	}

	// Writing identical content again keeps the sha stable.
	m3, _, _ := s.WriteFile(ctx, Model, "ns", "r", "weights/model.bin", bytes.NewReader(big))
	if m3.Sha != m2.Sha {
		t.Fatal("identical rewrite changed sha")
	}

	top, err := s.Tree(Model, "ns", "r", "main", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(top) != 2 || top[0].Path != "config.json" || top[1].Type != "directory" || top[1].Path != "weights" {
		t.Fatalf("unexpected top-level tree %+v", top)
	}
	rec, _ := s.Tree(Model, "ns", "r", m3.Sha, "", true)
	if len(rec) != 2 || rec[1].Path != "weights/model.bin" || rec[1].LFS == nil {
		t.Fatalf("unexpected recursive tree %+v", rec)
	}
	if _, err := s.Tree(Model, "ns", "r", "deadbeef", "", true); !errors.Is(err, ErrRevision) {
		t.Fatalf("expected ErrRevision, got %v", err)
	}

	f, meta, fi, err := s.Open(context.Background(), Model, "ns", "r", "main", "config.json")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if meta.Sha != m3.Sha || fi.Sha256 != info.Sha256 {
		t.Fatalf("open returned stale metadata")
	}
	if _, _, _, err := s.Open(context.Background(), Model, "ns", "r", "main", "missing.txt"); !errors.Is(err, ErrFileMissing) {
		t.Fatalf("expected ErrFileMissing, got %v", err)
	}

	m4, _, err := s.Apply(ctx, Model, "ns", "r", []Op{{Kind: OpDeleteFolder, Path: "weights"}})
	if err != nil {
		t.Fatal(err)
	}
	if m4.Sha != m1.Sha {
		t.Fatal("deleting the folder should restore the earlier sha")
	}
	if _, err := os.Stat(filepath.Join(s.Root(), "model", "ns", "r", "main", "weights")); !os.IsNotExist(err) {
		t.Fatal("empty directory not pruned")
	}
}

func TestLegacyLayoutIsIndexed(t *testing.T) {
	// Repositories written by older versions have config.json and files
	// under main/ but no index.json or sha.
	s := newService(t)
	dir := filepath.Join(s.Root(), "model", "old", "repo")
	os.MkdirAll(filepath.Join(dir, "main", "sub"), 0o755)
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"id":"old/repo","type":"model","private":false}`), 0o644)
	os.WriteFile(filepath.Join(dir, "main", "sub", "a.txt"), []byte("legacy"), 0o644)

	m, err := s.Get(Model, "old", "repo")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Sha) != 40 {
		t.Fatalf("sha not derived for legacy repo: %q", m.Sha)
	}
	files, _ := s.Files(Model, "old", "repo")
	if len(files) != 1 || files[0].Path != "sub/a.txt" || files[0].Size != 6 {
		t.Fatalf("unexpected files %+v", files)
	}
	st, _ := s.Stats()
	if st.Repositories[Model] != 1 || st.Bytes[Model] != 6 {
		t.Fatalf("unexpected stats %+v", st)
	}
}
