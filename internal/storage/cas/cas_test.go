package cas

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"testing"
)

func TestStoreRetrieveDedup(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	data := []byte("hello world")
	want := sha256.Sum256(data)

	hash, err := s.Store(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	if hash != hex.EncodeToString(want[:]) {
		t.Fatalf("hash = %s, want sha256", hash)
	}
	again, _ := s.Store(ctx, data)
	if again != hash {
		t.Fatalf("second store returned %s", again)
	}
	_, count, _ := s.Usage()
	if count != 1 {
		t.Fatalf("expected 1 blob after dedup, got %d", count)
	}
	got, err := s.Retrieve(ctx, hash)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("retrieve = %q, %v", got, err)
	}
	ok, _ := s.Exists(ctx, hash)
	if !ok {
		t.Fatal("expected blob to exist")
	}
	if err := s.Remove(ctx, hash); err != nil {
		t.Fatal(err)
	}
	ok, _ = s.Exists(ctx, hash)
	if ok {
		t.Fatal("expected blob to be removed")
	}
}

func TestStoreReaderStreams(t *testing.T) {
	s, _ := New(t.TempDir())
	ctx := context.Background()
	payload := bytes.Repeat([]byte("x"), 3*1024*1024)
	hash, n, err := s.StoreReader(ctx, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(payload)) {
		t.Fatalf("size = %d", n)
	}
	rc, err := s.Open(ctx, hash)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	got, _ := io.ReadAll(rc)
	if !bytes.Equal(got, payload) {
		t.Fatal("content mismatch")
	}
	entries, _ := os.ReadDir(s.tmpDir)
	if len(entries) != 0 {
		t.Fatalf("temp files left behind: %d", len(entries))
	}
}

func TestInvalidDigest(t *testing.T) {
	s, _ := New(t.TempDir())
	for _, bad := range []string{"", "abc", "sha256:abc", "../../etc/passwd", "ZZ" + string(bytes.Repeat([]byte("a"), 62))} {
		if _, err := s.Path(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}
