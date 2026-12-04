package s3

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"
	"time"
)

// Set HF_TEST_S3_ENDPOINT (and optionally HF_TEST_S3_ACCESS_KEY /
// HF_TEST_S3_SECRET_KEY) to run against MinIO or a real bucket.
func newStore(t *testing.T, cacheReads bool) *Storage {
	t.Helper()
	ep := os.Getenv("HF_TEST_S3_ENDPOINT")
	if ep == "" {
		t.Skip("HF_TEST_S3_ENDPOINT not set")
	}
	s, err := New(context.Background(), Config{
		Endpoint: ep, Region: "us-east-1", Bucket: "ladon-test", Prefix: "unit-" + time.Now().Format("150405.000") + "/",
		AccessKey: os.Getenv("HF_TEST_S3_ACCESS_KEY"), SecretKey: os.Getenv("HF_TEST_S3_SECRET_KEY"),
		UseSSL: false, PathStyle: true, CacheDir: t.TempDir(), MaxCacheBytes: 1 << 20, CacheReads: cacheReads,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRoundTripAndCache(t *testing.T) {
	s := newStore(t, true)
	ctx := context.Background()
	data := bytes.Repeat([]byte("s3"), 50000)
	hash, n, err := s.StoreReader(ctx, bytes.NewReader(data))
	if err != nil || n != int64(len(data)) {
		t.Fatalf("store: %v n=%d", err, n)
	}
	if _, ok := s.LocalPath(hash); !ok {
		t.Fatal("written blob should be in the local cache")
	}
	// Drop the cache and read from the bucket.
	p, _ := s.LocalPath(hash)
	os.Remove(p)
	if _, ok := s.LocalPath(hash); ok {
		t.Fatal("cache should be empty")
	}
	ok, err := s.Exists(ctx, hash)
	if err != nil || !ok {
		t.Fatalf("exists after cache drop: %v %v", ok, err)
	}
	rc, err := s.Open(ctx, hash)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.Equal(got, data) {
		t.Fatal("content mismatch from bucket")
	}
	if _, ok := s.LocalPath(hash); !ok {
		t.Fatal("read should repopulate the cache")
	}
	if err := s.Remove(ctx, hash); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.Exists(ctx, hash); ok {
		t.Fatal("blob should be gone")
	}
	if _, err := s.Open(ctx, hash); err == nil {
		t.Fatal("open of removed blob should fail")
	}
}

func TestSeekFromBucket(t *testing.T) {
	s := newStore(t, false)
	ctx := context.Background()
	data := []byte("0123456789abcdef")
	hash, _ := s.Store(ctx, data)
	p, _ := s.LocalPath(hash)
	os.Remove(p)
	rc, err := s.Open(ctx, hash)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if _, err := rc.Seek(10, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	if string(got) != "abcdef" {
		t.Fatalf("ranged read = %q", got)
	}
}

func TestEviction(t *testing.T) {
	s := newStore(t, true)
	s.cfg.MaxCacheBytes = 150 * 1024
	ctx := context.Background()
	var first string
	for i := 0; i < 4; i++ {
		h, _ := s.Store(ctx, bytes.Repeat([]byte{byte('a' + i)}, 64*1024))
		if i == 0 {
			first = h
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, ok := s.LocalPath(first); ok {
		t.Fatal("oldest blob should have been evicted from the cache")
	}
	if ok, _ := s.Exists(ctx, first); !ok {
		t.Fatal("evicted blob must still exist in the bucket")
	}
}
