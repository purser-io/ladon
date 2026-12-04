// Package s3 implements content-addressable blob storage on S3 or any
// S3-compatible service (AWS S3, MinIO, Ceph RGW, ...).
//
// Objects are stored at <prefix>sha256/<hex digest>. A local cache
// directory keeps recently written and read blobs so hard links into
// repository trees and repeated downloads do not hit the bucket. The cache
// is bounded by MaxCacheBytes with oldest-first eviction.
package s3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"ladon/internal/certs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ErrInvalidDigest is returned when a hash is malformed.
var ErrInvalidDigest = errors.New("invalid sha256 digest")

// Config describes the bucket and the local cache.
type Config struct {
	Endpoint      string // host[:port]; empty means AWS (s3.amazonaws.com)
	Region        string
	Bucket        string
	Prefix        string // optional key prefix, e.g. "ladon/"
	AccessKey     string // empty: use the AWS credential chain (env, files, IAM)
	SecretKey     string
	SessionToken  string
	UseSSL        bool
	PathStyle     bool // required for most MinIO deployments
	CacheDir      string
	MaxCacheBytes int64 // 0 disables eviction
	CacheReads    bool  // populate the cache when a blob is read
}

// Storage is the S3 backend.
type Storage struct {
	cfg    Config
	client *minio.Client
	tmp    string
	mu     sync.Mutex // serialises eviction
}

// New connects to the bucket and prepares the cache directory. The bucket
// must exist and be writable; a probe object is written and removed.
func New(ctx context.Context, cfg Config) (*Storage, error) {
	if cfg.Bucket == "" {
		return nil, errors.New("s3: bucket is required")
	}
	if cfg.Prefix != "" && !strings.HasSuffix(cfg.Prefix, "/") {
		cfg.Prefix += "/"
	}
	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = "s3.amazonaws.com"
		cfg.UseSSL = true
	}
	var creds *credentials.Credentials
	if cfg.AccessKey != "" {
		creds = credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, cfg.SessionToken)
	} else {
		creds = credentials.NewChainCredentials([]credentials.Provider{
			&credentials.EnvAWS{},
			&credentials.FileAWSCredentials{},
			&credentials.IAM{},
		})
	}
	opts := &minio.Options{Creds: creds, Secure: cfg.UseSSL, Region: cfg.Region, Transport: certs.NewTransport()}
	if cfg.PathStyle {
		opts.BucketLookup = minio.BucketLookupPath
	}
	client, err := minio.New(endpoint, opts)
	if err != nil {
		return nil, fmt.Errorf("s3: %w", err)
	}
	for _, d := range []string{filepath.Join(cfg.CacheDir, "sha256"), filepath.Join(cfg.CacheDir, "tmp")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	s := &Storage{cfg: cfg, client: client, tmp: filepath.Join(cfg.CacheDir, "tmp")}
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if exists, err := client.BucketExists(pctx, cfg.Bucket); err != nil {
		return nil, fmt.Errorf("s3: cannot reach bucket %q at %s: %w", cfg.Bucket, endpoint, err)
	} else if !exists {
		if err := client.MakeBucket(pctx, cfg.Bucket, minio.MakeBucketOptions{Region: cfg.Region}); err != nil {
			return nil, fmt.Errorf("s3: bucket %q does not exist and could not be created: %w", cfg.Bucket, err)
		}
	}
	probe := cfg.Prefix + ".ladon-probe"
	if _, err := client.PutObject(pctx, cfg.Bucket, probe, strings.NewReader("ok"), 2, minio.PutObjectOptions{}); err != nil {
		return nil, fmt.Errorf("s3: bucket %q is not writable: %w", cfg.Bucket, err)
	}
	_ = client.RemoveObject(pctx, cfg.Bucket, probe, minio.RemoveObjectOptions{})
	return s, nil
}

func (s *Storage) key(hash string) string { return s.cfg.Prefix + "sha256/" + hash }

func (s *Storage) cachePath(hash string) string {
	return filepath.Join(s.cfg.CacheDir, "sha256", hash[:2], hash)
}

func validate(hash string) error {
	if !hexDigest.MatchString(hash) {
		return ErrInvalidDigest
	}
	return nil
}

// Describe implements storage.Storage.
func (s *Storage) Describe() string {
	host := s.cfg.Endpoint
	if host == "" {
		host = "aws"
	}
	return fmt.Sprintf("s3 (%s/%s%s)", host, s.cfg.Bucket, strings.TrimSuffix("/"+s.cfg.Prefix, "/"))
}

// Store writes data.
func (s *Storage) Store(ctx context.Context, data []byte) (string, error) {
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if ok, _ := s.Exists(ctx, hash); ok {
		return hash, nil
	}
	tmp, err := os.CreateTemp(s.tmp, "blob-*")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return "", err
	}
	tmp.Close()
	if err := s.upload(ctx, hash, name, int64(len(data))); err != nil {
		os.Remove(name)
		return "", err
	}
	s.adopt(name, hash)
	return hash, nil
}

// StoreReader spools r to the cache while hashing, then uploads it.
func (s *Storage) StoreReader(ctx context.Context, r io.Reader) (string, int64, error) {
	tmp, err := os.CreateTemp(s.tmp, "blob-*")
	if err != nil {
		return "", 0, err
	}
	name := tmp.Name()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), r)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(name)
		return "", 0, err
	}
	hash := hex.EncodeToString(h.Sum(nil))
	if ok, _ := s.Exists(ctx, hash); ok {
		s.adopt(name, hash)
		return hash, n, nil
	}
	if err := s.upload(ctx, hash, name, n); err != nil {
		os.Remove(name)
		return "", 0, err
	}
	s.adopt(name, hash)
	return hash, n, nil
}

func (s *Storage) upload(ctx context.Context, hash, file string, size int64) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = s.client.PutObject(ctx, s.cfg.Bucket, s.key(hash), f, size, minio.PutObjectOptions{ContentType: "application/octet-stream"})
	if err != nil {
		return fmt.Errorf("s3: upload %s: %w", hash[:12], err)
	}
	return nil
}

// adopt moves a spooled file into the cache (best effort).
func (s *Storage) adopt(tmpName, hash string) {
	dest := s.cachePath(hash)
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		os.Remove(tmpName)
		return
	}
	os.Chmod(tmpName, 0o644)
	if err := os.Rename(tmpName, dest); err != nil {
		os.Remove(tmpName)
		return
	}
	s.evict()
}

// LocalPath returns the cached copy when present.
func (s *Storage) LocalPath(hash string) (string, bool) {
	if validate(hash) != nil {
		return "", false
	}
	p := s.cachePath(hash)
	if _, err := os.Stat(p); err != nil {
		return "", false
	}
	return p, true
}

// Open serves from the cache, otherwise from the bucket. When CacheReads
// is set the object is first downloaded into the cache.
func (s *Storage) Open(ctx context.Context, hash string) (io.ReadSeekCloser, error) {
	if err := validate(hash); err != nil {
		return nil, err
	}
	if p, ok := s.LocalPath(hash); ok {
		now := time.Now()
		os.Chtimes(p, now, now) // keep recently used blobs out of eviction
		return os.Open(p)
	}
	obj, err := s.client.GetObject(ctx, s.cfg.Bucket, s.key(hash), minio.GetObjectOptions{})
	if err != nil {
		return nil, fmt.Errorf("s3: %w", err)
	}
	if _, err := obj.Stat(); err != nil {
		obj.Close()
		if minio.ToErrorResponse(err).Code == "NoSuchKey" {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("s3: %w", err)
	}
	if !s.cfg.CacheReads {
		return obj, nil
	}
	tmp, err := os.CreateTemp(s.tmp, "blob-*")
	if err != nil {
		return obj, nil
	}
	name := tmp.Name()
	_, copyErr := io.Copy(tmp, obj)
	tmp.Close()
	obj.Close()
	if copyErr != nil {
		os.Remove(name)
		return nil, fmt.Errorf("s3: download %s: %w", hash[:12], copyErr)
	}
	s.adopt(name, hash)
	if p, ok := s.LocalPath(hash); ok {
		return os.Open(p)
	}
	return os.Open(name)
}

// Retrieve reads a whole blob.
func (s *Storage) Retrieve(ctx context.Context, hash string) ([]byte, error) {
	rc, err := s.Open(ctx, hash)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// Exists checks the cache then the bucket.
func (s *Storage) Exists(ctx context.Context, hash string) (bool, error) {
	if err := validate(hash); err != nil {
		return false, err
	}
	if _, ok := s.LocalPath(hash); ok {
		return true, nil
	}
	_, err := s.client.StatObject(ctx, s.cfg.Bucket, s.key(hash), minio.StatObjectOptions{})
	if err == nil {
		return true, nil
	}
	if minio.ToErrorResponse(err).Code == "NoSuchKey" {
		return false, nil
	}
	return false, fmt.Errorf("s3: %w", err)
}

// Remove deletes the object and any cached copy.
func (s *Storage) Remove(ctx context.Context, hash string) error {
	if err := validate(hash); err != nil {
		return err
	}
	os.Remove(s.cachePath(hash))
	return s.client.RemoveObject(ctx, s.cfg.Bucket, s.key(hash), minio.RemoveObjectOptions{})
}

// Usage lists the bucket prefix. It walks every object, so it is meant for
// dashboards, not hot paths.
func (s *Storage) Usage() (int64, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var bytes int64
	var count int
	for obj := range s.client.ListObjects(ctx, s.cfg.Bucket, minio.ListObjectsOptions{Prefix: s.cfg.Prefix + "sha256/", Recursive: true}) {
		if obj.Err != nil {
			return bytes, count, obj.Err
		}
		bytes += obj.Size
		count++
	}
	return bytes, count, nil
}

// List walks every object under the prefix.
func (s *Storage) List(ctx context.Context, fn func(hash string, size int64, modTime time.Time) error) error {
	for obj := range s.client.ListObjects(ctx, s.cfg.Bucket, minio.ListObjectsOptions{Prefix: s.cfg.Prefix + "sha256/", Recursive: true}) {
		if obj.Err != nil {
			return obj.Err
		}
		hash := strings.TrimPrefix(obj.Key, s.cfg.Prefix+"sha256/")
		if !hexDigest.MatchString(hash) {
			continue
		}
		if err := fn(hash, obj.Size, obj.LastModified); err != nil {
			return err
		}
	}
	return nil
}

// Close is a no-op.
func (s *Storage) Close() error { return nil }

// evict removes the oldest cached blobs until the cache fits MaxCacheBytes.
func (s *Storage) evict() {
	if s.cfg.MaxCacheBytes <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	type entry struct {
		path string
		size int64
		mod  time.Time
	}
	var entries []entry
	var total int64
	filepath.Walk(filepath.Join(s.cfg.CacheDir, "sha256"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			entries = append(entries, entry{p, info.Size(), info.ModTime()})
			total += info.Size()
		}
		return nil
	})
	if total <= s.cfg.MaxCacheBytes {
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].mod.Before(entries[j].mod) })
	for _, e := range entries {
		if total <= s.cfg.MaxCacheBytes {
			break
		}
		if err := os.Remove(e.path); err == nil {
			total -= e.size
		}
	}
}
