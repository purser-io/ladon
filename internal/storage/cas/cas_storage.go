// Package cas implements content-addressable storage on the local filesystem.
//
// Blobs are stored at <base>/sha256/<first two hex chars>/<hex digest>.
// Writes go through a temporary file and an atomic rename, so a blob is
// either fully present or absent.
package cas

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ErrInvalidDigest is returned when a hash is not a 64-char lowercase hex string.
var ErrInvalidDigest = errors.New("invalid sha256 digest")

// CASStorage stores blobs on the local filesystem keyed by SHA-256.
type CASStorage struct {
	baseDir string
	tmpDir  string
}

// New creates a CAS store rooted at baseDir.
func New(baseDir string) (*CASStorage, error) {
	s := &CASStorage{
		baseDir: filepath.Join(baseDir, "sha256"),
		tmpDir:  filepath.Join(baseDir, "tmp"),
	}
	for _, d := range []string{s.baseDir, s.tmpDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("create %s: %w", d, err)
		}
	}
	return s, nil
}

// Path returns the on-disk path for a digest.
func (s *CASStorage) Path(hash string) (string, error) {
	if !hexDigest.MatchString(hash) {
		return "", ErrInvalidDigest
	}
	return filepath.Join(s.baseDir, hash[:2], hash), nil
}

// Store writes data and returns its digest.
func (s *CASStorage) Store(ctx context.Context, data []byte) (string, error) {
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	path, _ := s.Path(hash)
	if _, err := os.Stat(path); err == nil {
		return hash, nil
	}
	tmp, err := os.CreateTemp(s.tmpDir, "blob-*")
	if err != nil {
		return "", fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return "", fmt.Errorf("write blob: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return "", err
	}
	if err := s.commit(tmpName, path); err != nil {
		return "", err
	}
	return hash, nil
}

// StoreReader streams r into the store, returning the digest and byte count.
func (s *CASStorage) StoreReader(ctx context.Context, r io.Reader) (string, int64, error) {
	tmp, err := os.CreateTemp(s.tmpDir, "blob-*")
	if err != nil {
		return "", 0, fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hasher), r)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmpName)
		return "", 0, fmt.Errorf("write blob: %w", err)
	}
	hash := hex.EncodeToString(hasher.Sum(nil))
	path, _ := s.Path(hash)
	if _, err := os.Stat(path); err == nil {
		os.Remove(tmpName)
		return hash, n, nil
	}
	if err := s.commit(tmpName, path); err != nil {
		return "", 0, err
	}
	return hash, n, nil
}

func (s *CASStorage) commit(tmpName, path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("create blob dir: %w", err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("commit blob: %w", err)
	}
	return nil
}

// Retrieve reads a blob by digest.
func (s *CASStorage) Retrieve(ctx context.Context, hash string) ([]byte, error) {
	path, err := s.Path(hash)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// Open returns a seekable reader for a blob.
func (s *CASStorage) Open(ctx context.Context, hash string) (io.ReadSeekCloser, error) {
	path, err := s.Path(hash)
	if err != nil {
		return nil, err
	}
	return os.Open(path)
}

// Exists reports whether the blob is present.
func (s *CASStorage) Exists(ctx context.Context, hash string) (bool, error) {
	path, err := s.Path(hash)
	if err != nil {
		return false, err
	}
	_, err = os.Stat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

// Remove deletes a blob.
func (s *CASStorage) Remove(ctx context.Context, hash string) error {
	path, err := s.Path(hash)
	if err != nil {
		return err
	}
	return os.Remove(path)
}

// LocalPath returns the blob file for hard linking.
func (s *CASStorage) LocalPath(hash string) (string, bool) {
	p, err := s.Path(hash)
	if err != nil {
		return "", false
	}
	if _, err := os.Stat(p); err != nil {
		return "", false
	}
	return p, true
}

// Describe implements storage.Storage.
func (s *CASStorage) Describe() string { return "local (" + filepath.Dir(s.baseDir) + ")" }

// Close is a no-op for the filesystem backend.
func (s *CASStorage) Close() error { return nil }

// BaseDir returns the root of the blob tree.
func (s *CASStorage) BaseDir() string { return s.baseDir }

// List walks every blob on disk.
func (s *CASStorage) List(ctx context.Context, fn func(hash string, size int64, modTime time.Time) error) error {
	return filepath.Walk(s.baseDir, func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info.IsDir() {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		hash := filepath.Base(p)
		if !hexDigest.MatchString(hash) {
			return nil
		}
		return fn(hash, info.Size(), info.ModTime())
	})
}

// Usage returns the total bytes and blob count in the store.
func (s *CASStorage) Usage() (bytes int64, count int, err error) {
	err = filepath.Walk(s.baseDir, func(_ string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if !info.IsDir() {
			bytes += info.Size()
			count++
		}
		return nil
	})
	return bytes, count, err
}
