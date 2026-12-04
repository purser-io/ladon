// Package storage defines the blob storage interface used by the server.
package storage

import (
	"context"
	"io"
	"time"
)

// Storage is a content-addressable blob store. Hashes are lowercase hex
// SHA-256 digests without any prefix. Implementations: local disk (also
// used for NFS/EFS mounts) and S3-compatible object storage.
type Storage interface {
	// Store writes data and returns its SHA-256 hex digest.
	Store(ctx context.Context, data []byte) (string, error)
	// StoreReader streams data into the store and returns its digest and size.
	StoreReader(ctx context.Context, r io.Reader) (string, int64, error)
	// Retrieve reads a whole blob by digest.
	Retrieve(ctx context.Context, hash string) ([]byte, error)
	// Open returns a seekable reader for a blob (suitable for http.ServeContent).
	Open(ctx context.Context, hash string) (io.ReadSeekCloser, error)
	// LocalPath returns an on-disk path for the blob when one exists, so
	// callers can hard link it. ok is false for remote-only blobs.
	LocalPath(hash string) (path string, ok bool)
	// Exists reports whether a blob is present.
	Exists(ctx context.Context, hash string) (bool, error)
	// Remove deletes a blob.
	Remove(ctx context.Context, hash string) error
	// Usage returns total bytes and blob count.
	Usage() (bytes int64, count int, err error)
	// List calls fn for every blob. Returning an error from fn stops the walk.
	List(ctx context.Context, fn func(hash string, size int64, modTime time.Time) error) error
	// Describe returns a short human readable description for logs and health.
	Describe() string
	// Close releases resources.
	Close() error
}
