// Package transfer exports repository content to portable bundles and
// imports them on another instance, for air-gapped environments.
//
// A bundle is a tar stream split into size-capped parts:
//
//	<id>.tar.part0001, <id>.tar.part0002, ...
//	<id>.manifest.json   copy of the manifest for discovery and planning
//	<id>.sha256          one "<sha256>  <part>" line per part
//
// Inside the tar: manifest.json first, then blobs/<sha256> for every blob
// that was not already covered by an earlier bundle on the same source
// (incremental mode). Metadata is always complete, so a bundle can be
// applied on top of any target that holds the earlier bundles' blobs.
package transfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"ladon/internal/certs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// Sink is somewhere bundle files can be written to and read back from.
type Sink interface {
	Create(ctx context.Context, name string) (io.WriteCloser, error)
	Open(ctx context.Context, name string) (io.ReadCloser, error)
	List(ctx context.Context) ([]string, error)
	Describe() string
}

// ErrNotFound is returned when a bundle file is missing from a sink.
var ErrNotFound = errors.New("not found")

// --- local directory --------------------------------------------------------

type localSink struct{ dir string }

// NewLocalSink stores bundle files in a directory (created on demand).
func NewLocalSink(dir string) (Sink, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	return &localSink{dir: abs}, nil
}

func (l *localSink) Describe() string { return "local (" + l.dir + ")" }

func (l *localSink) Create(_ context.Context, name string) (io.WriteCloser, error) {
	if err := os.MkdirAll(l.dir, 0o755); err != nil {
		return nil, err
	}
	return os.OpenFile(filepath.Join(l.dir, filepath.Base(name)), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
}

func (l *localSink) Open(_ context.Context, name string) (io.ReadCloser, error) {
	f, err := os.Open(filepath.Join(l.dir, filepath.Base(name)))
	if os.IsNotExist(err) {
		return nil, ErrNotFound
	}
	return f, err
}

func (l *localSink) List(_ context.Context) ([]string, error) {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// --- S3 ---------------------------------------------------------------------

// S3Options configures an S3 sink.
type S3Options struct {
	Endpoint, Region, Bucket, Prefix, AccessKey, SecretKey string
	UseSSL, PathStyle                                      bool
}

type s3Sink struct {
	client *minio.Client
	bucket string
	prefix string
	host   string
}

// NewS3Sink stores bundle files under bucket/prefix.
func NewS3Sink(o S3Options) (Sink, error) {
	if o.Bucket == "" {
		return nil, errors.New("s3 destination needs a bucket")
	}
	endpoint := o.Endpoint
	if endpoint == "" {
		endpoint = "s3.amazonaws.com"
		o.UseSSL = true
	}
	var creds *credentials.Credentials
	if o.AccessKey != "" {
		creds = credentials.NewStaticV4(o.AccessKey, o.SecretKey, "")
	} else {
		creds = credentials.NewChainCredentials([]credentials.Provider{&credentials.EnvAWS{}, &credentials.FileAWSCredentials{}, &credentials.IAM{}})
	}
	opts := &minio.Options{Creds: creds, Secure: o.UseSSL, Region: o.Region, Transport: certs.NewTransport()}
	if o.PathStyle {
		opts.BucketLookup = minio.BucketLookupPath
	}
	c, err := minio.New(endpoint, opts)
	if err != nil {
		return nil, err
	}
	prefix := strings.Trim(o.Prefix, "/")
	if prefix != "" {
		prefix += "/"
	}
	return &s3Sink{client: c, bucket: o.Bucket, prefix: prefix, host: endpoint}, nil
}

func (s *s3Sink) Describe() string { return fmt.Sprintf("s3 (%s/%s/%s)", s.host, s.bucket, s.prefix) }

type pipeWriter struct {
	*io.PipeWriter
	done chan error
}

func (p *pipeWriter) Close() error {
	if err := p.PipeWriter.Close(); err != nil {
		return err
	}
	return <-p.done
}

func (s *s3Sink) Create(ctx context.Context, name string) (io.WriteCloser, error) {
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := s.client.PutObject(ctx, s.bucket, s.prefix+path.Base(name), pr, -1, minio.PutObjectOptions{ContentType: "application/octet-stream"})
		if err != nil {
			pr.CloseWithError(err)
		}
		done <- err
	}()
	return &pipeWriter{PipeWriter: pw, done: done}, nil
}

func (s *s3Sink) Open(ctx context.Context, name string) (io.ReadCloser, error) {
	obj, err := s.client.GetObject(ctx, s.bucket, s.prefix+path.Base(name), minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	if _, err := obj.Stat(); err != nil {
		obj.Close()
		if minio.ToErrorResponse(err).Code == "NoSuchKey" {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return obj, nil
}

func (s *s3Sink) List(ctx context.Context) ([]string, error) {
	var out []string
	for obj := range s.client.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{Prefix: s.prefix}) {
		if obj.Err != nil {
			return nil, obj.Err
		}
		name := strings.TrimPrefix(obj.Key, s.prefix)
		if name != "" && !strings.Contains(name, "/") {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out, nil
}
