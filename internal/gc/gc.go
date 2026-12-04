// Package gc removes blobs that no repository, cache or package references.
//
// Everything that stores content records a SHA-256 in metadata on the data
// directory: repository index.json files (local and remote caches), APT
// repo.json package lists and APT proxy .meta.json files. The collector
// gathers those digests, lists the blob store and deletes blobs that are
// unreferenced and older than a grace period. The grace period protects
// uploads in flight: an LFS object is stored before the commit that
// references it, so a blob younger than the grace period is never touched.
package gc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ladon/internal/lockfile"
	"ladon/internal/storage"
)

// ErrRunning is returned when a collection is already in progress (on
// this or another replica sharing the data directory).
var ErrRunning = errors.New("garbage collection already running")

// Options tune one run.
type Options struct {
	DryRun bool
	// Grace is the minimum age of a blob before it may be deleted.
	Grace time.Duration
}

// Report summarises a run.
type Report struct {
	StartedAt     time.Time `json:"startedAt"`
	DurationMS    int64     `json:"durationMs"`
	DryRun        bool      `json:"dryRun"`
	GraceSeconds  int64     `json:"graceSeconds"`
	ScannedBlobs  int       `json:"scannedBlobs"`
	ScannedBytes  int64     `json:"scannedBytes"`
	Referenced    int       `json:"referenced"`
	Candidates    int       `json:"candidates"`
	CandidateByts int64     `json:"candidateBytes"`
	SkippedRecent int       `json:"skippedRecent"`
	Removed       int       `json:"removed"`
	BytesFreed    int64     `json:"bytesFreed"`
	Errors        []string  `json:"errors,omitempty"`
}

// Collector finds and deletes unreferenced blobs.
type Collector struct {
	blobs      storage.Storage
	storageDir string

	mu   sync.Mutex
	last *Report
}

// New creates a Collector for the data directory.
func New(blobs storage.Storage, storageDir string) *Collector {
	c := &Collector{blobs: blobs, storageDir: storageDir}
	if data, err := os.ReadFile(c.reportPath()); err == nil {
		var r Report
		if json.Unmarshal(data, &r) == nil {
			c.last = &r
		}
	}
	return c
}

func (c *Collector) reportPath() string { return filepath.Join(c.storageDir, "gc", "last.json") }

// Last returns the most recent report (from any replica).
func (c *Collector) Last() *Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	if data, err := os.ReadFile(c.reportPath()); err == nil {
		var r Report
		if json.Unmarshal(data, &r) == nil {
			c.last = &r
		}
	}
	return c.last
}

// References gathers every digest referenced by metadata.
func (c *Collector) References() (map[string]struct{}, error) {
	refs := map[string]struct{}{}
	add := func(h string) {
		if len(h) == 64 {
			refs[h] = struct{}{}
		}
	}
	// Repository indexes: <root>/<type>/<ns>/<name>/index.json for the main
	// store and every remote cache.
	roots := []string{c.storageDir}
	if entries, err := os.ReadDir(filepath.Join(c.storageDir, "remotes")); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				roots = append(roots, filepath.Join(c.storageDir, "remotes", e.Name()))
			}
		}
	}
	for _, root := range roots {
		for _, t := range []string{"model", "dataset", "space"} {
			matches, _ := filepath.Glob(filepath.Join(root, t, "*", "*", "index.json"))
			for _, m := range matches {
				var idx struct {
					Files map[string]struct {
						Sha256 string `json:"sha256"`
					} `json:"files"`
				}
				data, err := os.ReadFile(m)
				if err != nil {
					return nil, err
				}
				if err := json.Unmarshal(data, &idx); err != nil {
					return nil, fmt.Errorf("%s: %w", m, err)
				}
				for _, f := range idx.Files {
					add(f.Sha256)
				}
			}
		}
		// APT proxy caches: remotes/<name>/apt/**/*.meta.json
		filepath.Walk(filepath.Join(root, "apt"), func(p string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || !strings.HasSuffix(p, ".meta.json") {
				return nil
			}
			var m struct {
				Hash string `json:"hash"`
			}
			if data, err := os.ReadFile(p); err == nil && json.Unmarshal(data, &m) == nil {
				add(m.Hash)
			}
			return nil
		})
	}
	// Hosted APT repositories.
	matches, _ := filepath.Glob(filepath.Join(c.storageDir, "apt", "repos", "*", "repo.json"))
	for _, m := range matches {
		var r struct {
			Packages []struct {
				SHA256 string `json:"sha256"`
			} `json:"packages"`
		}
		data, err := os.ReadFile(m)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, fmt.Errorf("%s: %w", m, err)
		}
		for _, p := range r.Packages {
			add(p.SHA256)
		}
	}
	// PyPI proxy caches: remotes/<name>/pypi/files/**/*.meta.json
	filepath.Walk(filepath.Join(c.storageDir, "remotes"), func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(p, ".meta.json") || !strings.Contains(p, string(filepath.Separator)+"pypi"+string(filepath.Separator)) {
			return nil
		}
		var m struct {
			Hash string `json:"hash"`
		}
		if data, err := os.ReadFile(p); err == nil && json.Unmarshal(data, &m) == nil {
			add(m.Hash)
		}
		return nil
	})
	// External file collections: files/<collection>.json
	if matches, _ := filepath.Glob(filepath.Join(c.storageDir, "files", "*.json")); len(matches) > 0 {
		for _, m := range matches {
			var col struct {
				Files map[string]struct {
					Hash string `json:"hash"`
				} `json:"files"`
			}
			if data, err := os.ReadFile(m); err == nil && json.Unmarshal(data, &col) == nil {
				for _, f := range col.Files {
					add(f.Hash)
				}
			}
		}
	}
	return refs, nil
}

// Collect runs one pass. Only one collection runs at a time per data directory.
func (c *Collector) Collect(ctx context.Context, opts Options) (*Report, error) {
	unlock, ok, err := lockfile.TryLock(filepath.Join(c.storageDir, ".locks", "gc.lock"))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrRunning
	}
	defer unlock()

	start := time.Now()
	rep := &Report{StartedAt: start.UTC(), DryRun: opts.DryRun, GraceSeconds: int64(opts.Grace / time.Second)}
	refs, err := c.References()
	if err != nil {
		return nil, fmt.Errorf("collect references: %w", err)
	}
	rep.Referenced = len(refs)
	cutoff := start.Add(-opts.Grace)
	type victim struct {
		hash string
		size int64
	}
	var victims []victim
	err = c.blobs.List(ctx, func(hash string, size int64, modTime time.Time) error {
		rep.ScannedBlobs++
		rep.ScannedBytes += size
		if _, ok := refs[hash]; ok {
			return nil
		}
		if modTime.After(cutoff) {
			rep.SkippedRecent++
			return nil
		}
		rep.Candidates++
		rep.CandidateByts += size
		victims = append(victims, victim{hash, size})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list blobs: %w", err)
	}
	if !opts.DryRun {
		for _, v := range victims {
			if err := ctx.Err(); err != nil {
				break
			}
			if err := c.blobs.Remove(ctx, v.hash); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %v", v.hash[:12], err))
				continue
			}
			rep.Removed++
			rep.BytesFreed += v.size
		}
	}
	rep.DurationMS = time.Since(start).Milliseconds()
	c.mu.Lock()
	c.last = rep
	c.mu.Unlock()
	if data, err := json.MarshalIndent(rep, "", "  "); err == nil {
		if err := os.MkdirAll(filepath.Dir(c.reportPath()), 0o755); err == nil {
			_ = os.WriteFile(c.reportPath(), data, 0o644)
		}
	}
	return rep, nil
}
