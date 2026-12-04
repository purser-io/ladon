// Package lockfile provides advisory locks shared between processes, so
// several replicas can safely share one metadata directory (NFS, EFS, a
// ReadWriteMany volume). Every lock also takes an in-process mutex, which
// makes the lock reentrant-safe across goroutines without relying on the
// kernel's per-descriptor semantics.
package lockfile

import (
	"os"
	"path/filepath"
	"sync"
)

var (
	mu    sync.Mutex
	locks = map[string]*sync.Mutex{}
)

func inProcess(path string) *sync.Mutex {
	mu.Lock()
	defer mu.Unlock()
	m, ok := locks[path]
	if !ok {
		m = &sync.Mutex{}
		locks[path] = m
	}
	return m
}

// Lock acquires an exclusive lock on path (created if missing) and returns
// the function that releases it. It blocks until the lock is available.
func Lock(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	m := inProcess(path)
	m.Lock()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		m.Unlock()
		return nil, err
	}
	if err := flock(f); err != nil {
		f.Close()
		m.Unlock()
		return nil, err
	}
	return func() {
		funlock(f)
		f.Close()
		m.Unlock()
	}, nil
}

// TryLock is like Lock but returns ok=false instead of blocking.
func TryLock(path string) (func(), bool, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, false, err
	}
	m := inProcess(path)
	if !m.TryLock() {
		return nil, false, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		m.Unlock()
		return nil, false, err
	}
	ok, err := tryFlock(f)
	if err != nil || !ok {
		f.Close()
		m.Unlock()
		return nil, false, err
	}
	return func() {
		funlock(f)
		f.Close()
		m.Unlock()
	}, true, nil
}
