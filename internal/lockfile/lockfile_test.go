package lockfile

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestLockSerialisesAndTryLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	unlock, err := Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := TryLock(path); ok {
		t.Fatal("TryLock should fail while locked")
	}
	done := make(chan struct{})
	go func() {
		u, err := Lock(path)
		if err == nil {
			u()
		}
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("second Lock should block until released")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("second Lock never acquired")
	}

	// Many goroutines appending under the lock produce no torn writes.
	file := filepath.Join(t.TempDir(), "counter")
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			u, err := Lock(path)
			if err != nil {
				t.Error(err)
				return
			}
			defer u()
			data, _ := os.ReadFile(file)
			os.WriteFile(file, append(data, 'x'), 0o644)
		}()
	}
	wg.Wait()
	data, _ := os.ReadFile(file)
	if len(data) != 50 {
		t.Fatalf("expected 50 appends, got %d", len(data))
	}
}
