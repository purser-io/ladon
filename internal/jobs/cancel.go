package jobs

import (
	"context"
	"errors"
	"sync"
)

// ErrNotRunning is returned when cancelling a finished or unknown job.
var ErrNotRunning = errors.New("job is not running")

var (
	cancelMu sync.Mutex
	cancels  = map[string]context.CancelFunc{}
)

func registerCancel(id string, fn context.CancelFunc) {
	cancelMu.Lock()
	cancels[id] = fn
	cancelMu.Unlock()
}

func dropCancel(id string) {
	cancelMu.Lock()
	delete(cancels, id)
	cancelMu.Unlock()
}

// Cancel stops a running job; its function sees ctx.Done().
func (s *Store) Cancel(id string) error {
	cancelMu.Lock()
	fn, ok := cancels[id]
	cancelMu.Unlock()
	if !ok {
		return ErrNotRunning
	}
	s.mu.Lock()
	if j, ok := s.jobs[id]; ok {
		j.Phase = "cancelling"
	}
	s.mu.Unlock()
	fn()
	return nil
}
