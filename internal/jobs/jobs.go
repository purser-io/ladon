// Package jobs tracks background work (imports, dependency fetches) so the
// API and UI can show progress and outcomes. Jobs live in memory; the
// things they produce (repositories, caches, status files) are durable.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"
)

// Status values.
const (
	Running = "running"
	Done    = "done"
	Failed  = "failed"
)

// Job is one unit of background work.
type Job struct {
	ID         string      `json:"id"`
	Kind       string      `json:"kind"`   // import | dependencies
	Target     string      `json:"target"` // e.g. repository id
	Label      string      `json:"label"`
	Status     string      `json:"status"`
	StartedAt  time.Time   `json:"startedAt"`
	FinishedAt time.Time   `json:"finishedAt,omitzero"`
	Phase      string      `json:"phase,omitempty"`
	Done       int         `json:"done"`
	Total      int         `json:"total"`
	Bytes      int64       `json:"bytes"`
	Error      string      `json:"error,omitempty"`
	Errors     []string    `json:"errors,omitempty"`
	Result     interface{} `json:"result,omitempty"`
	// Params echoes the request for display.
	Params interface{} `json:"params,omitempty"`
}

// Store holds jobs and runs them.
type Store struct {
	mu    sync.Mutex
	jobs  map[string]*Job
	order []string
	seq   int
	keep  int
}

// New creates a store keeping the last `keep` finished jobs.
func New(keep int) *Store {
	if keep <= 0 {
		keep = 100
	}
	return &Store{jobs: map[string]*Job{}, keep: keep}
}

// ErrBusy is returned when a job of the same kind already runs for a target.
var ErrBusy = fmt.Errorf("a job is already running for this target")

// Running reports whether a job of kind runs for target ("" = any target).
func (s *Store) Running(kind, target string) (*Job, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range s.order {
		j := s.jobs[id]
		if j.Status == Running && j.Kind == kind && (target == "" || j.Target == target) {
			cp := *j
			return &cp, true
		}
	}
	return nil, false
}

// Start registers and runs fn in the background. fn reports progress
// through Update and returns an error to mark the job failed.
func (s *Store) Start(kind, target, label string, params interface{}, fn func(ctx context.Context, update func(func(*Job))) error) (*Job, error) {
	s.mu.Lock()
	for _, id := range s.order {
		if j := s.jobs[id]; j.Status == Running && j.Kind == kind && j.Target == target {
			s.mu.Unlock()
			return nil, ErrBusy
		}
	}
	s.seq++
	j := &Job{ID: fmt.Sprintf("%s-%d-%d", kind, time.Now().Unix(), s.seq), Kind: kind, Target: target, Label: label, Status: Running, StartedAt: time.Now().UTC(), Phase: "starting", Params: params}
	s.jobs[j.ID] = j
	s.order = append(s.order, j.ID)
	s.trim()
	// Snapshot for the caller before the goroutine can start mutating j.
	snapshot := *j
	s.mu.Unlock()

	update := func(f func(*Job)) {
		s.mu.Lock()
		f(j)
		s.mu.Unlock()
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Hour)
		registerCancel(j.ID, cancel)
		defer dropCancel(j.ID)
		defer cancel()
		err := func() (err error) {
			defer func() {
				if p := recover(); p != nil {
					err = fmt.Errorf("panic: %v", p)
				}
			}()
			return fn(ctx, update)
		}()
		s.mu.Lock()
		j.FinishedAt = time.Now().UTC()
		if err != nil {
			j.Status = Failed
			j.Error = err.Error()
			j.Phase = "failed"
			if errors.Is(err, context.Canceled) {
				j.Error = "cancelled"
				j.Phase = "cancelled"
			}
		} else {
			j.Status = Done
			j.Phase = "finished"
		}
		phase := j.Phase
		s.mu.Unlock()
		log.Printf("job %s (%s %s): %s", j.ID, kind, target, phase)
	}()
	return &snapshot, nil
}

func (s *Store) trim() {
	finished := 0
	for i := len(s.order) - 1; i >= 0; i-- {
		if s.jobs[s.order[i]].Status != Running {
			finished++
			if finished > s.keep {
				delete(s.jobs, s.order[i])
				s.order = append(s.order[:i], s.order[i+1:]...)
			}
		}
	}
}

// Get returns a copy of a job.
func (s *Store) Get(id string) (*Job, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return nil, false
	}
	cp := *j
	return &cp, true
}

// List returns jobs (newest first), optionally filtered by kind and target.
func (s *Store) List(kind, target string) []Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Job
	for _, id := range s.order {
		j := s.jobs[id]
		if (kind == "" || j.Kind == kind) && (target == "" || j.Target == target) {
			out = append(out, *j)
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].StartedAt.After(out[b].StartedAt) })
	return out
}
