// Package audit records security relevant events to an append-only log.
package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Event is one audit record.
type Event struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Type      string    `json:"type"`
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	Action    string    `json:"action"`
	Resource  string    `json:"resource"`
	Details   string    `json:"details,omitempty"`
	IP        string    `json:"ip"`
	UserAgent string    `json:"user_agent"`
	Success   bool      `json:"success"`
}

// Filter selects events in GetLogs.
type Filter struct {
	StartTime time.Time
	EndTime   time.Time
	UserID    string
	Action    string
	Resource  string
	Success   *bool
}

// Statistics summarises the log.
type Statistics struct {
	TotalEvents  int            `json:"total_events"`
	EventsByType map[string]int `json:"events_by_type"`
	EventsByHour map[string]int `json:"events_by_hour"`
	Successful   int            `json:"successful"`
	Failed       int            `json:"failed"`
	UniqueUsers  int            `json:"unique_users"`
}

// Logger is the audit sink.
type Logger interface {
	Log(ctx context.Context, event Event) error
	GetLogs(ctx context.Context, filter Filter, limit int) ([]Event, error)
	GetStatistics(ctx context.Context) (*Statistics, error)
}

// FileLogger appends JSON lines to a file and keeps recent events in memory.
type FileLogger struct {
	mu      sync.Mutex
	logs    []Event
	logPath string
	maxMem  int
	size    int64 // file size at last load/append; a mismatch means another replica wrote
}

// New creates a FileLogger writing to dir/audit.log. Up to maxMem recent
// events are loaded from the existing file.
func New(dir string, maxMem int) (*FileLogger, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create audit log directory: %w", err)
	}
	if maxMem <= 0 {
		maxMem = 10000
	}
	l := &FileLogger{logPath: filepath.Join(dir, "audit.log"), maxMem: maxMem}
	if err := l.load(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *FileLogger) load() error {
	f, err := os.Open(l.logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err == nil {
			l.logs = append(l.logs, e)
		}
	}
	if len(l.logs) > l.maxMem {
		l.logs = l.logs[len(l.logs)-l.maxMem:]
	}
	if st, err := f.Stat(); err == nil {
		l.size = st.Size()
	}
	return sc.Err()
}

// refresh reloads the file when another process appended to it. Caller holds mu.
func (l *FileLogger) refresh() {
	st, err := os.Stat(l.logPath)
	if err != nil || st.Size() == l.size {
		return
	}
	l.logs = nil
	_ = l.load()
}

// Log appends an event.
func (l *FileLogger) Log(_ context.Context, event Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	if event.ID == "" {
		event.ID = fmt.Sprintf("evt_%d", event.Timestamp.UnixNano())
	}
	if event.Type == "" {
		event.Type = "api"
	}
	l.logs = append(l.logs, event)
	if len(l.logs) > l.maxMem {
		l.logs = l.logs[len(l.logs)-l.maxMem:]
	}
	f, err := os.OpenFile(l.logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()
	line, err := json.Marshal(event)
	if err != nil {
		return err
	}
	n, err := f.Write(append(line, '\n'))
	if st, serr := f.Stat(); serr == nil {
		l.size = st.Size()
	} else {
		l.size += int64(n)
	}
	return err
}

// GetLogs returns matching events, newest first.
func (l *FileLogger) GetLogs(_ context.Context, filter Filter, limit int) ([]Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refresh()
	if limit <= 0 {
		limit = 100
	}
	result := []Event{}
	for i := len(l.logs) - 1; i >= 0 && len(result) < limit; i-- {
		if filter.Applies(&l.logs[i]) {
			result = append(result, l.logs[i])
		}
	}
	return result, nil
}

// GetStatistics summarises in-memory events.
func (l *FileLogger) GetStatistics(_ context.Context) (*Statistics, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refresh()
	stats := &Statistics{
		TotalEvents:  len(l.logs),
		EventsByType: map[string]int{},
		EventsByHour: map[string]int{},
	}
	users := map[string]bool{}
	for _, e := range l.logs {
		stats.EventsByType[e.Action]++
		stats.EventsByHour[e.Timestamp.UTC().Format("2006-01-02T15")]++
		if e.Success {
			stats.Successful++
		} else {
			stats.Failed++
		}
		if e.Username != "" {
			users[e.Username] = true
		}
	}
	stats.UniqueUsers = len(users)
	return stats, nil
}

// Applies reports whether event matches the filter.
func (f *Filter) Applies(event *Event) bool {
	if !f.StartTime.IsZero() && event.Timestamp.Before(f.StartTime) {
		return false
	}
	if !f.EndTime.IsZero() && event.Timestamp.After(f.EndTime) {
		return false
	}
	if f.UserID != "" && event.UserID != f.UserID && event.Username != f.UserID {
		return false
	}
	if f.Action != "" && event.Action != f.Action {
		return false
	}
	if f.Resource != "" && event.Resource != f.Resource {
		return false
	}
	if f.Success != nil && event.Success != *f.Success {
		return false
	}
	return true
}

// FromRequest builds an event populated with request metadata.
func FromRequest(r *http.Request, action, resource string, success bool) Event {
	ip := r.Header.Get("X-Forwarded-For")
	if ip == "" {
		ip, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
	return Event{
		Timestamp: time.Now().UTC(),
		Type:      "api",
		Action:    action,
		Resource:  resource,
		Success:   success,
		IP:        ip,
		UserAgent: r.UserAgent(),
	}
}

// SortByTime orders events newest first.
func SortByTime(events []Event) {
	sort.Slice(events, func(i, j int) bool { return events[i].Timestamp.After(events[j].Timestamp) })
}
