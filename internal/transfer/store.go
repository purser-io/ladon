package transfer

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"ladon/internal/lockfile"
)

// Destination is a configured place to export to or import from.
type Destination struct {
	Name        string `json:"name"`
	Type        string `json:"type"` // local or s3
	Description string `json:"description,omitempty"`
	// local
	Path string `json:"path,omitempty"`
	// s3
	Endpoint  string `json:"endpoint,omitempty"`
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
	AccessKey string `json:"accessKey,omitempty"`
	SecretKey string `json:"secretKey,omitempty"`
	UseSSL    bool   `json:"useSSL"`
	PathStyle bool   `json:"pathStyle"`
	// SplitBytes caps each part file; 0 means the instance default.
	SplitBytes int64     `json:"splitBytes"`
	CreatedAt  time.Time `json:"createdAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// Public hides the secret key.
func (d Destination) Public() map[string]interface{} {
	return map[string]interface{}{
		"name": d.Name, "type": d.Type, "description": d.Description, "path": d.Path,
		"endpoint": d.Endpoint, "region": d.Region, "bucket": d.Bucket, "prefix": d.Prefix,
		"accessKey": d.AccessKey, "secretSet": d.SecretKey != "", "useSSL": d.UseSSL, "pathStyle": d.PathStyle,
		"splitBytes": d.SplitBytes, "createdAt": d.CreatedAt, "updatedAt": d.UpdatedAt,
	}
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Errors.
var (
	ErrDestNotFound = errors.New("destination not found")
	ErrDestExists   = errors.New("destination already exists")
	ErrInvalid      = errors.New("invalid destination")
	ErrJobRunning   = errors.New("another transfer is already running")
)

// Validate normalises and checks a destination.
func (d *Destination) Validate() error {
	d.Name = strings.TrimSpace(d.Name)
	if !nameRe.MatchString(d.Name) {
		return fmt.Errorf("%w: name must match %s", ErrInvalid, nameRe)
	}
	switch d.Type {
	case "local":
		if strings.TrimSpace(d.Path) == "" {
			return fmt.Errorf("%w: local destination needs a path", ErrInvalid)
		}
	case "s3":
		if d.Bucket == "" {
			return fmt.Errorf("%w: s3 destination needs a bucket", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: type must be local or s3", ErrInvalid)
	}
	if d.SplitBytes < 0 {
		return fmt.Errorf("%w: splitBytes must be positive", ErrInvalid)
	}
	if d.SplitBytes > 0 && d.SplitBytes < 1<<20 {
		return fmt.Errorf("%w: splitBytes must be at least 1 MiB", ErrInvalid)
	}
	return nil
}

// Sink opens the destination.
func (d Destination) Sink() (Sink, error) {
	switch d.Type {
	case "local":
		return NewLocalSink(d.Path)
	case "s3":
		return NewS3Sink(S3Options{Endpoint: d.Endpoint, Region: d.Region, Bucket: d.Bucket, Prefix: d.Prefix, AccessKey: d.AccessKey, SecretKey: d.SecretKey, UseSSL: d.UseSSL, PathStyle: d.PathStyle})
	}
	return nil, ErrInvalid
}

// Bundle records one export.
type Bundle struct {
	ID             string    `json:"id"`
	Sequence       int       `json:"sequence"`
	Mode           string    `json:"mode"` // full or incremental
	BaselineID     string    `json:"baselineId,omitempty"`
	Label          string    `json:"label,omitempty"`
	Destination    string    `json:"destination"`
	CreatedAt      time.Time `json:"createdAt"`
	Parts          []Part    `json:"parts"`
	Blobs          int       `json:"blobs"`
	BlobBytes      int64     `json:"blobBytes"`
	Repositories   int       `json:"repositories"`
	AptRepos       int       `json:"aptRepos"`
	RemoteCaches   int       `json:"remoteCaches"`
	SourceInstance string    `json:"sourceInstance"`
	// Profile names the export profile that produced the bundle, if any.
	Profile string `json:"profile,omitempty"`
	// Selection lists the sources the bundle carries; nil means everything.
	Selection *Selection `json:"selection,omitempty"`
	// DeltaKey identifies the incremental chain the bundle belongs to.
	DeltaKey string `json:"deltaKey,omitempty"`
}

// ImportRecord records one import.
type ImportRecord struct {
	BundleID     string    `json:"bundleId"`
	Sequence     int       `json:"sequence"`
	Source       string    `json:"source"`
	ImportedAt   time.Time `json:"importedAt"`
	Blobs        int       `json:"blobs"`
	Repositories int       `json:"repositories"`
	Missing      int       `json:"missing"`
}

// Job is a running or finished export/import.
type Job struct {
	ID         string                 `json:"id"`
	Kind       string                 `json:"kind"` // export or import
	Status     string                 `json:"status"`
	StartedAt  time.Time              `json:"startedAt"`
	FinishedAt *time.Time             `json:"finishedAt,omitempty"`
	Phase      string                 `json:"phase"`
	Done       int                    `json:"done"`
	Total      int                    `json:"total"`
	Bytes      int64                  `json:"bytes"`
	Parts      int                    `json:"parts"`
	Error      string                 `json:"error,omitempty"`
	Bundle     *Bundle                `json:"bundle,omitempty"`
	Import     *ImportReport          `json:"import,omitempty"`
	Params     map[string]interface{} `json:"params,omitempty"`
}

// state is everything persisted under <storage>/transfer.
type state struct {
	Destinations []Destination  `json:"destinations"`
	Exports      []Bundle       `json:"exports"`
	Imports      []ImportRecord `json:"imports"`
	// Exported is the pre-1.2 global delta set; it is moved to
	// deltas/all.json on load and kept empty afterwards.
	Exported   map[string]string `json:"exported,omitempty"`
	Profiles   []Profile         `json:"profiles"`
	Jobs       []Job             `json:"jobs"`
	InstanceID string            `json:"instanceId"`
}

// Store persists transfer state with cross-process locking.
type Store struct {
	dir   string
	mu    sync.Mutex
	st    state
	stamp string
}

// NewStore loads <dir>/transfer.json.
func NewStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{dir: dir}
	if err := s.load(); err != nil {
		return nil, err
	}
	if err := s.migrateDelta(); err != nil {
		return nil, fmt.Errorf("migrate delta set: %w", err)
	}
	if s.st.InstanceID == "" {
		host, _ := os.Hostname()
		s.st.InstanceID = fmt.Sprintf("%s-%d", host, time.Now().Unix())
		_ = s.save()
	}
	return s, nil
}

func (s *Store) path() string { return filepath.Join(s.dir, "transfer.json") }

func (s *Store) fileStamp() string {
	st, err := os.Stat(s.path())
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size())
}

func (s *Store) load() error {
	s.st = state{}
	data, err := os.ReadFile(s.path())
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &s.st); err != nil {
			return fmt.Errorf("parse transfer.json: %w", err)
		}
	}
	s.stamp = s.fileStamp()
	return nil
}

// migrateDelta moves a pre-1.2 global delta set into its own file so that
// progress updates no longer rewrite it.
func (s *Store) migrateDelta() error {
	var legacy map[string]string
	s.read(func(st *state) { legacy = st.Exported })
	if len(legacy) == 0 {
		return nil
	}
	if err := s.writeDelta(DeltaAll, legacy); err != nil {
		return err
	}
	return s.write(func(st *state) error {
		st.Exported = nil
		return nil
	})
}

func (s *Store) save() error {
	data, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.path()+".tmp", data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(s.path()+".tmp", s.path()); err != nil {
		return err
	}
	s.stamp = s.fileStamp()
	return nil
}

func (s *Store) refresh() {
	if s.stamp != s.fileStamp() {
		_ = s.load()
	}
}

// read runs fn with a fresh copy of the state.
func (s *Store) read(fn func(st *state)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	fn(&s.st)
}

// write runs fn under the cross-process lock and persists.
func (s *Store) write(fn func(st *state) error) error {
	unlock, err := lockfile.Lock(filepath.Join(s.dir, ".locks", "transfer.lock"))
	if err == nil {
		defer unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	if err := fn(&s.st); err != nil {
		return err
	}
	return s.save()
}

// InstanceID identifies this installation in manifests.
func (s *Store) InstanceID() string {
	var id string
	s.read(func(st *state) { id = st.InstanceID })
	return id
}

// Destinations lists configured destinations.
func (s *Store) Destinations() []Destination {
	var out []Destination
	s.read(func(st *state) { out = append([]Destination{}, st.Destinations...) })
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Destination finds one by name.
func (s *Store) Destination(name string) (Destination, error) {
	for _, d := range s.Destinations() {
		if d.Name == name {
			return d, nil
		}
	}
	return Destination{}, ErrDestNotFound
}

// PutDestination creates or updates a destination (empty secret keeps the old one).
func (s *Store) PutDestination(d Destination, create bool) (Destination, error) {
	if err := d.Validate(); err != nil {
		return d, err
	}
	err := s.write(func(st *state) error {
		now := time.Now().UTC()
		for i, cur := range st.Destinations {
			if cur.Name == d.Name {
				if create {
					return ErrDestExists
				}
				if d.SecretKey == "" {
					d.SecretKey = cur.SecretKey
				}
				d.CreatedAt, d.UpdatedAt = cur.CreatedAt, now
				st.Destinations[i] = d
				return nil
			}
		}
		if !create {
			return ErrDestNotFound
		}
		d.CreatedAt, d.UpdatedAt = now, now
		st.Destinations = append(st.Destinations, d)
		return nil
	})
	return d, err
}

// DeleteDestination removes a destination.
func (s *Store) DeleteDestination(name string) error {
	return s.write(func(st *state) error {
		for i, cur := range st.Destinations {
			if cur.Name == name {
				st.Destinations = append(st.Destinations[:i], st.Destinations[i+1:]...)
				return nil
			}
		}
		return ErrDestNotFound
	})
}

// Exports lists export history, newest first.
func (s *Store) Exports() []Bundle {
	var out []Bundle
	s.read(func(st *state) { out = append([]Bundle{}, st.Exports...) })
	sort.Slice(out, func(i, j int) bool { return out[i].Sequence > out[j].Sequence })
	return out
}

// Imports lists import history, newest first.
func (s *Store) Imports() []ImportRecord {
	var out []ImportRecord
	s.read(func(st *state) { out = append([]ImportRecord{}, st.Imports...) })
	sort.Slice(out, func(i, j int) bool { return out[i].ImportedAt.After(out[j].ImportedAt) })
	return out
}

// Jobs lists recent jobs, newest first.
func (s *Store) Jobs() []Job {
	var out []Job
	s.read(func(st *state) { out = append([]Job{}, st.Jobs...) })
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out
}

// Job finds a job.
func (s *Store) Job(id string) (Job, bool) {
	for _, j := range s.Jobs() {
		if j.ID == id {
			return j, true
		}
	}
	return Job{}, false
}

// SaveJob upserts a job, keeping the latest 50.
func (s *Store) SaveJob(j Job) error {
	return s.write(func(st *state) error {
		for i, cur := range st.Jobs {
			if cur.ID == j.ID {
				st.Jobs[i] = j
				return nil
			}
		}
		st.Jobs = append(st.Jobs, j)
		if len(st.Jobs) > 50 {
			st.Jobs = st.Jobs[len(st.Jobs)-50:]
		}
		return nil
	})
}

// DeltaAll is the delta chain of exports that carry everything.
const DeltaAll = "all"

func (s *Store) deltaPath(key string) string {
	return filepath.Join(s.dir, "deltas", key+".json")
}

// Delta returns the blobs already exported on a chain (hash -> bundle id).
func (s *Store) Delta(key string) (map[string]string, error) {
	out := map[string]string{}
	data, err := os.ReadFile(s.deltaPath(key))
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("parse delta %s: %w", key, err)
	}
	return out, nil
}

func (s *Store) writeDelta(key string, set map[string]string) error {
	p := s.deltaPath(key)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(set)
	if err != nil {
		return err
	}
	if err := os.WriteFile(p+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// ResetDelta forgets which blobs a chain exported, so its next export is
// full. An empty key resets every chain.
func (s *Store) ResetDelta(key string) error {
	if key == "" {
		return os.RemoveAll(filepath.Join(s.dir, "deltas"))
	}
	err := os.Remove(s.deltaPath(key))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Profiles lists saved export profiles.
func (s *Store) Profiles() []Profile {
	var out []Profile
	s.read(func(st *state) { out = append([]Profile{}, st.Profiles...) })
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Profile finds one by name.
func (s *Store) Profile(name string) (Profile, error) {
	for _, p := range s.Profiles() {
		if p.Name == name {
			return p, nil
		}
	}
	return Profile{}, ErrProfileNotFound
}

// PutProfile creates or updates an export profile.
func (s *Store) PutProfile(p Profile, create bool) (Profile, error) {
	if err := p.Validate(); err != nil {
		return p, err
	}
	err := s.write(func(st *state) error {
		now := time.Now().UTC()
		for i, cur := range st.Profiles {
			if cur.Name == p.Name {
				if create {
					return ErrProfileExists
				}
				p.CreatedAt, p.UpdatedAt = cur.CreatedAt, now
				st.Profiles[i] = p
				return nil
			}
		}
		if !create {
			return ErrProfileNotFound
		}
		p.CreatedAt, p.UpdatedAt = now, now
		st.Profiles = append(st.Profiles, p)
		return nil
	})
	return p, err
}

// DeleteProfile removes a profile and its delta set.
func (s *Store) DeleteProfile(name string) error {
	err := s.write(func(st *state) error {
		for i, cur := range st.Profiles {
			if cur.Name == name {
				st.Profiles = append(st.Profiles[:i], st.Profiles[i+1:]...)
				return nil
			}
		}
		return ErrProfileNotFound
	})
	if err != nil {
		return err
	}
	return s.ResetDelta(ProfileDeltaKey(name))
}
