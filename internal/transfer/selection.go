package transfer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// Profile errors.
var (
	ErrProfileNotFound = errors.New("export profile not found")
	ErrProfileExists   = errors.New("export profile already exists")
)

// Selection picks whole sources for an export. Each list holds names
// (repository ids for repositories); "*" selects every source of that kind
// and an empty list selects none.
type Selection struct {
	Repositories []string `json:"repositories"`
	Remotes      []string `json:"remotes"`
	AptRepos     []string `json:"aptRepos"`
	// Databases carries the vulnerability scanner databases, so that an
	// instance without internet access can keep gating what it holds.
	Databases bool `json:"databases"`
}

// Everything selects every source of every kind.
func Everything() *Selection {
	return &Selection{Repositories: []string{"*"}, Remotes: []string{"*"}, AptRepos: []string{"*"}, Databases: true}
}

func normaliseList(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		if v == "*" {
			return []string{"*"}
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Normalise trims, de-duplicates and sorts the lists.
func (s *Selection) Normalise() {
	s.Repositories = normaliseList(s.Repositories)
	s.Remotes = normaliseList(s.Remotes)
	s.AptRepos = normaliseList(s.AptRepos)
}

// Empty reports whether nothing is selected.
func (s *Selection) Empty() bool {
	return len(s.Repositories) == 0 && len(s.Remotes) == 0 && len(s.AptRepos) == 0 && !s.Databases
}

// IsEverything reports whether every kind is fully selected.
func (s *Selection) IsEverything() bool {
	all := func(l []string) bool { return len(l) == 1 && l[0] == "*" }
	return all(s.Repositories) && all(s.Remotes) && all(s.AptRepos) && s.Databases
}

// matcher returns a membership test for one list.
func matcher(list []string) func(string) bool {
	if len(list) == 1 && list[0] == "*" {
		return func(string) bool { return true }
	}
	set := map[string]bool{}
	for _, v := range list {
		set[v] = true
	}
	return func(v string) bool { return set[v] }
}

// Key identifies the selection's incremental chain: the same selection
// always continues the same chain.
func (s *Selection) Key() string {
	if s.IsEverything() {
		return DeltaAll
	}
	h := sha256.New()
	for _, l := range [][]string{s.Repositories, s.Remotes, s.AptRepos} {
		fmt.Fprintf(h, "%s\n", strings.Join(l, "\x00"))
	}
	if s.Databases {
		fmt.Fprint(h, "databases\n")
	}
	return "sel-" + hex.EncodeToString(h.Sum(nil))[:16]
}

// ProfileDeltaKey is the incremental chain of a saved profile.
func ProfileDeltaKey(name string) string { return "profile-" + name }

// Profile is a saved, named selection exported on demand. Each profile
// keeps its own incremental chain, so exporting one profile never makes
// another skip blobs.
type Profile struct {
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Destination string    `json:"destination"`
	Selection   Selection `json:"selection"`
	SplitBytes  int64     `json:"splitBytes"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// Validate normalises and checks a profile.
func (p *Profile) Validate() error {
	p.Name = strings.TrimSpace(p.Name)
	if !nameRe.MatchString(p.Name) {
		return fmt.Errorf("%w: profile name must match %s", ErrInvalid, nameRe)
	}
	if strings.TrimSpace(p.Destination) == "" {
		return fmt.Errorf("%w: profile needs a destination", ErrInvalid)
	}
	p.Selection.Normalise()
	if p.Selection.Empty() {
		return fmt.Errorf("%w: profile selects no sources", ErrInvalid)
	}
	if p.SplitBytes < 0 || (p.SplitBytes > 0 && p.SplitBytes < 1<<20) {
		return fmt.Errorf("%w: splitBytes must be at least 1 MiB", ErrInvalid)
	}
	return nil
}

// SourceInfo describes one exportable source for pickers.
type SourceInfo struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
	Mirror      bool   `json:"mirror,omitempty"`
	Offline     bool   `json:"offline,omitempty"`
}

// AvailableSources lists what can be selected, by kind.
func (m *Manager) AvailableSources() (map[string][]SourceInfo, error) {
	out := map[string][]SourceInfo{"repositories": {}, "remotes": {}, "aptRepos": {}}
	list, err := m.repos.List("")
	if err != nil {
		return nil, err
	}
	for _, meta := range list {
		out["repositories"] = append(out["repositories"], SourceInfo{Name: meta.ID, Type: string(meta.Type)})
	}
	if m.remotes != nil {
		for _, cfg := range m.remotes.Store().List() {
			out["remotes"] = append(out["remotes"], SourceInfo{Name: cfg.Name, Type: cfg.Kind(), Description: cfg.Description, Mirror: cfg.Mirror != nil, Offline: cfg.Offline})
		}
	}
	if m.apt != nil {
		repos, err := m.apt.List()
		if err != nil {
			return nil, err
		}
		for _, r := range repos {
			out["aptRepos"] = append(out["aptRepos"], SourceInfo{Name: r.Name, Type: "apt", Description: r.Description})
		}
	}
	for _, l := range out {
		sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name })
	}
	return out, nil
}

// ExtraFile is a file carried outside any repository: Path is relative
// to the provider's own directory.
type ExtraFile struct {
	Path string `json:"path"`
	Hash string `json:"hash"`
	Size int64  `json:"size"`
}

// DatabaseProvider supplies and receives the vulnerability scanner
// databases that travel in bundles.
type DatabaseProvider interface {
	// ExportFiles lists the database files: relative path -> file on disk.
	ExportFiles(ctx context.Context) (map[string]string, error)
	// ImportFiles installs database files; open returns a file's content.
	ImportFiles(ctx context.Context, files []ExtraFile, open func(hash string) (io.ReadCloser, error)) error
}

// SetDatabases installs the scanner database provider.
func (m *Manager) SetDatabases(p DatabaseProvider) { m.dbs = p }
