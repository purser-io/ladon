package security

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"ladon/internal/lockfile"
)

// FileStore keeps users, groups and tokens in JSON files under a directory.
// All operations hold a single mutex, which is fine for the small account
// counts a self-hosted registry sees.
type FileStore struct {
	dir    string
	mu     sync.RWMutex
	users  map[string]*storedUser
	groups map[string]*Group
	tokens map[string]*APIToken
	// stamps records the mtime+size of each file at last load so another
	// replica's write is picked up before the next read or mutation.
	stamps map[string]string
}

func (s *FileStore) stamp(name string) string {
	st, err := os.Stat(s.path(name))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size())
}

func (s *FileStore) changed() bool {
	for _, n := range []string{"users.json", "groups.json", "tokens.json"} {
		if s.stamps[n] != s.stamp(n) {
			return true
		}
	}
	return false
}

// refresh reloads the files when another process changed them. Callers
// must not hold mu.
func (s *FileStore) refresh() {
	s.mu.RLock()
	stale := s.changed()
	s.mu.RUnlock()
	if !stale {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.changed() {
		_ = s.load()
	}
}

// write runs fn under the in-process and cross-process locks, reloading
// first so concurrent replicas never overwrite each other's changes.
func (s *FileStore) write(fn func() error) error {
	unlock, err := lockfile.Lock(filepath.Join(s.dir, ".locks", "accounts.lock"))
	if err == nil {
		defer unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.changed() {
		if err := s.load(); err != nil {
			return err
		}
	}
	return fn()
}

type storedUser struct {
	User
	PasswordHash string `json:"passwordHash"`
}

// NewFileStore loads (or initialises) the store in dir.
func NewFileStore(dir string) (*FileStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &FileStore{
		dir:    dir,
		users:  map[string]*storedUser{},
		groups: map[string]*Group{},
		tokens: map[string]*APIToken{},
		stamps: map[string]string{},
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *FileStore) path(name string) string { return filepath.Join(s.dir, name) }

func loadJSON[T any](path string, out *[]T) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}

func saveJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *FileStore) load() error {
	s.users, s.groups, s.tokens = map[string]*storedUser{}, map[string]*Group{}, map[string]*APIToken{}
	defer func() {
		for _, n := range []string{"users.json", "groups.json", "tokens.json"} {
			s.stamps[n] = s.stamp(n)
		}
	}()
	var users []storedUser
	if err := loadJSON(s.path("users.json"), &users); err != nil {
		return fmt.Errorf("load users: %w", err)
	}
	for i := range users {
		u := users[i]
		if u.ID == "" {
			u.ID = u.Username
		}
		if u.Scopes == nil {
			u.Scopes = []string{}
		}
		if u.Groups == nil {
			u.Groups = []string{}
		}
		s.users[u.ID] = &u
	}
	var groups []Group
	if err := loadJSON(s.path("groups.json"), &groups); err != nil {
		return fmt.Errorf("load groups: %w", err)
	}
	for i := range groups {
		g := groups[i]
		if g.Members == nil {
			g.Members = []string{}
		}
		if g.Permissions == nil {
			g.Permissions = []string{}
		}
		s.groups[g.Name] = &g
	}
	var tokens []APIToken
	if err := loadJSON(s.path("tokens.json"), &tokens); err != nil {
		return fmt.Errorf("load tokens: %w", err)
	}
	for i := range tokens {
		t := tokens[i]
		s.tokens[t.ID] = &t
	}
	return nil
}

func (s *FileStore) saveUsers() error {
	list := make([]storedUser, 0, len(s.users))
	for _, u := range s.users {
		list = append(list, *u)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Username < list[j].Username })
	err := saveJSON(s.path("users.json"), list)
	s.stamps["users.json"] = s.stamp("users.json")
	return err
}

func (s *FileStore) saveGroups() error {
	list := make([]Group, 0, len(s.groups))
	for _, g := range s.groups {
		list = append(list, *g)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	err := saveJSON(s.path("groups.json"), list)
	s.stamps["groups.json"] = s.stamp("groups.json")
	return err
}

func (s *FileStore) saveTokens() error {
	list := make([]APIToken, 0, len(s.tokens))
	for _, t := range s.tokens {
		list = append(list, *t)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.Before(list[j].CreatedAt) })
	err := saveJSON(s.path("tokens.json"), list)
	s.stamps["tokens.json"] = s.stamp("tokens.json")
	return err
}

func toUser(su *storedUser) *User {
	u := su.User
	u.PasswordHash = su.PasswordHash
	u.Scopes = append([]string{}, su.Scopes...)
	u.Groups = append([]string{}, su.Groups...)
	return &u
}

func fromUser(u *User) *storedUser {
	cp := *u
	cp.Scopes = append([]string{}, u.Scopes...)
	cp.Groups = append([]string{}, u.Groups...)
	return &storedUser{User: cp, PasswordHash: u.PasswordHash}
}

// GetUserByUsername implements Store.
func (s *FileStore) GetUserByUsername(_ context.Context, username string) (*User, error) {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.users {
		if u.Username == username {
			return toUser(u), nil
		}
	}
	return nil, ErrUserNotFound
}

// GetUserByID implements Store.
func (s *FileStore) GetUserByID(_ context.Context, id string) (*User, error) {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if u, ok := s.users[id]; ok {
		return toUser(u), nil
	}
	return nil, ErrUserNotFound
}

// CreateUser implements Store.
func (s *FileStore) CreateUser(_ context.Context, user *User) error {
	return s.write(func() error {
		if _, ok := s.users[user.ID]; ok {
			return ErrUserExists
		}
		for _, u := range s.users {
			if u.Username == user.Username {
				return ErrUserExists
			}
		}
		s.users[user.ID] = fromUser(user)
		return s.saveUsers()
	})
}

// UpdateUser implements Store.
func (s *FileStore) UpdateUser(_ context.Context, user *User) error {
	return s.write(func() error {
		if _, ok := s.users[user.ID]; !ok {
			return ErrUserNotFound
		}
		s.users[user.ID] = fromUser(user)
		return s.saveUsers()
	})
}

// DeleteUser implements Store.
func (s *FileStore) DeleteUser(_ context.Context, id string) error {
	return s.write(func() error {
		if _, ok := s.users[id]; !ok {
			return ErrUserNotFound
		}
		delete(s.users, id)
		return s.saveUsers()
	})
}

// ListUsers implements Store.
func (s *FileStore) ListUsers(_ context.Context) ([]*User, error) {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, toUser(u))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

// GetGroup implements Store.
func (s *FileStore) GetGroup(_ context.Context, name string) (*Group, error) {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if g, ok := s.groups[name]; ok {
		cp := *g
		cp.Members = append([]string{}, g.Members...)
		cp.Permissions = append([]string{}, g.Permissions...)
		return &cp, nil
	}
	return nil, ErrGroupNotFound
}

// CreateGroup implements Store.
func (s *FileStore) CreateGroup(_ context.Context, group *Group) error {
	return s.write(func() error {
		if _, ok := s.groups[group.Name]; ok {
			return ErrGroupExists
		}
		cp := *group
		s.groups[group.Name] = &cp
		return s.saveGroups()
	})
}

// UpdateGroup implements Store.
func (s *FileStore) UpdateGroup(_ context.Context, group *Group) error {
	return s.write(func() error {
		if _, ok := s.groups[group.Name]; !ok {
			return ErrGroupNotFound
		}
		cp := *group
		s.groups[group.Name] = &cp
		return s.saveGroups()
	})
}

// DeleteGroup implements Store.
func (s *FileStore) DeleteGroup(_ context.Context, name string) error {
	return s.write(func() error {
		if _, ok := s.groups[name]; !ok {
			return ErrGroupNotFound
		}
		delete(s.groups, name)
		return s.saveGroups()
	})
}

// ListGroups implements Store.
func (s *FileStore) ListGroups(_ context.Context) ([]*Group, error) {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Group, 0, len(s.groups))
	for _, g := range s.groups {
		cp := *g
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// GetTokenByHash implements Store.
func (s *FileStore) GetTokenByHash(_ context.Context, hash string) (*APIToken, error) {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.tokens {
		if t.Hash == hash {
			cp := *t
			return &cp, nil
		}
	}
	return nil, ErrTokenNotFound
}

// CreateToken implements Store.
func (s *FileStore) CreateToken(_ context.Context, token *APIToken) error {
	return s.write(func() error {
		cp := *token
		s.tokens[token.ID] = &cp
		return s.saveTokens()
	})
}

// UpdateToken implements Store.
func (s *FileStore) UpdateToken(_ context.Context, token *APIToken) error {
	return s.write(func() error {
		if _, ok := s.tokens[token.ID]; !ok {
			return ErrTokenNotFound
		}
		cp := *token
		s.tokens[token.ID] = &cp
		return s.saveTokens()
	})
}

// DeleteToken implements Store.
func (s *FileStore) DeleteToken(_ context.Context, id string) error {
	return s.write(func() error {
		if _, ok := s.tokens[id]; !ok {
			return ErrTokenNotFound
		}
		delete(s.tokens, id)
		return s.saveTokens()
	})
}

// ListTokens implements Store.
func (s *FileStore) ListTokens(_ context.Context, userID string) ([]*APIToken, error) {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*APIToken
	for _, t := range s.tokens {
		if t.UserID == userID {
			cp := *t
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}
