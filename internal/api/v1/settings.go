package v1

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"ladon/internal/lockfile"
)

// settingsStore persists UI configuration sections to settings.json.
type settingsStore struct {
	path  string
	mu    sync.Mutex
	data  map[string]map[string]interface{}
	stamp string
}

func (s *settingsStore) fileStamp() string {
	st, err := os.Stat(s.path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size())
}

// load merges settings.json over the defaults. Caller holds mu.
func (s *settingsStore) load() error {
	s.data = defaultSettings()
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			s.stamp = ""
			return nil
		}
		return err
	}
	var saved map[string]map[string]interface{}
	if err := json.Unmarshal(raw, &saved); err != nil {
		return err
	}
	for section, values := range saved {
		if _, ok := s.data[section]; !ok {
			s.data[section] = map[string]interface{}{}
		}
		for k, v := range values {
			s.data[section][k] = v
		}
	}
	s.stamp = s.fileStamp()
	return nil
}

func defaultSettings() map[string]map[string]interface{} {
	return map[string]map[string]interface{}{
		"general": {
			"instanceName":    "Ladon",
			"tagline":         "",
			"accentColor":     "",
			"theme":           "default",
			"backdrop":        "theme",
			"publicUrl":       "http://localhost:8080",
			"timezone":        "UTC",
			"language":        "en",
			"enableAnalytics": false,
			"enableMetrics":   true,
			"enableTelemetry": false,
			"sources": []interface{}{
				map[string]interface{}{
					"id": "huggingface", "name": "HuggingFace Hub", "url": "https://huggingface.co",
					"type": "remote", "enabled": true, "proxyCache": true,
				},
			},
		},
		"security": {
			"authProviders": []interface{}{"local"},
			"passwordPolicy": map[string]interface{}{
				"minLength": 8, "requireUppercase": false, "requireLowercase": false,
				"requireNumbers": false, "requireSpecialChars": false,
			},
			"sessionTimeout":           86400,
			"sessionInactivityTimeout": 3600,
			"enableIPWhitelist":        false,
			"allowedIPs":               []interface{}{},
			"enable2FA":                false,
			"enforce2FA":               false,
		},
		"notifications": {
			"emailEnabled":  false,
			"emailHost":     "",
			"emailPort":     587,
			"emailFrom":     "",
			"emailUseTLS":   true,
			"emailUseSSL":   false,
			"webhookURL":    "",
			"webhookSecret": "",
			"alertThresholds": map[string]interface{}{
				"diskUsage": 90, "cpuUsage": 90, "memoryUsage": 90,
			},
			"notificationRecipients": []interface{}{},
		},
	}
}

func newSettingsStore(dir string) (*settingsStore, error) {
	s := &settingsStore{path: filepath.Join(dir, "settings.json")}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *settingsStore) sections() []string { return []string{"general", "security", "notifications"} }

func (s *settingsStore) get(section string) (map[string]interface{}, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stamp != s.fileStamp() {
		_ = s.load()
	}
	v, ok := s.data[section]
	if !ok {
		return nil, false
	}
	out := make(map[string]interface{}, len(v))
	for k, val := range v {
		out[k] = val
	}
	return out, true
}

func (s *settingsStore) set(section string, values map[string]interface{}) (map[string]interface{}, error) {
	unlock, err := lockfile.Lock(filepath.Join(filepath.Dir(s.path), ".locks", "settings.lock"))
	if err == nil {
		defer unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stamp != s.fileStamp() {
		if err := s.load(); err != nil {
			return nil, err
		}
	}
	cur, ok := s.data[section]
	if !ok {
		cur = map[string]interface{}{}
		s.data[section] = cur
	}
	for k, v := range values {
		cur[k] = v
	}
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(s.path+".tmp", raw, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(s.path+".tmp", s.path); err != nil {
		return nil, err
	}
	s.stamp = s.fileStamp()
	out := make(map[string]interface{}, len(cur))
	for k, v := range cur {
		out[k] = v
	}
	return out, nil
}
