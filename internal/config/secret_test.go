package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecretEnvFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "jwt")
	if err := os.WriteFile(p, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JWT_SECRET", "from-env")
	if got := secretEnv("JWT_SECRET"); got != "from-env" {
		t.Fatalf("plain env: got %q", got)
	}
	t.Setenv("JWT_SECRET_FILE", p)
	if got := secretEnv("JWT_SECRET"); got != "from-file" {
		t.Fatalf("_FILE should win and drop the newline: got %q", got)
	}
}
