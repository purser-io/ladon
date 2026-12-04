// Package config loads runtime configuration from environment variables.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config holds every runtime setting the server reads from the environment.
type Config struct {
	// StorageDir is the root directory for all persisted data
	// (repositories, CAS blobs, users, settings, audit log).
	StorageDir string
	// AuditLogDir is where audit.log is written. Defaults to StorageDir/audit.
	AuditLogDir string
	// StaticDir, when set, is served at / as a single page application.
	StaticDir string

	Host string
	Port int

	// PublicURL is the externally reachable base URL. It is used to build
	// absolute links (LFS upload targets, commit URLs). When empty the
	// server derives it from the incoming request.
	PublicURL string

	JWTSecret string
	JWTExpiry time.Duration
	// JWTSecretGenerated is true when no JWT_SECRET was provided and the
	// server generated a random one. Tokens then do not survive restarts.
	JWTSecretGenerated bool

	AdminUser     string
	AdminPassword string
	// AdminPasswordDefaulted is true when HF_ADMIN_PASSWORD was not provided.
	AdminPasswordDefaulted bool

	AllowAnonymousRead bool
	CORSAllowOrigin    string

	// LFSThreshold is the file size above which uploads use the LFS flow.
	LFSThreshold int64

	// StorageBackend selects where blobs live: "local" (default), "nfs"
	// (local semantics plus mount checks) or "s3". Metadata always lives
	// under StorageDir.
	StorageBackend string
	// RequireMount makes startup fail unless StorageDir is a mount point
	// (useful with nfs to catch an unmounted volume).
	RequireMount bool

	S3Endpoint      string
	S3Region        string
	S3Bucket        string
	S3Prefix        string
	S3AccessKey     string
	S3SecretKey     string
	S3SessionToken  string
	S3UseSSL        bool
	S3PathStyle     bool
	S3CacheDir      string
	S3CacheMaxBytes int64
	S3CacheReads    bool

	// GCInterval schedules automatic garbage collection; zero disables it.
	GCInterval time.Duration
	// GCGrace is the minimum blob age before collection may delete it.
	GCGrace time.Duration

	// ExportSplitBytes caps each export part file (default 2 GiB).
	ExportSplitBytes int64

	// TrivyPath and GrypePath locate the vulnerability scanners (default:
	// looked up on PATH). VulnDir holds their databases and the gate's
	// state (default <storage>/vuln); the databases need about 6 GB.
	TrivyPath string
	GrypePath string
	VulnDir   string
	// VulnGateInitiallyOff starts a new installation with the gate off
	// (HF_VULN_GATE=off). It only applies until a policy is saved.
	VulnGateInitiallyOff bool

	// SyncTick is how often scheduled remote syncs are checked (default 1m;
	// 0 disables the scheduler, "sync now" still works).
	SyncTick time.Duration

	// CACerts lists PEM files or directories with extra certificate
	// authorities trusted for outbound TLS (HF_CA_CERTS, comma or colon
	// separated). They are re-read when they change on disk.
	CACerts []string
}

const (
	defaultAdminUser     = "admin"
	defaultAdminPassword = "admin123"
)

// FromEnv builds a Config from environment variables, applying defaults.
func FromEnv() (*Config, error) {
	cfg := &Config{
		StorageDir:         getenv("HF_STORAGE_DIR", "./data"),
		StaticDir:          os.Getenv("HF_STATIC_DIR"),
		Host:               getenv("HF_HOST", "0.0.0.0"),
		PublicURL:          strings.TrimRight(os.Getenv("HF_PUBLIC_URL"), "/"),
		JWTSecret:          secretEnv("JWT_SECRET"),
		AdminUser:          getenv("HF_ADMIN_USER", defaultAdminUser),
		AdminPassword:      secretEnv("HF_ADMIN_PASSWORD"),
		AllowAnonymousRead: getenvBool("HF_ALLOW_ANONYMOUS_READ", true),
		CORSAllowOrigin:    getenv("CORS_ALLOW_ORIGIN", "*"),
		LFSThreshold:       getenvInt64("HF_LFS_THRESHOLD", 1024*1024),
		StorageBackend:     strings.ToLower(getenv("HF_STORAGE_BACKEND", "local")),
		RequireMount:       getenvBool("HF_STORAGE_REQUIRE_MOUNT", false),
		S3Endpoint:         strings.TrimPrefix(strings.TrimPrefix(os.Getenv("HF_S3_ENDPOINT"), "https://"), "http://"),
		S3Region:           getenv("HF_S3_REGION", "us-east-1"),
		S3Bucket:           os.Getenv("HF_S3_BUCKET"),
		S3Prefix:           os.Getenv("HF_S3_PREFIX"),
		S3AccessKey:        secretEnv("HF_S3_ACCESS_KEY"),
		S3SecretKey:        secretEnv("HF_S3_SECRET_KEY"),
		S3SessionToken:     secretEnv("HF_S3_SESSION_TOKEN"),
		S3UseSSL:           getenvBool("HF_S3_USE_SSL", !strings.HasPrefix(os.Getenv("HF_S3_ENDPOINT"), "http://")),
		S3PathStyle:        getenvBool("HF_S3_PATH_STYLE", os.Getenv("HF_S3_ENDPOINT") != ""),
		S3CacheDir:         os.Getenv("HF_S3_CACHE_DIR"),
		S3CacheMaxBytes:    getenvInt64("HF_S3_CACHE_MAX_BYTES", 10<<30),
		S3CacheReads:       getenvBool("HF_S3_CACHE_READS", true),
	}
	cfg.TrivyPath = os.Getenv("HF_TRIVY_PATH")
	cfg.GrypePath = os.Getenv("HF_GRYPE_PATH")
	cfg.VulnDir = os.Getenv("HF_VULN_DIR")
	cfg.VulnGateInitiallyOff = strings.EqualFold(os.Getenv("HF_VULN_GATE"), "off")
	cfg.ExportSplitBytes = getenvInt64("HF_EXPORT_SPLIT_BYTES", 2<<30)
	if cfg.ExportSplitBytes < 1<<20 {
		return nil, fmt.Errorf("HF_EXPORT_SPLIT_BYTES must be at least 1 MiB")
	}
	for _, p := range strings.FieldsFunc(os.Getenv("HF_CA_CERTS"), func(r rune) bool { return r == ',' || r == ':' }) {
		if p = strings.TrimSpace(p); p != "" {
			cfg.CACerts = append(cfg.CACerts, p)
		}
	}
	cfg.SyncTick = time.Minute
	if v := os.Getenv("HF_SYNC_TICK"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return nil, fmt.Errorf("invalid HF_SYNC_TICK %q", v)
		}
		cfg.SyncTick = d
	}
	if v := os.Getenv("HF_GC_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return nil, fmt.Errorf("invalid HF_GC_INTERVAL %q", v)
		}
		cfg.GCInterval = d
	}
	grace, err := time.ParseDuration(getenv("HF_GC_GRACE", "24h"))
	if err != nil || grace < 0 {
		return nil, fmt.Errorf("invalid HF_GC_GRACE %q", os.Getenv("HF_GC_GRACE"))
	}
	cfg.GCGrace = grace
	switch cfg.StorageBackend {
	case "local", "nfs", "s3":
	default:
		return nil, fmt.Errorf("HF_STORAGE_BACKEND must be local, nfs or s3 (got %q)", cfg.StorageBackend)
	}
	if cfg.StorageBackend == "s3" && cfg.S3Bucket == "" {
		return nil, fmt.Errorf("HF_S3_BUCKET is required when HF_STORAGE_BACKEND=s3")
	}

	port, err := strconv.Atoi(getenv("HF_PORT", "8080"))
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid HF_PORT %q", os.Getenv("HF_PORT"))
	}
	cfg.Port = port

	expiry, err := time.ParseDuration(getenv("JWT_EXPIRY", "24h"))
	if err != nil {
		return nil, fmt.Errorf("invalid JWT_EXPIRY: %w", err)
	}
	cfg.JWTExpiry = expiry

	abs, err := filepath.Abs(cfg.StorageDir)
	if err != nil {
		return nil, fmt.Errorf("resolve HF_STORAGE_DIR: %w", err)
	}
	cfg.StorageDir = abs
	cfg.AuditLogDir = getenv("AUDIT_LOG_DIR", filepath.Join(cfg.StorageDir, "audit"))
	if cfg.S3CacheDir == "" {
		cfg.S3CacheDir = filepath.Join(cfg.StorageDir, "cache")
	}

	if cfg.JWTSecret == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("generate JWT secret: %w", err)
		}
		cfg.JWTSecret = hex.EncodeToString(buf)
		cfg.JWTSecretGenerated = true
	}
	if cfg.AdminPassword == "" {
		cfg.AdminPassword = defaultAdminPassword
		cfg.AdminPasswordDefaulted = true
	}
	return cfg, nil
}

// Addr returns the listen address.
func (c *Config) Addr() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}

// LogWarnings prints startup warnings for insecure defaults.
func (c *Config) LogWarnings() {
	if c.JWTSecretGenerated {
		log.Println("WARNING: JWT_SECRET not set; generated a random secret. Sessions will not survive a restart.")
	}
	if c.AdminPasswordDefaulted {
		log.Printf("WARNING: HF_ADMIN_PASSWORD not set; the bootstrap admin password defaults to %q. Change it before exposing this server.", defaultAdminPassword)
	}
}

// secretEnv reads key from the environment, or, when <key>_FILE is set,
// from that file (Docker and Kubernetes secrets convention). A trailing
// newline is ignored. An unreadable file is fatal so a misconfigured secret
// never silently falls back to a default.
func secretEnv(key string) string {
	if path := os.Getenv(key + "_FILE"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "configuration error: %s_FILE: %v\n", key, err)
			os.Exit(1)
		}
		return strings.TrimRight(string(data), "\r\n")
	}
	return os.Getenv(key)
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getenvBool(key string, def bool) bool {
	v := strings.ToLower(os.Getenv(key))
	switch v {
	case "":
		return def
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func getenvInt64(key string, def int64) int64 {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def
	}
	return n
}
