// Package server wires storage, security and HTTP routes into a handler.
package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"ladon/internal/api/aptapi"
	"ladon/internal/api/depsapi"
	"ladon/internal/api/huggingface"
	"ladon/internal/api/oidcapi"
	"ladon/internal/api/transferapi"
	v1 "ladon/internal/api/v1"
	"ladon/internal/api/vulnapi"
	"ladon/internal/apt"
	"ladon/internal/audit"
	"ladon/internal/certs"
	"ladon/internal/config"
	"ladon/internal/deps"
	"ladon/internal/files"
	"ladon/internal/gc"
	"ladon/internal/jobs"
	"ladon/internal/metrics"
	"ladon/internal/mirror"
	"ladon/internal/pypi"
	"ladon/internal/remote"
	"ladon/internal/remotesync"
	"ladon/internal/repo"
	"ladon/internal/security"
	"ladon/internal/security/oidc"
	"ladon/internal/storage"
	"ladon/internal/storage/cas"
	"ladon/internal/storage/s3"
	"ladon/internal/transfer"
	"ladon/internal/vuln"
	"ladon/internal/vulngate"
)

// Build wires storage, security and routes into one http.Handler.
func Build(cfg *config.Config) (http.Handler, error) {
	certs.SetSources(cfg.CACerts)
	if err := os.MkdirAll(cfg.StorageDir, 0o755); err != nil {
		return nil, err
	}
	blobs, err := openBlobStore(cfg)
	if err != nil {
		return nil, err
	}
	log.Printf("blob storage: %s; metadata: %s", blobs.Describe(), cfg.StorageDir)
	repos, err := repo.New(cfg.StorageDir, blobs, cfg.LFSThreshold)
	if err != nil {
		return nil, err
	}
	store, err := security.NewFileStore(cfg.StorageDir)
	if err != nil {
		return nil, err
	}
	sec, err := security.NewManager(store, security.Config{
		JWTSecret:          cfg.JWTSecret,
		JWTExpiry:          cfg.JWTExpiry,
		AllowAnonymousRead: cfg.AllowAnonymousRead,
	})
	if err != nil {
		return nil, err
	}
	created, err := sec.EnsureAdmin(context.Background(), cfg.AdminUser, cfg.AdminPassword)
	if err != nil {
		return nil, err
	}
	if created {
		log.Printf("created bootstrap admin user %q", cfg.AdminUser)
	}
	aud, err := audit.New(cfg.AuditLogDir, 10000)
	if err != nil {
		return nil, err
	}
	met := metrics.New("ladon")
	remoteStore, err := remote.NewStore(cfg.StorageDir)
	if err != nil {
		return nil, err
	}
	remotes := remote.New(remoteStore, blobs, filepath.Join(cfg.StorageDir, "remotes"), cfg.LFSThreshold)
	hf := huggingface.New(repos, remotes, sec, aud, met, cfg.PublicURL)
	admin, err := v1.New(repos, remotes, blobs, sec, aud, met, cfg.StorageDir)
	if err != nil {
		return nil, err
	}
	signer, err := apt.LoadOrCreateSigner(filepath.Join(cfg.StorageDir, "apt"), "Ladon", "apt@ladon.local")
	if err != nil {
		return nil, err
	}
	aptSvc, err := apt.New(filepath.Join(cfg.StorageDir, "apt", "repos"), blobs, signer, "Ladon")
	if err != nil {
		return nil, err
	}
	aptProxy := apt.NewProxy(remoteStore, filepath.Join(cfg.StorageDir, "remotes"), blobs)
	if cfg.StorageBackend != "s3" {
		dir := cfg.StorageDir
		aptProxy.SetSpaceCheck(func() int64 { return storage.FreeBytes(dir) })
	}
	aptHandlers := aptapi.New(aptSvc, aptProxy, remoteStore, sec, aud, met)
	admin.SetNameGuard(aptHandlers.NameTaken)
	admin.SetAPTStats(aptProxy.Stats)
	pypiProxy := pypi.NewProxy(remoteStore, filepath.Join(cfg.StorageDir, "remotes"), blobs)
	admin.SetPyPIStats(pypiProxy.Stats)
	syncer := remotesync.New(remotes, aptProxy, filepath.Join(cfg.StorageDir, "remotes"))
	syncer.SetPyPI(pypiProxy)
	admin.SetSyncer(syncer)
	aptHandlers.SetSyncStatus(func(name string) interface{} {
		st := syncer.Status(name)
		// Public summary only: progress, timing and mirror totals.
		out := map[string]interface{}{"running": st.Running, "phase": st.Phase, "done": st.Done, "total": st.Total, "nextAt": st.NextAt}
		if !st.FinishedAt.IsZero() {
			out["finishedAt"] = st.FinishedAt
		}
		if st.Error != "" {
			out["error"] = "last sync did not complete"
		}
		if st.Mirror != nil {
			out["mirror"] = map[string]interface{}{"packages": st.Mirror.Packages, "totalBytes": st.Mirror.TotalBytes, "suites": st.Mirror.Suites, "blocked": st.Mirror.Blocked}
		}
		return out
	})
	jobStore := jobs.New(200)
	fileStore := files.New(filepath.Join(cfg.StorageDir, "files"), blobs)
	depService := deps.New(repos, remotes, fileStore, pypiProxy, jobStore, filepath.Join(cfg.StorageDir, "deps"))
	mirrorService := mirror.New(repos, remotes, jobStore, cfg.StorageDir)
	depHandlers := depsapi.New(repos, remotes, depService, fileStore, pypiProxy, mirrorService, jobStore, sec, aud)
	if cfg.SyncTick > 0 {
		go syncer.RunScheduler(context.Background(), cfg.SyncTick)
	}
	// Vulnerability gate: Trivy and Grype decide what may be pulled
	// through, mirrored and kept.
	vulnDir := cfg.VulnDir
	if vulnDir == "" {
		vulnDir = filepath.Join(cfg.StorageDir, "vuln")
	}
	initial := vuln.DefaultPolicy()
	if cfg.VulnGateInitiallyOff {
		initial.Enabled = false
	}
	policies, err := vuln.NewPolicyStoreWith(vulnDir, initial)
	if err != nil {
		return nil, err
	}
	vulnEngine := vuln.NewEngine(vulnDir, policies,
		vuln.NewTrivy(cfg.TrivyPath, filepath.Join(vulnDir, "trivy")),
		vuln.NewGrype(cfg.GrypePath, filepath.Join(vulnDir, "grype")))
	gate := vulngate.New(vulnEngine, vulnDir, remoteStore, aptProxy, pypiProxy)
	aptProxy.SetGate(gate)
	aptSvc.SetUploadCheck(gate.ReviewUpload)
	gate.SetHosted(aptSvc)
	pypiProxy.SetGate(gate)
	vulnHandlers := vulnapi.New(gate, sec, aud)
	go gate.RunScheduler(context.Background(), 10*time.Minute)
	transferStore, err := transfer.NewStore(filepath.Join(cfg.StorageDir, "transfer"))
	if err != nil {
		return nil, err
	}
	transferMgr := transfer.New(transferStore, blobs, repos, remotes, aptSvc, aptProxy, cfg.StorageDir, cfg.ExportSplitBytes)
	transferMgr.SetDatabases(gate)
	transferHandlers := transferapi.New(transferMgr, sec, aud)
	oidcStore, err := oidc.NewStore(cfg.StorageDir)
	if err != nil {
		return nil, err
	}
	sso := oidcapi.New(oidcStore, sec, aud, cfg.PublicURL)
	hf.SetLoginGuard(sso.PasswordLoginAllowed)
	collector := gc.New(blobs, cfg.StorageDir)
	admin.SetGC(collector, cfg.GCGrace, cfg.GCInterval)
	if cfg.GCInterval > 0 {
		go func() {
			t := time.NewTicker(cfg.GCInterval)
			defer t.Stop()
			for range t.C {
				rep, err := collector.Collect(context.Background(), gc.Options{Grace: cfg.GCGrace})
				switch {
				case err == nil:
					log.Printf("gc: removed %d blobs (%d bytes), %d referenced, %d skipped as recent", rep.Removed, rep.BytesFreed, rep.Referenced, rep.SkippedRecent)
				case errors.Is(err, gc.ErrRunning):
					log.Printf("gc: skipped, another replica is collecting")
				default:
					log.Printf("gc: %v", err)
				}
			}
		}()
		log.Printf("gc: scheduled every %s with %s grace", cfg.GCInterval, cfg.GCGrace)
	}

	router := mux.NewRouter()
	router.Use(recoverMiddleware, met.Middleware, sec.Middleware)

	router.HandleFunc("/health", admin.Health).Methods(http.MethodGet)
	router.HandleFunc("/healthz", admin.Health).Methods(http.MethodGet)
	router.Handle("/metrics", met.Handler()).Methods(http.MethodGet)
	// Settings live under /api/settings and /v1/settings only: a root
	// /settings route would shadow the web UI's Settings page.
	admin.RegisterBrandingRoutes(router, "/api/branding")
	sso.RegisterPublicRoutes(router)

	apiRouter := router.PathPrefix("/api").Subrouter()
	admin.RegisterRoutes(apiRouter)
	aptHandlers.RegisterAdminRoutes(apiRouter)
	transferHandlers.RegisterRoutes(apiRouter)
	vulnHandlers.RegisterRoutes(apiRouter)
	sso.RegisterAdminRoutes(apiRouter)
	depHandlers.RegisterAPIRoutes(apiRouter)
	hf.RegisterAPIRoutes(apiRouter)

	v1Router := router.PathPrefix("/v1").Subrouter()
	admin.RegisterRoutes(v1Router)
	aptHandlers.RegisterAdminRoutes(v1Router)
	transferHandlers.RegisterRoutes(v1Router)
	vulnHandlers.RegisterRoutes(v1Router)
	sso.RegisterAdminRoutes(v1Router)
	depHandlers.RegisterAPIRoutes(v1Router)

	aptHandlers.RegisterRoutes(router)
	depHandlers.RegisterRootRoutes(router)

	hf.RegisterRemoteRoutes(router)
	hf.RegisterRootRoutes(router)

	if cfg.StaticDir != "" {
		if _, err := os.Stat(filepath.Join(cfg.StaticDir, "index.html")); err != nil {
			log.Printf("WARNING: HF_STATIC_DIR=%s has no index.html; UI will not be served", cfg.StaticDir)
		} else {
			router.PathPrefix("/").Handler(spaHandler(cfg.StaticDir))
			log.Printf("serving web UI from %s", cfg.StaticDir)
		}
	}

	return cors(cfg.CORSAllowOrigin, router), nil
}

// openBlobStore builds the configured blob backend.
func openBlobStore(cfg *config.Config) (storage.Storage, error) {
	switch cfg.StorageBackend {
	case "s3":
		return s3.New(context.Background(), s3.Config{
			Endpoint: cfg.S3Endpoint, Region: cfg.S3Region, Bucket: cfg.S3Bucket, Prefix: cfg.S3Prefix,
			AccessKey: cfg.S3AccessKey, SecretKey: cfg.S3SecretKey, SessionToken: cfg.S3SessionToken,
			UseSSL: cfg.S3UseSSL, PathStyle: cfg.S3PathStyle,
			CacheDir: cfg.S3CacheDir, MaxCacheBytes: cfg.S3CacheMaxBytes, CacheReads: cfg.S3CacheReads,
		})
	case "nfs":
		if err := checkMountedDir(cfg.StorageDir, cfg.RequireMount); err != nil {
			return nil, err
		}
		fallthrough
	default:
		return cas.New(filepath.Join(cfg.StorageDir, "cas"))
	}
}

// checkMountedDir verifies the data directory is usable as a network
// volume: writable, optionally a mount point, and warns when hard links
// are unsupported (files are then copied into repository trees).
func checkMountedDir(dir string, requireMount bool) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("storage dir %s: %w", dir, err)
	}
	if requireMount && !isMountPoint(dir) {
		return fmt.Errorf("storage dir %s is not a mount point (HF_STORAGE_REQUIRE_MOUNT=true)", dir)
	}
	probe := filepath.Join(dir, ".write-probe")
	if err := os.WriteFile(probe, []byte("ok"), 0o644); err != nil {
		return fmt.Errorf("storage dir %s is not writable: %w", dir, err)
	}
	if err := os.Link(probe, probe+".link"); err != nil {
		log.Printf("WARNING: %s does not support hard links; repository trees will hold copies", dir)
	}
	os.Remove(probe + ".link")
	os.Remove(probe)
	return nil
}

// recoverMiddleware turns a panicking handler into a 500 response and a log
// line instead of a dropped connection.
func recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("panic serving %s %s: %v\n%s", r.Method, r.URL.Path, rec, debug.Stack())
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"internal server error"}`))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// spaHandler serves static files, falling back to index.html for client
// side routes.
func spaHandler(dir string) http.Handler {
	fs := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := filepath.Join(dir, filepath.Clean("/"+r.URL.Path))
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			fs.ServeHTTP(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(dir, "index.html"))
	})
}

// cors adds permissive-by-config CORS headers and answers preflight requests.
func cors(allowOrigin string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := allowOrigin
		if origin != "*" && r.Header.Get("Origin") != "" {
			allowed := false
			for _, o := range strings.Split(allowOrigin, ",") {
				if strings.TrimSpace(o) == r.Header.Get("Origin") {
					allowed = true
				}
			}
			if allowed {
				origin = r.Header.Get("Origin")
			} else {
				origin = ""
			}
		}
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With, Range")
			w.Header().Set("Access-Control-Expose-Headers", "ETag, X-Repo-Commit, X-Linked-Etag, X-Linked-Size, Content-Length, Content-Disposition")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
