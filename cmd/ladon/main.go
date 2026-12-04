// Command ladon runs the Ladon artifact server (HuggingFace Hub compatible).
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"ladon/internal/config"
	"ladon/internal/server"
	"ladon/pkg/version"
)

// healthcheck returns 0 when the local server answers /health with 200.
func healthcheck() int {
	port := os.Getenv("HF_PORT")
	if port == "" {
		port = "8080"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/health")
	if err != nil {
		log.Printf("unhealthy: %v", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("unhealthy: status %d", resp.StatusCode)
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		log.SetFlags(0)
		log.Printf("%s %s", version.Name, version.Version)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		// Used as the container HEALTHCHECK: the runtime image has no shell
		// or HTTP client, so the binary probes itself.
		os.Exit(healthcheck())
	}

	cfg, err := config.FromEnv()
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}
	cfg.LogWarnings()

	handler, err := server.Build(cfg)
	if err != nil {
		log.Fatalf("startup failed: %v", err)
	}

	srv := &http.Server{
		Addr:              cfg.Addr(),
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No ReadTimeout/WriteTimeout: model files can take minutes to transfer.
	}

	go func() {
		log.Printf("%s %s listening on %s (storage: %s)", version.Name, version.Version, cfg.Addr(), cfg.StorageDir)
		if err := srv.ListenAndServe(); err != http.ErrServerClosed {
			log.Fatalf("server failed: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("forced shutdown: %v", err)
	}
	log.Println("server stopped")
}
