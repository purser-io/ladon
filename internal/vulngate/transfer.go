package vulngate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"ladon/internal/transfer"
)

// dbDirs are the scanner database directories under the gate's
// directory that travel in transfer bundles.
var dbDirs = []string{"trivy/cache/db", "grype/db"}

// ExportFiles implements transfer.DatabaseProvider: the databases of
// the scanners, once they exist.
func (g *Gate) ExportFiles(ctx context.Context) (map[string]string, error) {
	out := map[string]string{}
	if err := g.engine.Ready(ctx); err != nil {
		return out, nil // nothing worth carrying yet
	}
	for _, dir := range dbDirs {
		root := filepath.Join(g.dir, filepath.FromSlash(dir))
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			// Download leftovers and lock files are of no use elsewhere.
			if n := d.Name(); strings.HasSuffix(n, ".tmp") || strings.HasSuffix(n, ".lock") || n == "last_update_check" {
				return nil
			}
			rel, _ := filepath.Rel(g.dir, p)
			out[filepath.ToSlash(rel)] = p
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ImportFiles implements transfer.DatabaseProvider: it installs the
// databases a bundle carries and re-checks everything held against them.
func (g *Gate) ImportFiles(ctx context.Context, files []transfer.ExtraFile, open func(hash string) (io.ReadCloser, error)) error {
	for _, f := range files {
		rel := filepath.ToSlash(filepath.Clean(f.Path))
		ok := false
		for _, dir := range dbDirs {
			if strings.HasPrefix(rel, dir+"/") {
				ok = true
			}
		}
		if !ok || strings.Contains(rel, "..") {
			return fmt.Errorf("unexpected database path %q", f.Path)
		}
	}
	for _, f := range files {
		target := filepath.Join(g.dir, filepath.FromSlash(filepath.Clean(f.Path)))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := open(f.Hash)
		if err != nil {
			return err
		}
		tmp := target + ".import"
		w, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(w, rc)
		rc.Close()
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(tmp)
			return err
		}
		if err := os.Rename(tmp, target); err != nil {
			return err
		}
	}
	if err := g.engine.Refresh(ctx); err != nil && !errors.Is(err, context.Canceled) {
		logf("after database import: %v", err)
	}
	g.Kick()
	return nil
}
