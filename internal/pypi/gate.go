package pypi

import (
	"context"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"

	"ladon/internal/remote"
)

// ErrBlocked means the vulnerability policy refuses the file.
var ErrBlocked = errors.New("blocked by vulnerability policy")

// BlockedError explains a refusal. Pending is set when there is no
// verdict yet (scan unavailable) rather than a finding.
type BlockedError struct {
	Reason  string
	Pending bool
}

func (e *BlockedError) Error() string { return e.Reason }

// Is makes errors.Is(err, ErrBlocked) true.
func (e *BlockedError) Is(target error) bool { return target == ErrBlocked }

// Gate decides which versions of a project may be listed, fetched and kept.
type Gate interface {
	// Applies reports whether the remote is gated.
	Applies(cfg remote.Config) bool
	// Review returns the refused versions among versions, with the
	// reason. An error means no verdict could be reached.
	Review(ctx context.Context, cfg remote.Config, project string, versions []string) (map[string]string, error)
	// Refused is told when a client asked for a refused file, so that
	// the fixed version can be made available.
	Refused(cfg remote.Config, project, filename, reason string)
}

// SetGate installs the vulnerability gate.
func (p *Proxy) SetGate(g Gate) { p.gate = g }

func (p *Proxy) gated(cfg remote.Config) bool {
	return p.gate != nil && p.gate.Applies(cfg)
}

// Versions returns the distinct versions an index lists, in order.
func Versions(idx *ProjectIndex) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range idx.Links {
		if v := VersionOf(l.Filename); v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return CompareVersions(out[i], out[j]) < 0 })
	return out
}

// CachedIndex returns the stored index of a project, if any.
func (p *Proxy) CachedIndex(cfg remote.Config, project string) (*ProjectIndex, bool) {
	return p.readIndex(cfg, Normalize(project))
}

// RemoveFile forgets a cached distribution file; its blob is reclaimed
// by garbage collection.
func (p *Proxy) RemoveFile(cfg remote.Config, project, filename string) bool {
	return os.Remove(p.fileMetaPath(cfg, Normalize(project), filename)) == nil
}

// CompareVersions orders two versions the way PEP 440 does for the
// common shapes: epoch, release segment, then dev < pre (a, b, rc) <
// final < post.
func CompareVersions(a, b string) int {
	pa, pb := parseVersion(a), parseVersion(b)
	if pa.epoch != pb.epoch {
		return cmpInt(pa.epoch, pb.epoch)
	}
	for i := 0; i < len(pa.release) || i < len(pb.release); i++ {
		var x, y int
		if i < len(pa.release) {
			x = pa.release[i]
		}
		if i < len(pb.release) {
			y = pb.release[i]
		}
		if x != y {
			return cmpInt(x, y)
		}
	}
	if pa.phase != pb.phase {
		return cmpInt(pa.phase, pb.phase)
	}
	return cmpInt(pa.num, pb.num)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

type pep440 struct {
	epoch   int
	release []int
	// phase: 0 dev, 1 alpha, 2 beta, 3 rc, 4 final, 5 post.
	phase int
	num   int
}

func parseVersion(v string) pep440 {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	if i := strings.Index(v, "+"); i >= 0 {
		v = v[:i] // local version label
	}
	out := pep440{phase: 4}
	if e, rest, ok := strings.Cut(v, "!"); ok {
		out.epoch, _ = strconv.Atoi(e)
		v = rest
	}
	i := 0
	for i < len(v) && (v[i] == '.' || (v[i] >= '0' && v[i] <= '9')) {
		i++
	}
	for _, seg := range strings.Split(strings.Trim(v[:i], "."), ".") {
		n, _ := strconv.Atoi(seg)
		out.release = append(out.release, n)
	}
	tail := strings.TrimLeft(v[i:], ".-_")
	phases := []struct {
		tag   string
		phase int
	}{{"dev", 0}, {"alpha", 1}, {"a", 1}, {"beta", 2}, {"b", 2}, {"rc", 3}, {"c", 3}, {"preview", 3}, {"pre", 3}, {"post", 5}, {"rev", 5}, {"r", 5}}
	for _, p := range phases {
		if strings.HasPrefix(tail, p.tag) {
			out.phase = p.phase
			digits := strings.TrimLeft(tail[len(p.tag):], ".-_")
			j := 0
			for j < len(digits) && digits[j] >= '0' && digits[j] <= '9' {
				j++
			}
			out.num, _ = strconv.Atoi(digits[:j])
			break
		}
	}
	return out
}
