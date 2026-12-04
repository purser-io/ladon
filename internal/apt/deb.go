// Package apt implements hosted Debian/Ubuntu package repositories and
// pull-through caching of upstream APT archives.
package apt

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

// Control is the parsed control file of a .deb.
type Control struct {
	Fields  []string          // field names in original order
	Values  map[string]string // field name -> value (may contain newlines)
	Package string
	Version string
	Arch    string
}

// ErrNotDeb is returned when the input is not an ar archive.
var ErrNotDeb = errors.New("not a .deb file")

// ParseDeb reads the control file out of a .deb (ar archive).
func ParseDeb(r io.Reader) (*Control, error) {
	br := bufio.NewReader(r)
	magic := make([]byte, 8)
	if _, err := io.ReadFull(br, magic); err != nil || string(magic) != "!<arch>\n" {
		return nil, ErrNotDeb
	}
	for {
		hdr := make([]byte, 60)
		if _, err := io.ReadFull(br, hdr); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, errors.New("no control.tar member found")
			}
			return nil, err
		}
		name := strings.TrimSpace(string(hdr[0:16]))
		name = strings.TrimSuffix(name, "/")
		size, err := strconv.ParseInt(strings.TrimSpace(string(hdr[48:58])), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("bad ar header: %w", err)
		}
		member := io.LimitReader(br, size)
		if strings.HasPrefix(name, "control.tar") {
			c, err := parseControlTar(name, member)
			if err != nil {
				return nil, err
			}
			return c, nil
		}
		if _, err := io.Copy(io.Discard, member); err != nil {
			return nil, err
		}
		if size%2 == 1 { // ar pads members to even sizes
			br.ReadByte()
		}
	}
}

func parseControlTar(name string, r io.Reader) (*Control, error) {
	var tr io.Reader
	switch {
	case strings.HasSuffix(name, ".gz"):
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("control.tar.gz: %w", err)
		}
		defer gz.Close()
		tr = gz
	case strings.HasSuffix(name, ".xz"):
		xr, err := xz.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("control.tar.xz: %w", err)
		}
		tr = xr
	case strings.HasSuffix(name, ".zst"):
		zr, err := zstd.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("control.tar.zst: %w", err)
		}
		defer zr.Close()
		tr = zr
	case name == "control.tar":
		tr = r
	default:
		return nil, fmt.Errorf("unsupported control archive %q", name)
	}
	t := tar.NewReader(tr)
	for {
		h, err := t.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, errors.New("control file missing from control.tar")
			}
			return nil, err
		}
		if strings.TrimPrefix(h.Name, "./") == "control" {
			data, err := io.ReadAll(io.LimitReader(t, 1<<20))
			if err != nil {
				return nil, err
			}
			return ParseControl(data)
		}
	}
}

// ParseControl parses an RFC 822 style control paragraph.
func ParseControl(data []byte) (*Control, error) {
	c := &Control{Values: map[string]string{}}
	var last string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			if len(c.Fields) > 0 {
				break
			}
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if last != "" {
				c.Values[last] += "\n" + line
			}
			continue
		}
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			return nil, fmt.Errorf("malformed control line %q", line)
		}
		key := line[:i]
		val := strings.TrimSpace(line[i+1:])
		if _, dup := c.Values[key]; !dup {
			c.Fields = append(c.Fields, key)
		}
		c.Values[key] = val
		last = key
	}
	c.Package = c.Values["Package"]
	c.Version = c.Values["Version"]
	c.Arch = c.Values["Architecture"]
	if c.Package == "" || c.Version == "" || c.Arch == "" {
		return nil, errors.New("control file lacks Package, Version or Architecture")
	}
	return c, nil
}

// String renders the paragraph in field order, excluding the given keys.
func (c *Control) String(exclude ...string) string {
	skip := map[string]bool{}
	for _, k := range exclude {
		skip[k] = true
	}
	var b strings.Builder
	for _, k := range c.Fields {
		if skip[k] {
			continue
		}
		fmt.Fprintf(&b, "%s: %s\n", k, c.Values[k])
	}
	return b.String()
}

// ErrTooLarge is returned by ExtractDeb when the unpacked size passes the cap.
var ErrTooLarge = errors.New("unpacked package exceeds the size limit")

// ExtractDeb unpacks the regular files of a .deb's data archive under
// dest and returns the bytes written. Links, devices and paths that
// would leave dest are skipped; unpacking stops with ErrTooLarge once
// more than maxBytes were written.
func ExtractDeb(r io.Reader, dest string, maxBytes int64) (int64, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	magic := make([]byte, 8)
	if _, err := io.ReadFull(br, magic); err != nil || string(magic) != "!<arch>\n" {
		return 0, ErrNotDeb
	}
	for {
		hdr := make([]byte, 60)
		if _, err := io.ReadFull(br, hdr); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, errors.New("no data.tar member found")
			}
			return 0, err
		}
		name := strings.TrimSuffix(strings.TrimSpace(string(hdr[0:16])), "/")
		size, err := strconv.ParseInt(strings.TrimSpace(string(hdr[48:58])), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("bad ar header: %w", err)
		}
		member := io.LimitReader(br, size)
		if !strings.HasPrefix(name, "data.tar") {
			if _, err := io.Copy(io.Discard, member); err != nil {
				return 0, err
			}
			if size%2 == 1 {
				br.ReadByte()
			}
			continue
		}
		var tr io.Reader
		switch {
		case strings.HasSuffix(name, ".gz"):
			gz, err := gzip.NewReader(member)
			if err != nil {
				return 0, fmt.Errorf("%s: %w", name, err)
			}
			defer gz.Close()
			tr = gz
		case strings.HasSuffix(name, ".xz"):
			xr, err := xz.NewReader(member)
			if err != nil {
				return 0, fmt.Errorf("%s: %w", name, err)
			}
			tr = xr
		case strings.HasSuffix(name, ".zst"):
			zr, err := zstd.NewReader(member)
			if err != nil {
				return 0, fmt.Errorf("%s: %w", name, err)
			}
			defer zr.Close()
			tr = zr
		case name == "data.tar":
			tr = member
		default:
			return 0, fmt.Errorf("unsupported data archive %q", name)
		}
		return untarFiles(tar.NewReader(tr), dest, maxBytes)
	}
}

func untarFiles(t *tar.Reader, dest string, maxBytes int64) (int64, error) {
	var written int64
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			return written, nil
		}
		if err != nil {
			return written, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		clean := path.Clean("/" + h.Name)
		if clean == "/" {
			continue
		}
		target := filepath.Join(dest, filepath.FromSlash(clean))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return written, err
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return written, err
		}
		n, err := io.Copy(f, io.LimitReader(t, maxBytes-written+1))
		f.Close()
		written += n
		if err != nil {
			return written, err
		}
		if written > maxBytes {
			return written, ErrTooLarge
		}
	}
}
