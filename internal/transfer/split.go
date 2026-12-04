package transfer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
)

// Part describes one bundle part file.
type Part struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// splitWriter writes a stream into size-capped part files on a sink.
type splitWriter struct {
	ctx   context.Context
	sink  Sink
	base  string
	max   int64
	cur   io.WriteCloser
	curN  int64
	curH  hash.Hash
	parts []Part
	err   error
	onNew func(part int)
}

func newSplitWriter(ctx context.Context, sink Sink, base string, max int64) *splitWriter {
	if max <= 0 {
		max = 1 << 62
	}
	return &splitWriter{ctx: ctx, sink: sink, base: base, max: max}
}

func (w *splitWriter) partName(n int) string { return fmt.Sprintf("%s.tar.part%04d", w.base, n) }

func (w *splitWriter) open() error {
	n := len(w.parts) + 1
	wc, err := w.sink.Create(w.ctx, w.partName(n))
	if err != nil {
		return err
	}
	w.cur, w.curN, w.curH = wc, 0, sha256.New()
	if w.onNew != nil {
		w.onNew(n)
	}
	return nil
}

func (w *splitWriter) closePart() error {
	if w.cur == nil {
		return nil
	}
	err := w.cur.Close()
	w.parts = append(w.parts, Part{Name: w.partName(len(w.parts) + 1), Size: w.curN, SHA256: hex.EncodeToString(w.curH.Sum(nil))})
	w.cur = nil
	return err
}

func (w *splitWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	written := 0
	for len(p) > 0 {
		if w.cur == nil {
			if err := w.open(); err != nil {
				w.err = err
				return written, err
			}
		}
		room := w.max - w.curN
		chunk := p
		if int64(len(chunk)) > room {
			chunk = p[:room]
		}
		n, err := w.cur.Write(chunk)
		w.curN += int64(n)
		w.curH.Write(chunk[:n])
		written += n
		if err != nil {
			w.err = err
			return written, err
		}
		p = p[n:]
		if w.curN >= w.max {
			if err := w.closePart(); err != nil {
				w.err = err
				return written, err
			}
		}
	}
	return written, nil
}

// Close finishes the last part and returns the part list.
func (w *splitWriter) Close() ([]Part, error) {
	if err := w.closePart(); err != nil {
		return nil, err
	}
	return w.parts, w.err
}

// verifyingReader checks a part's digest when it reaches EOF.
type verifyingReader struct {
	r    io.ReadCloser
	h    hash.Hash
	want string
	name string
}

func (v *verifyingReader) Read(p []byte) (int, error) {
	n, err := v.r.Read(p)
	v.h.Write(p[:n])
	if err == io.EOF {
		if got := hex.EncodeToString(v.h.Sum(nil)); got != v.want {
			return n, fmt.Errorf("part %s is corrupt: sha256 %s, expected %s", v.name, got[:12], v.want[:12])
		}
	}
	return n, err
}

func (v *verifyingReader) Close() error { return v.r.Close() }

// openParts returns one reader over all parts in order, verifying each.
func openParts(ctx context.Context, sink Sink, parts []Part) (io.ReadCloser, error) {
	readers := make([]io.Reader, 0, len(parts))
	closers := make([]io.Closer, 0, len(parts))
	for _, p := range parts {
		rc, err := sink.Open(ctx, p.Name)
		if err != nil {
			for _, c := range closers {
				c.Close()
			}
			return nil, fmt.Errorf("open %s: %w", p.Name, err)
		}
		vr := &verifyingReader{r: rc, h: sha256.New(), want: p.SHA256, name: p.Name}
		readers = append(readers, vr)
		closers = append(closers, vr)
	}
	return &multiReadCloser{Reader: io.MultiReader(readers...), closers: closers}, nil
}

type multiReadCloser struct {
	io.Reader
	closers []io.Closer
}

func (m *multiReadCloser) Close() error {
	for _, c := range m.closers {
		c.Close()
	}
	return nil
}
