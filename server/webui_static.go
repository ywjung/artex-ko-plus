package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

// staticSite serves an exported web UI (Next.js static export) from a read-only
// file system. It adds what a plain file server leaves out for embedded files,
// which carry no modification time: an ETag so browsers can revalidate, a cache
// policy, and gzip for text assets.
type staticSite struct {
	root fs.FS
	meta sync.Map // file name -> *staticMeta
}

// staticMeta is computed once per file; the file system never changes while the
// process runs.
type staticMeta struct {
	etag string
	gz   []byte // nil when the file is not worth compressing
	csp  string // pages only
}

// Smaller files do not repay the gzip header and the extra cache entry.
const staticGzipMinSize = 1024

var staticCompressible = map[string]bool{
	".html": true, ".js": true, ".css": true, ".json": true, ".md": true,
	".svg": true, ".txt": true, ".map": true, ".xml": true,
}

func newStaticSite(root fs.FS) *staticSite { return &staticSite{root: root} }

// ServeHTTP resolves a request path the way the export lays files out: the exact
// file, then the route's index.html, then <route>.html. An unknown route falls
// back to index.html so client-side routing can handle it, but an unknown file
// (a path with an extension) is a 404 instead of an HTML page with status 200.
func (s *staticSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if p == "" {
		p = "index.html"
	}
	for _, name := range []string{p, p + "/index.html", p + ".html"} {
		if s.serve(w, r, name) {
			return
		}
	}
	if ext := path.Ext(p); ext != "" && ext != ".html" {
		http.NotFound(w, r)
		return
	}
	if !s.serve(w, r, "index.html") {
		http.NotFound(w, r)
	}
}

// serve writes the named file and reports whether it exists as a regular file.
func (s *staticSite) serve(w http.ResponseWriter, r *http.Request, name string) bool {
	f, err := s.root.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		return false
	}
	meta, err := s.metaFor(name)
	if err != nil {
		return false
	}

	ext := strings.ToLower(path.Ext(name))
	h := w.Header()
	if ctype := mime.TypeByExtension(ext); ctype != "" {
		h.Set("Content-Type", ctype)
	}
	h.Set("Cache-Control", staticCachePolicy(name))
	if meta.csp != "" {
		h.Set("Content-Security-Policy", meta.csp)
	}
	if staticCompressible[ext] {
		h.Add("Vary", "Accept-Encoding")
	}

	// A byte range refers to the uncompressed file, so ranges are served plain.
	if meta.gz != nil && r.Header.Get("Range") == "" && acceptsGzip(r) {
		h.Set("Content-Encoding", "gzip")
		h.Set("ETag", `"`+meta.etag+`-gz"`)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(meta.gz))
		return true
	}
	h.Set("ETag", `"`+meta.etag+`"`)
	if seeker, ok := f.(io.ReadSeeker); ok {
		http.ServeContent(w, r, "", time.Time{}, seeker)
		return true
	}
	body, err := io.ReadAll(f)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return true
	}
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
	return true
}

func (s *staticSite) metaFor(name string) (*staticMeta, error) {
	if cached, ok := s.meta.Load(name); ok {
		return cached.(*staticMeta), nil
	}
	body, err := fs.ReadFile(s.root, name)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	meta := &staticMeta{etag: hex.EncodeToString(sum[:8])}
	ext := strings.ToLower(path.Ext(name))
	if ext == ".html" {
		meta.csp = pageCSP(body)
	}
	if staticCompressible[ext] && len(body) >= staticGzipMinSize {
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if _, err := zw.Write(body); err == nil && zw.Close() == nil && buf.Len() < len(body) {
			meta.gz = buf.Bytes()
		}
	}
	actual, _ := s.meta.LoadOrStore(name, meta)
	return actual.(*staticMeta), nil
}

// staticCachePolicy: Next names everything under _next/static by content hash,
// so those files never change and can be cached for good. Every other file keeps
// its name across builds (pages, guides, images) and must be revalidated, which
// the ETag makes a cheap 304.
func staticCachePolicy(name string) string {
	if strings.HasPrefix(name, "_next/static/") {
		return "public, max-age=31536000, immutable"
	}
	return "no-cache"
}

func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		coding, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
			continue
		}
		q := strings.TrimSpace(params)
		return q != "q=0" && q != "q=0.0" && q != "q=0.00" && q != "q=0.000"
	}
	return false
}
