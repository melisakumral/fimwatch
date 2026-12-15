package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"sync"
)

const bufSize = 64 << 10

var bufPool = sync.Pool{New: func() any {
	b := make([]byte, bufSize)
	return &b
}}

// HashFile streams the named file through SHA-256 with a fixed 64 KiB
// buffer, so memory use does not grow with the file size. It returns the
// hex digest and the number of bytes read.
func HashFile(name string) (string, int64, error) {
	f, err := os.Open(name) // #nosec G304 -- the path comes from the walked tree
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	return HashReader(f)
}

// HashReader streams r through SHA-256 and returns the hex digest and the
// number of bytes read.
func HashReader(r io.Reader) (string, int64, error) {
	h := sha256.New()
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	// The wrapper hides any WriterTo/ReaderFrom so the pooled buffer is used.
	n, err := io.CopyBuffer(h, struct{ io.Reader }{r}, *bp)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
