package scan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func tree(t *testing.T) (string, []Root) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "etc")
	write(t, filepath.Join(dir, "hosts"), "127.0.0.1 localhost\n")
	write(t, filepath.Join(dir, "ssh", "sshd_config"), "PermitRootLogin no\n")
	write(t, filepath.Join(dir, "ssh", "notes.swp"), "x")
	write(t, filepath.Join(dir, "cache", "blob"), "y")
	roots, err := Roots([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	return dir, roots
}

func TestHashReader(t *testing.T) {
	big := bytes.Repeat([]byte("fimwatch"), 100_000) // larger than the buffer
	got, n, err := HashReader(bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(big)
	if got != hex.EncodeToString(h[:]) || n != int64(len(big)) {
		t.Errorf("HashReader = %s, %d", got, n)
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestHashReaderError(t *testing.T) {
	if _, _, err := HashReader(failReader{}); err == nil {
		t.Error("expected the read error")
	}
	if _, _, err := HashFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("expected an error for a missing file")
	}
}

func TestScan(t *testing.T) {
	_, roots := tree(t)
	m, _ := NewMatcher([]string{"*.swp", "cache"})
	snap := Scan(roots, Options{Exclude: m})
	if len(snap.Errors) != 0 {
		t.Fatalf("errors: %v", snap.Errors)
	}
	want := []string{"etc", "etc/hosts", "etc/ssh", "etc/ssh/sshd_config"}
	var got []string
	for _, e := range snap.Sorted() {
		got = append(got, e.Path)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("paths = %v, want %v", got, want)
	}
	h := snap.Entries["etc/hosts"]
	if h.Type != File || h.Hash != sum("127.0.0.1 localhost\n") || h.Size != 20 {
		t.Errorf("hosts entry = %+v", h)
	}
	if snap.Entries["etc/ssh"].Type != Dir || snap.Entries["etc/ssh"].Hash != "" {
		t.Errorf("ssh entry = %+v", snap.Entries["etc/ssh"])
	}
	st := snap.Stats
	if st.Files != 2 || st.Dirs != 2 || st.Excluded != 2 || st.Hashed != 2 || st.Reused != 0 || st.Bytes != 39 {
		t.Errorf("stats = %+v", st)
	}
	if st.Entries() != 4 {
		t.Errorf("Entries() = %d", st.Entries())
	}
}

func TestPrefilterReusesDigests(t *testing.T) {
	dir, roots := tree(t)
	first := Scan(roots, Options{})
	second := Scan(roots, Options{Prev: first.Entries})
	if second.Stats.Hashed != 0 || second.Stats.Reused != first.Stats.Files {
		t.Fatalf("second scan stats = %+v", second.Stats)
	}
	// Same size, new content, new mtime: the prefilter must notice.
	p := filepath.Join(dir, "hosts")
	write(t, p, "10.0.0.1 localhost\n\n")
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(p, later, later); err != nil {
		t.Fatal(err)
	}
	third := Scan(roots, Options{Prev: second.Entries})
	if third.Stats.Hashed != 1 || third.Entries["etc/hosts"].Hash != sum("10.0.0.1 localhost\n\n") {
		t.Errorf("third scan: %+v %+v", third.Stats, third.Entries["etc/hosts"])
	}
}

func TestPrefilterMissesRestoredMtime(t *testing.T) {
	// Documented trade-off: content changed with size and mtime restored is
	// only caught by a full rehash (no Prev).
	dir, roots := tree(t)
	p := filepath.Join(dir, "hosts")
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	first := Scan(roots, Options{})
	write(t, p, "127.0.0.9 localhost\n")
	if err := os.Chtimes(p, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	fast := Scan(roots, Options{Prev: first.Entries})
	if fast.Entries["etc/hosts"].Hash != first.Entries["etc/hosts"].Hash {
		t.Skip("file system did not keep the restored mtime")
	}
	full := Scan(roots, Options{})
	if full.Entries["etc/hosts"].Hash == first.Entries["etc/hosts"].Hash {
		t.Error("full scan missed the content change")
	}
}

func TestSymlinkNotFollowed(t *testing.T) {
	dir, roots := tree(t)
	outside := filepath.Join(t.TempDir(), "outside")
	write(t, filepath.Join(outside, "secret"), "do not read")
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	snap := Scan(roots, Options{})
	l, ok := snap.Entries["etc/link"]
	if !ok || l.Type != Symlink || l.Target != filepath.ToSlash(outside) || l.Hash != "" {
		t.Fatalf("link entry = %+v", l)
	}
	if _, ok := snap.Entries["etc/link/secret"]; ok {
		t.Error("scan followed the symlink")
	}
	if snap.Stats.Symlinks != 1 {
		t.Errorf("stats = %+v", snap.Stats)
	}
}

func TestModeRecorded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows exposes only the read-only bit")
	}
	dir, roots := tree(t)
	p := filepath.Join(dir, "hosts")
	if err := os.Chmod(p, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	snap := Scan(roots, Options{})
	if got := snap.Entries["etc/hosts"].Perm(); got != "4755" {
		t.Errorf("Perm() = %s, want 4755", got)
	}
}

func TestModeString(t *testing.T) {
	cases := map[string]os.FileMode{
		"0640": 0o640,
		"0755": 0o755,
		"4755": 0o755 | os.ModeSetuid,
		"2750": 0o750 | os.ModeSetgid,
		"1777": 0o777 | os.ModeSticky,
	}
	for want, m := range cases {
		if got := ModeString(m); got != want {
			t.Errorf("ModeString(%v) = %s, want %s", m, got, want)
		}
	}
}

func TestRoots(t *testing.T) {
	a := filepath.Join(t.TempDir(), "conf")
	b := filepath.Join(t.TempDir(), "conf")
	for _, d := range []string{a, b} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	roots, err := Roots([]string{a, b, a})
	if err != nil {
		t.Fatal(err)
	}
	if len(roots) != 2 || roots[0].Label != "conf" || roots[1].Label != "conf-2" {
		t.Errorf("roots = %+v", roots)
	}
	if !filepath.IsAbs(roots[0].Path) {
		t.Errorf("root path %q is not absolute", roots[0].Path)
	}
	if _, err := Roots(nil); err == nil {
		t.Error("expected an error for no roots")
	}
	f := filepath.Join(a, "file")
	write(t, f, "x")
	if _, err := Roots([]string{f}); err == nil {
		t.Error("expected an error for a file root")
	}
	if _, err := Roots([]string{filepath.Join(a, "missing")}); err == nil {
		t.Error("expected an error for a missing root")
	}
}
