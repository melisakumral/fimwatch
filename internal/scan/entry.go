package scan

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Type is the kind of a file system entry.
type Type string

// Entry types.
const (
	File    Type = "file"
	Dir     Type = "dir"
	Symlink Type = "symlink"
	Other   Type = "other" // devices, sockets, pipes: recorded, never opened
)

// ModeMask keeps the permission bits plus setuid, setgid and sticky.
const ModeMask = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky

// Entry is the fingerprint of one file system entry.
type Entry struct {
	// Path is "<root label>/<path relative to the root>", slash separated.
	Path    string `json:"path"`
	Type    Type   `json:"type"`
	Size    int64  `json:"size"`
	Mode    uint32 `json:"mode"`  // fs.FileMode masked with ModeMask
	ModTime int64  `json:"mtime"` // Unix nanoseconds
	Hash    string `json:"sha256,omitempty"`
	Target  string `json:"target,omitempty"` // symlink target, never followed
}

// FileMode returns the recorded permission bits as an fs.FileMode.
func (e Entry) FileMode() fs.FileMode { return fs.FileMode(e.Mode) }

// Perm formats the recorded mode as octal, for example "0640" or "4755".
func (e Entry) Perm() string { return ModeString(e.FileMode()) }

// ModeString formats permission bits as four octal digits, folding the
// setuid, setgid and sticky bits into the first digit as chmod does.
func ModeString(m fs.FileMode) string {
	special := 0
	if m&fs.ModeSetuid != 0 {
		special |= 4
	}
	if m&fs.ModeSetgid != 0 {
		special |= 2
	}
	if m&fs.ModeSticky != 0 {
		special |= 1
	}
	return fmt.Sprintf("%d%03o", special, uint32(m.Perm()))
}

// Root is a directory tree to fingerprint.
type Root struct {
	Label string `json:"label"` // first element of every entry path
	Path  string `json:"path"`  // absolute, symlinks resolved
}

// Roots resolves directory arguments to absolute paths and gives each a
// unique label derived from its base name ("etc", "bin", "bin-2").
func Roots(paths []string) ([]Root, error) {
	if len(paths) == 0 {
		return nil, errors.New("no directories to watch")
	}
	seen := map[string]bool{}
	labels := map[string]int{}
	var out []Root
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		if r, err := filepath.EvalSymlinks(abs); err == nil {
			abs = r
		}
		fi, err := os.Stat(abs)
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("%s is not a directory", p)
		}
		if seen[abs] {
			continue
		}
		seen[abs] = true
		label := strings.Trim(filepath.Base(abs), `/\:`)
		if label == "" || label == "." {
			label = "root"
		}
		labels[label]++
		if n := labels[label]; n > 1 {
			label = fmt.Sprintf("%s-%d", label, n)
		}
		out = append(out, Root{Label: label, Path: abs})
	}
	return out, nil
}

// Snapshot is the result of one scan.
type Snapshot struct {
	Entries map[string]Entry
	Stats   Stats
	Errors  []string // unreadable paths; the scan continues past them
}

// Sorted returns the entries ordered by path.
func (s *Snapshot) Sorted() []Entry {
	out := make([]Entry, 0, len(s.Entries))
	for _, e := range s.Entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
