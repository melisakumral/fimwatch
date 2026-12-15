package scan

import (
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Options tune a scan.
type Options struct {
	// Exclude skips matching paths (and everything below a matching
	// directory). Nil excludes nothing.
	Exclude *Matcher
	// Prev holds the entries of an earlier scan. A regular file whose
	// size, modification time and mode are unchanged keeps its earlier
	// digest instead of being read again. Nil hashes every file.
	Prev map[string]Entry
}

// Stats summarise a scan.
type Stats struct {
	Files       int           `json:"files"`
	Dirs        int           `json:"dirs"`
	Symlinks    int           `json:"symlinks"`
	Other       int           `json:"other"`
	Excluded    int           `json:"excluded"`
	Hashed      int           `json:"hashed"` // files read and digested
	Reused      int           `json:"reused"` // digests kept by the prefilter
	BytesHashed int64         `json:"bytes_hashed"`
	Bytes       int64         `json:"bytes"` // total size of regular files
	Errors      int           `json:"errors"`
	Duration    time.Duration `json:"duration_ns"`
}

// Entries is the number of recorded entries.
func (s Stats) Entries() int { return s.Files + s.Dirs + s.Symlinks + s.Other }

// Scan fingerprints every root. Symbolic links are recorded with their
// target and never followed. Unreadable entries are reported in
// Snapshot.Errors and do not stop the scan.
func Scan(roots []Root, opts Options) *Snapshot {
	start := time.Now()
	snap := &Snapshot{Entries: map[string]Entry{}}
	for _, r := range roots {
		scanRoot(r, opts, snap)
	}
	snap.Stats.Errors = len(snap.Errors)
	snap.Stats.Duration = time.Since(start)
	return snap
}

func scanRoot(root Root, opts Options, snap *Snapshot) {
	_ = filepath.WalkDir(root.Path, func(p string, d fs.DirEntry, err error) error {
		rel, rerr := filepath.Rel(root.Path, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if err != nil {
			snap.Errors = append(snap.Errors, displayPath(root, rel)+": "+err.Error())
			return nil
		}
		if opts.Exclude.Match(rel) {
			snap.Stats.Excluded++
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info() // Lstat semantics: links are not followed
		if err != nil {
			snap.Errors = append(snap.Errors, displayPath(root, rel)+": "+err.Error())
			return nil
		}
		e := Entry{
			Path:    displayPath(root, rel),
			Mode:    uint32(info.Mode() & ModeMask),
			ModTime: info.ModTime().UnixNano(),
		}
		switch m := info.Mode(); {
		case m.IsDir():
			e.Type = Dir
			snap.Stats.Dirs++
		case m&fs.ModeSymlink != 0:
			e.Type = Symlink
			e.Size = info.Size()
			if t, err := os.Readlink(p); err == nil {
				e.Target = filepath.ToSlash(t)
			} else {
				snap.Errors = append(snap.Errors, e.Path+": "+err.Error())
			}
			snap.Stats.Symlinks++
		case m.IsRegular():
			e.Type = File
			e.Size = info.Size()
			snap.Stats.Files++
			snap.Stats.Bytes += e.Size
			hashEntry(p, &e, opts.Prev, snap)
		default:
			e.Type = Other
			snap.Stats.Other++
		}
		snap.Entries[e.Path] = e
		return nil
	})
}

// hashEntry fills e.Hash, reusing the previous digest when the cheap
// metadata (size, mtime, mode) is unchanged.
func hashEntry(p string, e *Entry, prev map[string]Entry, snap *Snapshot) {
	if old, ok := prev[e.Path]; ok && old.Type == File && old.Hash != "" &&
		old.Size == e.Size && old.ModTime == e.ModTime && old.Mode == e.Mode {
		e.Hash = old.Hash
		snap.Stats.Reused++
		return
	}
	sum, n, err := HashFile(p)
	snap.Stats.BytesHashed += n
	if err != nil {
		snap.Errors = append(snap.Errors, e.Path+": "+err.Error())
		return
	}
	e.Hash = sum
	snap.Stats.Hashed++
}

func displayPath(root Root, rel string) string {
	if rel == "." || rel == "" {
		return root.Label
	}
	return root.Label + "/" + rel
}
