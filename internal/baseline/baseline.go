// Package baseline stores the reference fingerprints of the watched trees
// in a signed envelope, so that a baseline edited on disk is detected and
// refused instead of silently trusted.
package baseline

import (
	"time"

	"github.com/melisakumral/fimwatch/internal/scan"
)

// Format identifies the baseline payload and envelope version.
const Format = "fimwatch/baseline-v1"

// Baseline is the reference state of the watched trees.
type Baseline struct {
	Format  string       `json:"format"`
	Created time.Time    `json:"created"`
	Roots   []scan.Root  `json:"roots"`
	Exclude []string     `json:"exclude,omitempty"`
	Entries []scan.Entry `json:"entries"` // sorted by path
}

// New builds a baseline from a scan. The roots and exclude patterns are
// stored too, so a later check scans exactly the same set of paths and
// an attacker cannot widen the exclusions without breaking the signature.
func New(roots []scan.Root, exclude []string, snap *scan.Snapshot, created time.Time) *Baseline {
	return &Baseline{
		Format:  Format,
		Created: created.UTC().Truncate(time.Second),
		Roots:   roots,
		Exclude: exclude,
		Entries: snap.Sorted(),
	}
}

// Map indexes the entries by path.
func (b *Baseline) Map() map[string]scan.Entry {
	m := make(map[string]scan.Entry, len(b.Entries))
	for _, e := range b.Entries {
		m[e.Path] = e
	}
	return m
}

// Matcher compiles the stored exclude patterns.
func (b *Baseline) Matcher() (*scan.Matcher, error) { return scan.NewMatcher(b.Exclude) }

// Stats counts the baseline entries by type.
type Stats struct {
	Entries  int   `json:"entries"`
	Files    int   `json:"files"`
	Dirs     int   `json:"dirs"`
	Symlinks int   `json:"symlinks"`
	Other    int   `json:"other"`
	Bytes    int64 `json:"bytes"`
}

// Stats summarises the entries.
func (b *Baseline) Stats() Stats {
	s := Stats{Entries: len(b.Entries)}
	for _, e := range b.Entries {
		switch e.Type {
		case scan.File:
			s.Files++
			s.Bytes += e.Size
		case scan.Dir:
			s.Dirs++
		case scan.Symlink:
			s.Symlinks++
		default:
			s.Other++
		}
	}
	return s
}
