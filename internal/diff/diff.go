// Package diff compares two sets of fingerprints and classifies every
// difference as modified, deleted, added or a permission change.
package diff

import (
	"fmt"
	"sort"

	"github.com/melisakumral/fimwatch/internal/scan"
)

// Kind classifies a change.
type Kind string

// Change kinds, in report order.
const (
	Modified Kind = "modified"
	Deleted  Kind = "deleted"
	Added    Kind = "added"
	Perm     Kind = "perm"
)

// Kinds lists every kind in report order.
func Kinds() []Kind { return []Kind{Modified, Deleted, Added, Perm} }

func (k Kind) rank() int {
	for i, x := range Kinds() {
		if x == k {
			return i
		}
	}
	return len(Kinds())
}

// Change is one difference between the old and the new state.
type Change struct {
	Kind   Kind        `json:"kind"`
	Path   string      `json:"path"`
	Type   scan.Type   `json:"type"`
	Detail string      `json:"detail"`
	Old    *scan.Entry `json:"old,omitempty"`
	New    *scan.Entry `json:"new,omitempty"`
}

// Compare returns the changes that turn old into cur, sorted by path and
// then by kind. A file whose content and mode both changed yields two
// changes. Directory modification times are ignored: adding or removing a
// child already shows up as its own change.
func Compare(old, cur map[string]scan.Entry) []Change {
	var out []Change
	for p, o := range old {
		n, ok := cur[p]
		if !ok {
			out = append(out, Change{Kind: Deleted, Path: p, Type: o.Type, Old: &o, Detail: "was " + describe(o)})
			continue
		}
		if d, changed := content(o, n); changed {
			out = append(out, Change{Kind: Modified, Path: p, Type: n.Type, Old: &o, New: &n, Detail: d})
		}
		if o.Mode != n.Mode && o.Type == n.Type {
			out = append(out, Change{Kind: Perm, Path: p, Type: n.Type, Old: &o, New: &n,
				Detail: fmt.Sprintf("mode %s -> %s", o.Perm(), n.Perm())})
		}
	}
	for p, n := range cur {
		if _, ok := old[p]; ok {
			continue
		}
		out = append(out, Change{Kind: Added, Path: p, Type: n.Type, New: &n, Detail: "new " + describe(n)})
	}
	Sort(out)
	return out
}

// content reports whether the content of an entry changed, with a short
// human description.
func content(o, n scan.Entry) (string, bool) {
	if o.Type != n.Type {
		return fmt.Sprintf("type %s -> %s", o.Type, n.Type), true
	}
	switch n.Type {
	case scan.File:
		hashDiff := o.Hash != "" && n.Hash != "" && o.Hash != n.Hash
		if !hashDiff && o.Size == n.Size {
			return "", false
		}
		d := fmt.Sprintf("sha256 %s -> %s", short(o.Hash), short(n.Hash))
		if o.Size != n.Size {
			d += fmt.Sprintf(", size %d -> %d B", o.Size, n.Size)
		}
		return d, true
	case scan.Symlink:
		if o.Target != n.Target {
			return fmt.Sprintf("target %s -> %s", o.Target, n.Target), true
		}
	}
	return "", false
}

func describe(e scan.Entry) string {
	switch e.Type {
	case scan.File:
		return fmt.Sprintf("file, %d B, mode %s", e.Size, e.Perm())
	case scan.Symlink:
		return "symlink -> " + e.Target
	case scan.Dir:
		return "directory, mode " + e.Perm()
	}
	return string(e.Type)
}

func short(h string) string {
	if h == "" {
		return "?"
	}
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// Sort orders changes by path, then kind.
func Sort(cs []Change) {
	sort.SliceStable(cs, func(i, j int) bool {
		if cs[i].Path != cs[j].Path {
			return cs[i].Path < cs[j].Path
		}
		return cs[i].Kind.rank() < cs[j].Kind.rank()
	})
}

// Summary counts changes by kind.
type Summary struct {
	Modified int `json:"modified"`
	Deleted  int `json:"deleted"`
	Added    int `json:"added"`
	Perm     int `json:"perm"`
	Total    int `json:"total"`
}

// Summarize counts the changes.
func Summarize(cs []Change) Summary {
	var s Summary
	for _, c := range cs {
		switch c.Kind {
		case Modified:
			s.Modified++
		case Deleted:
			s.Deleted++
		case Added:
			s.Added++
		case Perm:
			s.Perm++
		}
	}
	s.Total = len(cs)
	return s
}

// String renders the summary as "4 changes: 1 modified, 1 deleted, ...".
func (s Summary) String() string {
	if s.Total == 0 {
		return "no changes"
	}
	noun := "changes"
	if s.Total == 1 {
		noun = "change"
	}
	return fmt.Sprintf("%d %s: %d modified, %d deleted, %d added, %d perm", s.Total, noun, s.Modified, s.Deleted, s.Added, s.Perm)
}
