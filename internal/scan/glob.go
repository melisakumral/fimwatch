// Package scan walks directory trees and records a fingerprint for every
// entry: its type, size, permission bits, modification time and, for
// regular files, a streamed SHA-256 digest.
package scan

import (
	"fmt"
	"path"
	"strings"
)

// Matcher decides whether a path relative to a scan root is excluded.
//
// Patterns use "/" as the separator and the syntax of path.Match, plus
// "**", which matches zero or more path elements. A pattern without a "/"
// matches a single element at any depth ("*.swp", "cache"); a pattern with
// a "/" is anchored at the root ("var/log/**", "ssl/private/*.key").
// Excluding a directory excludes everything below it.
type Matcher struct {
	raw   []string
	parts [][]string
}

// NewMatcher compiles the patterns. Empty patterns are ignored.
func NewMatcher(patterns []string) (*Matcher, error) {
	m := &Matcher{}
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		p = strings.Trim(p, "/")
		if p == "" {
			continue
		}
		parts := strings.Split(p, "/")
		for _, part := range parts {
			if part == "**" {
				continue
			}
			if _, err := path.Match(part, ""); err != nil {
				return nil, fmt.Errorf("exclude pattern %q: %w", p, err)
			}
		}
		if len(parts) == 1 && parts[0] != "**" {
			parts = []string{"**", parts[0]}
		}
		m.raw = append(m.raw, p)
		m.parts = append(m.parts, parts)
	}
	return m, nil
}

// Patterns returns the compiled patterns in their normalised form.
func (m *Matcher) Patterns() []string {
	if m == nil {
		return nil
	}
	return append([]string(nil), m.raw...)
}

// Match reports whether rel, a slash-separated path relative to a root,
// is excluded. The root itself ("" or ".") is never excluded.
func (m *Matcher) Match(rel string) bool {
	if m == nil || rel == "" || rel == "." {
		return false
	}
	name := strings.Split(strings.Trim(rel, "/"), "/")
	for _, p := range m.parts {
		if matchParts(p, name) {
			return true
		}
	}
	return false
}

func matchParts(pat, name []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			pat = pat[1:]
			if len(pat) == 0 {
				return true
			}
			for i := 0; i <= len(name); i++ {
				if matchParts(pat, name[i:]) {
					return true
				}
			}
			return false
		}
		if len(name) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], name[0]); !ok {
			return false
		}
		pat, name = pat[1:], name[1:]
	}
	return len(name) == 0
}
