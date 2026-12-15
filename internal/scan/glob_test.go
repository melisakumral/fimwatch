package scan

import (
	"reflect"
	"testing"
)

func TestMatcher(t *testing.T) {
	m, err := NewMatcher([]string{"*.swp", "cache", "/var/log/**", "ssl/private/*.key", "  ", "a/**/z"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		rel  string
		want bool
	}{
		{"", false},
		{".", false},
		{"x.swp", true},
		{"deep/dir/x.swp", true},
		{"x.swpx", false},
		{"cache", true},
		{"srv/cache", true},
		{"srv/cache2", false},
		{"var/log", true},
		{"var/log/syslog", true},
		{"var/logs", false},
		{"ssl/private/host.key", true},
		{"ssl/private/sub/host.key", false},
		{"other/ssl/private/host.key", false},
		{"a/z", true},
		{"a/b/c/z", true},
		{"a/b/c/y", false},
	}
	for _, c := range cases {
		if got := m.Match(c.rel); got != c.want {
			t.Errorf("Match(%q) = %v, want %v", c.rel, got, c.want)
		}
	}
	want := []string{"*.swp", "cache", "var/log/**", "ssl/private/*.key", "a/**/z"}
	if got := m.Patterns(); !reflect.DeepEqual(got, want) {
		t.Errorf("Patterns() = %v, want %v", got, want)
	}
}

func TestMatcherNil(t *testing.T) {
	var m *Matcher
	if m.Match("anything") {
		t.Error("nil matcher excluded a path")
	}
	if m.Patterns() != nil {
		t.Error("nil matcher has patterns")
	}
}

func TestMatcherBadPattern(t *testing.T) {
	if _, err := NewMatcher([]string{"etc/[a"}); err == nil {
		t.Error("expected an error for an unterminated class")
	}
}

func TestMatcherDoubleStarOnly(t *testing.T) {
	m, err := NewMatcher([]string{"**"})
	if err != nil {
		t.Fatal(err)
	}
	if !m.Match("a/b") || m.Match(".") {
		t.Error("** should match every path below the root and not the root")
	}
}
