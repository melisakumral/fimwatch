package server

import (
	"sort"
	"time"

	"github.com/melisakumral/fimwatch/internal/baseline"
	"github.com/melisakumral/fimwatch/internal/diff"
	"github.com/melisakumral/fimwatch/internal/scan"
	"github.com/melisakumral/fimwatch/internal/watch"
)

// Limits keep the state document small enough to refetch on every scan.
const (
	MaxEvents  = 250
	MaxHistory = 90
	MaxNodes   = 4000
)

// Event is one live change, as seen by the dashboard.
type Event struct {
	Seq    int       `json:"seq"`
	Time   time.Time `json:"time"`
	Cycle  int       `json:"cycle"`
	Kind   diff.Kind `json:"kind"`
	Path   string    `json:"path"`
	Type   scan.Type `json:"type"`
	Detail string    `json:"detail"`
}

// Point is one scan in the history strip.
type Point struct {
	Cycle  int       `json:"cycle"`
	Time   time.Time `json:"time"`
	Events int       `json:"events"`
	Drift  int       `json:"drift"`
	Millis float64   `json:"ms"`
	Hashed int       `json:"hashed"`
	Reused int       `json:"reused"`
	Full   bool      `json:"full"`
}

// Node is one entry of the live tree.
type Node struct {
	Path    string      `json:"path"`
	Type    scan.Type   `json:"type"`
	Size    int64       `json:"size"`
	Mode    string      `json:"mode"`
	Hash    string      `json:"hash,omitempty"`
	Target  string      `json:"target,omitempty"`
	Status  string      `json:"status"` // ok or a diff.Kind
	Kinds   []diff.Kind `json:"kinds,omitempty"`
	Changed int64       `json:"changed,omitempty"` // Unix ms of the last event
}

// RootView is a watched root as displayed.
type RootView struct {
	Label string `json:"label"`
	Path  string `json:"path"`
}

// Bucket is one bar of the size histogram.
type Bucket struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

// BaselineView describes the verified baseline.
type BaselineView struct {
	Path      string         `json:"path"`
	Created   time.Time      `json:"created"`
	Alg       string         `json:"alg"`
	KeyID     string         `json:"key_id"`
	KeySource string         `json:"key_source"`
	Bytes     int            `json:"bytes"`
	Verified  bool           `json:"verified"`
	Roots     []RootView     `json:"roots"`
	Exclude   []string       `json:"exclude"`
	Stats     baseline.Stats `json:"stats"`
	Sizes     []Bucket       `json:"sizes"`
	Largest   []Node         `json:"largest"`
}

// ScanView describes the latest scan.
type ScanView struct {
	Cycle      int        `json:"cycle"`
	Last       time.Time  `json:"last"`
	Millis     float64    `json:"ms"`
	Full       bool       `json:"full"`
	Stats      scan.Stats `json:"stats"`
	IntervalMs int64      `json:"interval_ms"`
	FullEvery  int        `json:"full_every"`
	Errors     []string   `json:"errors"`
}

// SettingsView is the read-only configuration shown on the settings page.
type SettingsView struct {
	Addr        string `json:"addr"`
	AllowRemote bool   `json:"allow_remote"`
	Symlinks    string `json:"symlinks"`
	Hashing     string `json:"hashing"`
	Prefilter   string `json:"prefilter"`
	Version     string `json:"version"`
}

// State is the document behind GET /api/state.
type State struct {
	Version       int           `json:"version"`
	Now           time.Time     `json:"now"`
	Started       time.Time     `json:"started"`
	Demo          bool          `json:"demo"`
	Baseline      BaselineView  `json:"baseline"`
	Scan          ScanView      `json:"scan"`
	Summary       diff.Summary  `json:"summary"`
	Changes       []diff.Change `json:"changes"`
	Events        []Event       `json:"events"` // newest first
	History       []Point       `json:"history"`
	Tree          []Node        `json:"tree"`
	TreeTruncated bool          `json:"tree_truncated"`
	Settings      SettingsView  `json:"settings"`
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

func node(e scan.Entry) Node {
	return Node{Path: e.Path, Type: e.Type, Size: e.Size, Mode: e.Perm(), Hash: short(e.Hash), Target: e.Target, Status: "ok"}
}

// buildTree merges the current snapshot with deleted baseline entries and
// marks every node with its drift status.
func buildTree(base map[string]scan.Entry, c *watch.Cycle, changed map[string]time.Time) ([]Node, bool) {
	var cur map[string]scan.Entry
	if c != nil && c.Snapshot != nil {
		cur = c.Snapshot.Entries
	} else {
		cur = base
	}
	kinds := map[string][]diff.Kind{}
	if c != nil {
		for _, ch := range c.Drift {
			kinds[ch.Path] = append(kinds[ch.Path], ch.Kind)
		}
	}
	nodes := make([]Node, 0, len(cur)+len(kinds))
	for _, e := range cur {
		nodes = append(nodes, node(e))
	}
	for p, ks := range kinds {
		if len(ks) == 1 && ks[0] == diff.Deleted {
			nodes = append(nodes, node(base[p]))
		}
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Path < nodes[j].Path })
	truncated := false
	if len(nodes) > MaxNodes {
		nodes, truncated = nodes[:MaxNodes], true
	}
	for i := range nodes {
		if ks, ok := kinds[nodes[i].Path]; ok {
			nodes[i].Kinds = ks
			nodes[i].Status = string(ks[0])
		}
		if t, ok := changed[nodes[i].Path]; ok {
			nodes[i].Changed = t.UnixMilli()
		}
	}
	return nodes, truncated
}

var sizeBuckets = []struct {
	label string
	max   int64
}{
	{"< 128 B", 128},
	{"128-512 B", 512},
	{"0.5-2 KiB", 2 << 10},
	{"2-8 KiB", 8 << 10},
	{"8-64 KiB", 64 << 10},
	{"64 KiB-1 MiB", 1 << 20},
	{"> 1 MiB", -1},
}

// sizeHistogram buckets the regular files of the baseline by size.
func sizeHistogram(entries []scan.Entry) []Bucket {
	out := make([]Bucket, len(sizeBuckets))
	for i, b := range sizeBuckets {
		out[i].Label = b.label
	}
	for _, e := range entries {
		if e.Type != scan.File {
			continue
		}
		for i, b := range sizeBuckets {
			if b.max < 0 || e.Size < b.max {
				out[i].Count++
				break
			}
		}
	}
	return out
}

// largest returns the n biggest regular files.
func largest(entries []scan.Entry, n int) []Node {
	var files []scan.Entry
	for _, e := range entries {
		if e.Type == scan.File {
			files = append(files, e)
		}
	}
	sort.SliceStable(files, func(i, j int) bool { return files[i].Size > files[j].Size })
	if len(files) > n {
		files = files[:n]
	}
	out := make([]Node, 0, len(files))
	for _, e := range files {
		out = append(out, node(e))
	}
	return out
}
