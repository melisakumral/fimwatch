package baseline

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/melisakumral/fimwatch/internal/keys"
	"github.com/melisakumral/fimwatch/internal/scan"
)

func sample(t *testing.T) *Baseline {
	t.Helper()
	snap := &scan.Snapshot{Entries: map[string]scan.Entry{
		"etc":       {Path: "etc", Type: scan.Dir, Mode: 0o755},
		"etc/hosts": {Path: "etc/hosts", Type: scan.File, Size: 20, Mode: 0o644, Hash: strings.Repeat("a", 64)},
		"etc/link":  {Path: "etc/link", Type: scan.Symlink, Target: "hosts"},
		"etc/fifo":  {Path: "etc/fifo", Type: scan.Other},
	}}
	roots := []scan.Root{{Label: "etc", Path: "/etc"}}
	return New(roots, []string{"*.swp"}, snap, time.Date(2026, 3, 1, 9, 30, 15, 500, time.UTC))
}

func TestNewAndStats(t *testing.T) {
	b := sample(t)
	if b.Format != Format || b.Created.Nanosecond() != 0 {
		t.Errorf("baseline header = %s %v", b.Format, b.Created)
	}
	if b.Entries[0].Path != "etc" || b.Entries[len(b.Entries)-1].Path != "etc/link" {
		t.Errorf("entries not sorted: %+v", b.Entries)
	}
	st := b.Stats()
	if st != (Stats{Entries: 4, Files: 1, Dirs: 1, Symlinks: 1, Other: 1, Bytes: 20}) {
		t.Errorf("stats = %+v", st)
	}
	if len(b.Map()) != 4 {
		t.Error("Map lost entries")
	}
	m, err := b.Matcher()
	if err != nil || !m.Match("x.swp") {
		t.Errorf("Matcher: %v", err)
	}
}

func TestRoundTrip(t *testing.T) {
	for _, alg := range []keys.Alg{keys.HMAC, keys.Ed25519} {
		k, _ := keys.Generate(alg)
		data, err := Marshal(sample(t), k)
		if err != nil {
			t.Fatal(err)
		}
		verifier := k.Public()
		b, info, err := Unmarshal(data, verifier)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if len(b.Entries) != 4 || info.Alg != alg || info.KeyID != k.ID() || info.Bytes != len(data) {
			t.Errorf("%s: got %+v %+v", alg, b, info)
		}
	}
}

func TestPublicKeyCannotSign(t *testing.T) {
	k, _ := keys.Generate(keys.Ed25519)
	if _, err := Marshal(sample(t), k.Public()); err == nil {
		t.Error("signed with a public key")
	}
}

// reenvelope decodes the envelope, lets fn change it and encodes it again.
func reenvelope(t *testing.T, data []byte, fn func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	fn(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTamperDetected(t *testing.T) {
	k, _ := keys.Generate(keys.HMAC)
	data, err := Marshal(sample(t), k)
	if err != nil {
		t.Fatal(err)
	}
	edit := func(fn func(p *Baseline)) func(m map[string]any) {
		return func(m map[string]any) {
			raw, _ := base64.StdEncoding.DecodeString(m["payload"].(string))
			var b Baseline
			if err := json.Unmarshal(raw, &b); err != nil {
				t.Fatal(err)
			}
			fn(&b)
			raw, _ = json.Marshal(b)
			m["payload"] = base64.StdEncoding.EncodeToString(raw)
		}
	}
	other, _ := keys.Generate(keys.HMAC)
	ed, _ := keys.Generate(keys.Ed25519)
	cases := map[string]struct {
		data []byte
		key  *keys.Key
	}{
		"hash rewritten": {reenvelope(t, data, edit(func(b *Baseline) { b.Entries[1].Hash = strings.Repeat("b", 64) })), k},
		"entry dropped":  {reenvelope(t, data, edit(func(b *Baseline) { b.Entries = b.Entries[:1] })), k},
		"exclude widened": {reenvelope(t, data, edit(func(b *Baseline) {
			b.Exclude = append(b.Exclude, "**")
		})), k},
		"signature flipped": {reenvelope(t, data, func(m map[string]any) {
			s, _ := base64.StdEncoding.DecodeString(m["signature"].(string))
			s[3] ^= 0x40
			m["signature"] = base64.StdEncoding.EncodeToString(s)
		}), k},
		"alg relabelled":    {reenvelope(t, data, func(m map[string]any) { m["alg"] = "ed25519" }), k},
		"format changed":    {reenvelope(t, data, func(m map[string]any) { m["format"] = "other" }), k},
		"unknown field":     {reenvelope(t, data, func(m map[string]any) { m["extra"] = true }), k},
		"bad payload b64":   {reenvelope(t, data, func(m map[string]any) { m["payload"] = "%%%" }), k},
		"bad signature b64": {reenvelope(t, data, func(m map[string]any) { m["signature"] = "%%%" }), k},
		"other key":         {data, other},
		"other alg key":     {data, ed},
		"garbage":           {[]byte("not json"), k},
	}
	for name, c := range cases {
		if _, _, err := Unmarshal(c.data, c.key); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: err = %v, want ErrSignature", name, err)
		}
	}
}

func TestKeyIDMismatchWithForgedID(t *testing.T) {
	// Even if an attacker rewrites key_id to match, the signature fails.
	k, _ := keys.Generate(keys.HMAC)
	other, _ := keys.Generate(keys.HMAC)
	data, _ := Marshal(sample(t), other)
	forged := reenvelope(t, data, func(m map[string]any) { m["key_id"] = k.ID() })
	if _, _, err := Unmarshal(forged, k); !errors.Is(err, ErrSignature) {
		t.Errorf("err = %v", err)
	}
}

func TestSaveLoad(t *testing.T) {
	k, _ := keys.Generate(keys.Ed25519)
	path := filepath.Join(t.TempDir(), "state", "baseline.json")
	if err := Save(path, sample(t), k); err != nil {
		t.Fatal(err)
	}
	b, _, err := Load(path, k.Public())
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Entries) != 4 {
		t.Errorf("entries = %d", len(b.Entries))
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("baseline mode %v, want 0600", fi.Mode().Perm())
		}
	}
	// Flip one byte inside the payload on disk.
	data, _ := os.ReadFile(path)
	i := bytes.Index(data, []byte(`"payload": "`)) + len(`"payload": "`) + 40
	if data[i] == 'A' {
		data[i] = 'B'
	} else {
		data[i] = 'A'
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(path, k); !errors.Is(err, ErrSignature) {
		t.Errorf("tampered file: err = %v", err)
	}
	if _, _, err := Load(filepath.Join(t.TempDir(), "missing"), k); err == nil || errors.Is(err, ErrSignature) {
		t.Errorf("missing file: err = %v", err)
	}
}
