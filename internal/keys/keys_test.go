package keys

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSignVerify(t *testing.T) {
	for _, alg := range []Alg{HMAC, Ed25519} {
		k, err := Generate(alg)
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte("baseline payload")
		sig, err := k.Sign(msg)
		if err != nil {
			t.Fatal(err)
		}
		if !k.Verify(msg, sig) {
			t.Errorf("%s: signature does not verify", alg)
		}
		if k.Verify([]byte("baseline payloaD"), sig) {
			t.Errorf("%s: tampered message verifies", alg)
		}
		bad := bytes.Clone(sig)
		bad[0] ^= 1
		if k.Verify(msg, bad) {
			t.Errorf("%s: tampered signature verifies", alg)
		}
		if k.Verify(msg, sig[:10]) {
			t.Errorf("%s: truncated signature verifies", alg)
		}
		other, _ := Generate(alg)
		if other.Verify(msg, sig) {
			t.Errorf("%s: another key verifies", alg)
		}
		if len(k.ID()) != 16 || k.ID() == other.ID() {
			t.Errorf("%s: IDs %s %s", alg, k.ID(), other.ID())
		}
	}
}

func TestPublicHalf(t *testing.T) {
	k, _ := Generate(Ed25519)
	pub := k.Public()
	if pub.CanSign() {
		t.Error("public key can sign")
	}
	if _, err := pub.Sign([]byte("x")); err == nil {
		t.Error("public key signed")
	}
	sig, _ := k.Sign([]byte("x"))
	if !pub.Verify([]byte("x"), sig) || pub.ID() != k.ID() {
		t.Error("public half does not verify or has another ID")
	}
	h, _ := Generate(HMAC)
	if h.Public() != h {
		t.Error("HMAC Public() should return the key itself")
	}
}

func TestMarshalParse(t *testing.T) {
	ed, _ := Generate(Ed25519)
	hm, _ := Generate(HMAC)
	for _, k := range []*Key{ed, ed.Public(), hm} {
		got, err := Parse(k.Marshal())
		if err != nil {
			t.Fatal(err)
		}
		if got.ID() != k.ID() || got.CanSign() != k.CanSign() || got.Alg() != k.Alg() {
			t.Errorf("round trip changed the key: %s", k.Marshal())
		}
	}
	bad := []string{
		"",
		"something else",
		"fimwatch-key-v1 hmac-sha256 secret !!!",
		"fimwatch-key-v1 hmac-sha256 secret " + base64.StdEncoding.EncodeToString([]byte("short")),
		"fimwatch-key-v1 ed25519 private " + base64.StdEncoding.EncodeToString([]byte("short")),
		"fimwatch-key-v1 ed25519 public " + base64.StdEncoding.EncodeToString([]byte("short")),
		"fimwatch-key-v1 rsa private AAAA",
	}
	for _, s := range bad {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("Parse(%q) succeeded", s)
		}
	}
}

func TestSaveLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	path := filepath.Join(dir, "fimwatch.key")
	k, _ := Generate(HMAC)
	if err := Save(path, k); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, k); err == nil {
		t.Error("Save overwrote an existing key")
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID() != k.ID() {
		t.Error("loaded another key")
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("key mode %v, want 0600", fi.Mode().Perm())
		}
		di, _ := os.Stat(dir)
		if di.Mode().Perm() != 0o750 {
			t.Errorf("dir mode %v, want 0750", di.Mode().Perm())
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("Load accepted a world-readable key: %v", err)
		}
	}
	if _, err := Load(filepath.Join(dir, "missing")); err == nil {
		t.Error("Load of a missing file succeeded")
	}
}

func TestCheckPrivateMode(t *testing.T) {
	if err := checkPrivateMode(0o600, "linux"); err != nil {
		t.Error(err)
	}
	if err := checkPrivateMode(0o640, "linux"); err == nil {
		t.Error("0640 accepted on linux")
	}
	if err := checkPrivateMode(0o666, "windows"); err != nil {
		t.Error("windows modes should not be checked")
	}
}

func TestFromEnv(t *testing.T) {
	secret := bytes.Repeat([]byte{0xab}, 32)
	want, _ := NewHMAC(secret)
	full, _ := Generate(Ed25519)
	for _, v := range []string{
		hex.EncodeToString(secret),
		base64.StdEncoding.EncodeToString(secret),
		base64.RawURLEncoding.EncodeToString(secret),
		"  " + hex.EncodeToString(secret) + "\n",
	} {
		k, err := FromEnv(v)
		if err != nil {
			t.Fatalf("FromEnv(%q): %v", v, err)
		}
		if k.ID() != want.ID() {
			t.Errorf("FromEnv(%q) gave another key", v)
		}
	}
	k, err := FromEnv(string(full.Marshal()))
	if err != nil || k.ID() != full.ID() {
		t.Errorf("full key line: %v", err)
	}
	for _, v := range []string{"", "   ", "abcd", "not base64 at all!"} {
		if _, err := FromEnv(v); err == nil {
			t.Errorf("FromEnv(%q) succeeded", v)
		}
	}
}

func TestParseAlg(t *testing.T) {
	for in, want := range map[string]Alg{"": HMAC, "hmac": HMAC, "HMAC-SHA256": HMAC, "ed25519": Ed25519} {
		got, err := ParseAlg(in)
		if err != nil || got != want {
			t.Errorf("ParseAlg(%q) = %s, %v", in, got, err)
		}
	}
	if _, err := ParseAlg("rsa"); err == nil {
		t.Error("ParseAlg(rsa) succeeded")
	}
	if _, err := Generate("rsa"); err == nil {
		t.Error("Generate(rsa) succeeded")
	}
	if _, err := NewHMAC([]byte("short")); err == nil {
		t.Error("short secret accepted")
	}
}
