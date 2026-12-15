// Package keys holds the signing keys that protect a baseline: an HMAC-SHA256
// secret or an Ed25519 key pair. Private material is written with mode 0600
// and refused on load when group or others can read it.
package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Alg names a signature algorithm.
type Alg string

// Supported algorithms.
const (
	HMAC    Alg = "hmac-sha256"
	Ed25519 Alg = "ed25519"
)

// MinSecret is the shortest accepted HMAC secret, in bytes.
const MinSecret = 32

const header = "fimwatch-key-v1"

// Key is a signing or verifying key.
type Key struct {
	alg    Alg
	secret []byte             // HMAC
	priv   ed25519.PrivateKey // Ed25519, nil for a public-only key
	pub    ed25519.PublicKey
}

// ParseAlg accepts "hmac", "hmac-sha256" or "ed25519".
func ParseAlg(s string) (Alg, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "hmac", "hmac-sha256", "":
		return HMAC, nil
	case "ed25519":
		return Ed25519, nil
	}
	return "", fmt.Errorf("unknown signature algorithm %q (want hmac-sha256 or ed25519)", s)
}

// Generate creates a new random key.
func Generate(alg Alg) (*Key, error) {
	switch alg {
	case HMAC:
		b := make([]byte, MinSecret)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		return &Key{alg: HMAC, secret: b}, nil
	case Ed25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &Key{alg: Ed25519, priv: priv, pub: pub}, nil
	}
	return nil, fmt.Errorf("unknown signature algorithm %q", alg)
}

// NewHMAC wraps an existing secret of at least MinSecret bytes.
func NewHMAC(secret []byte) (*Key, error) {
	if len(secret) < MinSecret {
		return nil, fmt.Errorf("HMAC secret is %d bytes, need at least %d", len(secret), MinSecret)
	}
	return &Key{alg: HMAC, secret: bytes.Clone(secret)}, nil
}

// Alg returns the key's algorithm.
func (k *Key) Alg() Alg { return k.alg }

// ID is a short fingerprint of the key: the first 8 bytes of a SHA-256
// over the public key or, for HMAC, over the secret with a domain prefix.
func (k *Key) ID() string {
	h := sha256.New()
	h.Write([]byte("fimwatch key id\x00" + string(k.alg) + "\x00"))
	if k.alg == HMAC {
		h.Write(k.secret)
	} else {
		h.Write(k.pub)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// CanSign reports whether the key holds private material.
func (k *Key) CanSign() bool { return k.alg == HMAC || k.priv != nil }

// Public returns the verify-only half of an Ed25519 key. An HMAC key has
// no public half and is returned unchanged.
func (k *Key) Public() *Key {
	if k.alg != Ed25519 {
		return k
	}
	return &Key{alg: Ed25519, pub: k.pub}
}

// Sign signs msg.
func (k *Key) Sign(msg []byte) ([]byte, error) {
	switch {
	case k.alg == HMAC:
		m := hmac.New(sha256.New, k.secret)
		m.Write(msg)
		return m.Sum(nil), nil
	case k.priv != nil:
		return ed25519.Sign(k.priv, msg), nil
	}
	return nil, errors.New("key cannot sign: it holds only an Ed25519 public key")
}

// Verify reports whether sig is a valid signature of msg.
func (k *Key) Verify(msg, sig []byte) bool {
	if k.alg == HMAC {
		m := hmac.New(sha256.New, k.secret)
		m.Write(msg)
		return hmac.Equal(m.Sum(nil), sig)
	}
	return len(sig) == ed25519.SignatureSize && ed25519.Verify(k.pub, msg, sig)
}

// Marshal encodes the key as one text line:
// "fimwatch-key-v1 <alg> <secret|private|public> <base64>".
func (k *Key) Marshal() []byte {
	kind, raw := "secret", k.secret
	if k.alg == Ed25519 {
		kind, raw = "public", []byte(k.pub)
		if k.priv != nil {
			kind, raw = "private", k.priv.Seed()
		}
	}
	return []byte(fmt.Sprintf("%s %s %s %s\n", header, k.alg, kind, base64.StdEncoding.EncodeToString(raw)))
}

// Parse decodes a key written by Marshal.
func Parse(data []byte) (*Key, error) {
	f := strings.Fields(string(data))
	if len(f) != 4 || f[0] != header {
		return nil, errors.New("not a fimwatch key file")
	}
	raw, err := base64.StdEncoding.DecodeString(f[3])
	if err != nil {
		return nil, fmt.Errorf("key material: %w", err)
	}
	switch Alg(f[1]) + "/" + Alg(f[2]) {
	case HMAC + "/secret":
		return NewHMAC(raw)
	case Ed25519 + "/private":
		if len(raw) != ed25519.SeedSize {
			return nil, errors.New("Ed25519 seed has the wrong length")
		}
		priv := ed25519.NewKeyFromSeed(raw)
		return &Key{alg: Ed25519, priv: priv, pub: priv.Public().(ed25519.PublicKey)}, nil
	case Ed25519 + "/public":
		if len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("Ed25519 public key has the wrong length")
		}
		return &Key{alg: Ed25519, pub: ed25519.PublicKey(raw)}, nil
	}
	return nil, fmt.Errorf("unsupported key type %s %s", f[1], f[2])
}

// Save writes the key to path with mode 0600, creating parent directories
// with mode 0750. It refuses to overwrite an existing file.
func Save(path string, k *Key) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- path chosen by the operator
	if err != nil {
		return err
	}
	if _, err := f.Write(k.Marshal()); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Load reads a key file. On Unix-like systems a secret or private key file
// that group or others can access is refused.
func Load(path string) (*Key, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path chosen by the operator
	if err != nil {
		return nil, err
	}
	k, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if k.CanSign() {
		fi, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if err := checkPrivateMode(fi.Mode(), runtime.GOOS); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return k, nil
}

// checkPrivateMode rejects key files readable by group or others. Windows
// has no such permission bits, so nothing is checked there.
func checkPrivateMode(m os.FileMode, goos string) error {
	if goos == "windows" {
		return nil
	}
	if m.Perm()&0o077 != 0 {
		return fmt.Errorf("key file mode is %04o; private keys must not be accessible to group or others (chmod 600)", uint32(m.Perm()))
	}
	return nil
}
