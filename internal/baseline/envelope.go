package baseline

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/melisakumral/fimwatch/internal/keys"
)

// ErrSignature is wrapped by every error that means the baseline file
// cannot be trusted: a bad signature, a different key, a changed
// algorithm or a payload that does not match its envelope.
var ErrSignature = errors.New("baseline signature check failed")

// envelope is the on-disk form. The payload is the baseline JSON, base64
// encoded so the signed bytes are exactly the bytes that are verified.
type envelope struct {
	Format    string   `json:"format"`
	Alg       keys.Alg `json:"alg"`
	KeyID     string   `json:"key_id"`
	Payload   string   `json:"payload"`
	Signature string   `json:"signature"`
}

// Info describes a verified envelope.
type Info struct {
	Alg   keys.Alg `json:"alg"`
	KeyID string   `json:"key_id"`
	Bytes int      `json:"bytes"`
}

// signedMessage binds the format and algorithm into the signature so an
// envelope cannot be re-labelled with another algorithm.
func signedMessage(alg keys.Alg, payload []byte) []byte {
	msg := make([]byte, 0, len(Format)+len(alg)+2+len(payload))
	msg = append(msg, Format...)
	msg = append(msg, '\n')
	msg = append(msg, alg...)
	msg = append(msg, '\n')
	return append(msg, payload...)
}

// Marshal signs b with k and returns the envelope JSON.
func Marshal(b *Baseline, k *keys.Key) ([]byte, error) {
	if !k.CanSign() {
		return nil, errors.New("signing a baseline needs a secret or private key")
	}
	payload, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	sig, err := k.Sign(signedMessage(k.Alg(), payload))
	if err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(envelope{
		Format:    Format,
		Alg:       k.Alg(),
		KeyID:     k.ID(),
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Unmarshal verifies the envelope with k and decodes the baseline. Any
// sign of tampering returns an error wrapping ErrSignature.
func Unmarshal(data []byte, k *keys.Key) (*Baseline, *Info, error) {
	var env envelope
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, nil, fmt.Errorf("%w: not a baseline envelope: %v", ErrSignature, err)
	}
	if env.Format != Format {
		return nil, nil, fmt.Errorf("%w: format %q, want %q", ErrSignature, env.Format, Format)
	}
	if env.Alg != k.Alg() {
		return nil, nil, fmt.Errorf("%w: baseline is signed with %s but the key is %s", ErrSignature, env.Alg, k.Alg())
	}
	if env.KeyID != k.ID() {
		return nil, nil, fmt.Errorf("%w: baseline names key %s, the given key is %s", ErrSignature, env.KeyID, k.ID())
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: payload: %v", ErrSignature, err)
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: signature: %v", ErrSignature, err)
	}
	if !k.Verify(signedMessage(env.Alg, payload), sig) {
		return nil, nil, fmt.Errorf("%w: the baseline was modified or signed with another key", ErrSignature)
	}
	var b Baseline
	pd := json.NewDecoder(bytes.NewReader(payload))
	pd.DisallowUnknownFields()
	if err := pd.Decode(&b); err != nil {
		return nil, nil, fmt.Errorf("%w: payload: %v", ErrSignature, err)
	}
	if b.Format != Format {
		return nil, nil, fmt.Errorf("%w: payload format %q", ErrSignature, b.Format)
	}
	if !sort.SliceIsSorted(b.Entries, func(i, j int) bool { return b.Entries[i].Path < b.Entries[j].Path }) {
		return nil, nil, fmt.Errorf("%w: entries are not in order", ErrSignature)
	}
	return &b, &Info{Alg: env.Alg, KeyID: env.KeyID, Bytes: len(data)}, nil
}

// Save signs b and writes it to path with mode 0600. The file is written
// to a temporary name and renamed, so a crash never leaves half a baseline.
func Save(path string, b *Baseline, k *keys.Key) error {
	data, err := Marshal(b, k)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".fimwatch-baseline-*") // created with mode 0600
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// Load reads and verifies the baseline at path.
func Load(path string, k *keys.Key) (*Baseline, *Info, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path chosen by the operator
	if err != nil {
		return nil, nil, err
	}
	b, info, err := Unmarshal(data, k)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, info, nil
}
