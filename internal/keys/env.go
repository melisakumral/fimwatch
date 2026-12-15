package keys

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// EnvVar names the environment variable that may carry an HMAC secret,
// so the key never has to touch the disk of the watched host.
const EnvVar = "FIMWATCH_KEY"

// FromEnv decodes an HMAC secret given as hex or standard/URL base64. A
// value that starts with "fimwatch-key-v1" is parsed as a full key line.
func FromEnv(value string) (*Key, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return nil, errors.New(EnvVar + " is empty")
	}
	if strings.HasPrefix(v, header) {
		return Parse([]byte(v))
	}
	if b, err := hex.DecodeString(v); err == nil {
		return NewHMAC(b)
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(v); err == nil {
			return NewHMAC(b)
		}
	}
	return nil, errors.New(EnvVar + " is neither hex nor base64")
}
