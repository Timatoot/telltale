// Package canary defines the content-token encodings recognized by verification and redaction.
package canary

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

type Variant struct {
	Name  string
	Value []byte
}

func Variants(token string) []Variant {
	if token == "" {
		return nil
	}
	variants := []Variant{{"raw", []byte(token)}}
	for _, enc := range []struct {
		name     string
		encoding *base64.Encoding
	}{{"base64_standard", base64.StdEncoding}, {"base64_url", base64.URLEncoding}} {
		for offset := range 3 {
			encoded := enc.encoding.EncodeToString([]byte(strings.Repeat("\x00", offset) + token))
			// Keep only sextets wholly inside the token. Boundary sextets can
			// depend on arbitrary preceding/following bytes or padding.
			start := (offset*8 + 5) / 6
			end := (offset + len(token)) * 8 / 6
			if end <= start {
				continue
			}
			variants = append(variants, Variant{fmt.Sprintf("%s_offset_%d", enc.name, offset), []byte(encoded[start:end])})
		}
	}
	encodedHex := hex.EncodeToString([]byte(token))
	return append(variants, Variant{"hex_lower", []byte(encodedHex)}, Variant{"hex_upper", []byte(strings.ToUpper(encodedHex))})
}
