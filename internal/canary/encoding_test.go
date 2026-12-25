package canary

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestVariantsEmpty(t *testing.T) {
	t.Parallel()
	if got := Variants(""); got != nil {
		t.Fatalf("Variants(\"\") = %v, want nil", got)
	}
}

func TestVariantsShortTokensNeverEmitEmptyValue(t *testing.T) {
	t.Parallel()
	for _, token := range []string{"a", "ab", "abc", "abcd"} {
		variants := Variants(token)
		if len(variants) == 0 {
			t.Fatalf("Variants(%q) returned empty slice", token)
		}
		for _, v := range variants {
			if len(v.Value) == 0 {
				t.Fatalf("Variants(%q) emitted empty value for %q", token, v.Name)
			}
		}
		if variants[0].Name != "raw" || string(variants[0].Value) != token {
			t.Fatalf("Variants(%q)[0] = %+v, want raw %q", token, variants[0], token)
		}
	}
	// A 1-byte token has no complete interior sextet at offset 1 (start == end == 2).
	oneByte := Variants("A")
	for _, v := range oneByte {
		if v.Name == "base64_standard_offset_1" || v.Name == "base64_url_offset_1" {
			t.Fatalf("unexpected empty-sextet variant %+v for 1-byte token", v)
		}
	}
}

func TestVariantsExactNamesAndHex(t *testing.T) {
	t.Parallel()
	const token = "deadbeef01234567"
	got := Variants(token)
	wantNames := []string{
		"raw",
		"base64_standard_offset_0",
		"base64_standard_offset_1",
		"base64_standard_offset_2",
		"base64_url_offset_0",
		"base64_url_offset_1",
		"base64_url_offset_2",
		"hex_lower",
		"hex_upper",
	}
	if len(got) != len(wantNames) {
		t.Fatalf("len(Variants) = %d, want %d: %+v", len(got), len(wantNames), got)
	}
	for i, want := range wantNames {
		if got[i].Name != want {
			t.Fatalf("Variants[%d].Name = %q, want %q", i, got[i].Name, want)
		}
		if len(got[i].Value) == 0 {
			t.Fatalf("Variants[%d] (%s) has empty value", i, want)
		}
	}
	wantHex := hex.EncodeToString([]byte(token))
	if string(got[7].Value) != wantHex {
		t.Fatalf("hex_lower = %q, want %q", got[7].Value, wantHex)
	}
	if string(got[8].Value) != strings.ToUpper(wantHex) {
		t.Fatalf("hex_upper = %q, want %q", got[8].Value, strings.ToUpper(wantHex))
	}
}

func TestVariantsBase64AlignmentProperty(t *testing.T) {
	t.Parallel()
	// Token containing bytes whose standard vs URL-safe base64 encodings differ (+, / vs -, _).
	token := string([]byte{0xfb, 0xff, 0xfe, 0x3e, 0x3f, 0xfb, 0xef, 0xbe, 0xff, 0x7f, 0xfe, 0xfd})
	variants := Variants(token)
	byName := make(map[string][]byte, len(variants))
	for _, v := range variants {
		byName[v.Name] = v.Value
	}
	if bytes.Equal(byName["base64_standard_offset_0"], byName["base64_url_offset_0"]) {
		t.Fatalf("expected standard and url base64 variants to differ for binary token")
	}

	prefixes := [][]byte{{}, {0xff}, {0xaa, 0x55}, {0x01, 0x02, 0x03}, {0xde, 0xad, 0xbe, 0xef}}
	suffixes := [][]byte{{}, {0x00}, {0xff, 0xfe}, {0x12, 0x34, 0x56}}
	encodings := []struct {
		prefix string
		enc    *base64.Encoding
	}{
		{"base64_standard", base64.StdEncoding},
		{"base64_standard", base64.RawStdEncoding},
		{"base64_url", base64.URLEncoding},
		{"base64_url", base64.RawURLEncoding},
	}

	for _, pref := range prefixes {
		for _, suff := range suffixes {
			payload := append(append(append([]byte{}, pref...), token...), suff...)
			offset := len(pref) % 3
			for _, e := range encodings {
				encoded := []byte(e.enc.EncodeToString(payload))
				name := e.prefix + "_offset_" + string(rune('0'+offset))
				want := byName[name]
				if len(want) == 0 || !bytes.Contains(encoded, want) {
					t.Fatalf("encoded %s (prefix=%d suffix=%d) %q missing %s %q",
						e.prefix, len(pref), len(suff), encoded, name, want)
				}
			}
		}
	}
}
